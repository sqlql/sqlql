# frozen_string_literal: true

begin
  require "bigdecimal"
rescue LoadError
  # bigdecimal is a bundled gem on Ruby 3.4+; Rails/ActiveSupport loads it.
end
require "date"
require "json"
require "net/http"
require "openssl"
require "uri"

module SQLQL
  module Adapters
    module Rails
      # Read-only companion client for Rails applications that already have
      # PostgreSQL Active Record models.
      #
      # Compiles a validated single-table ActiveRecord::Relation with `to_sql`
      # and dispatches it over HTTP (`QUERY` by default, or `POST`) to a SQLQL
      # endpoint for one-shot reads (`fetch`) and SSE Live Queries (`subscribe`).
      #
      # Writes, migrations, transactions, and model persistence are intentionally
      # out of scope; commands should be invoked via the explicit Command API.
      class Reader
        ALLOWED_METHODS = %w[QUERY POST].freeze
        IDENTIFIER_PATTERN = /\A[a-zA-Z_][a-zA-Z0-9_]*\z/
        UTC_PROBE_SQL = <<~SQL.tr("\n", " ").squeeze(" ").strip.freeze
          SELECT (TIMESTAMPTZ '2026-01-01 00:00:00' = TIMESTAMPTZ '2026-01-01 00:00:00+00') AS winter_utc,
                 (TIMESTAMPTZ '2026-07-01 00:00:00' = TIMESTAMPTZ '2026-07-01 00:00:00+00') AS summer_utc,
                 TIMESTAMPTZ '2026-01-01 00:00:00' AS winter_sample,
                 TIMESTAMPTZ '2026-07-01 00:00:00' AS summer_sample
        SQL

        ALLOWED_AREL_CONTAINER_NODES = %w[
          Arel::Nodes::And
        ].freeze

        ALLOWED_AREL_BINARY_NODES = %w[
          Arel::Nodes::Or
          Arel::Nodes::Equality
          Arel::Nodes::NotEqual
          Arel::Nodes::LessThan
          Arel::Nodes::LessThanOrEqual
          Arel::Nodes::GreaterThan
          Arel::Nodes::GreaterThanOrEqual
          Arel::Nodes::Between
          Arel::Nodes::In
          Arel::Nodes::NotIn
          Arel::Nodes::IsDistinctFrom
          Arel::Nodes::IsNotDistinctFrom
        ].freeze

        ALLOWED_AREL_UNARY_NODES = %w[
          Arel::Nodes::Not
          Arel::Nodes::Grouping
        ].freeze

        ALLOWED_AREL_LEAF_NODES = %w[
          Arel::Nodes::True
          Arel::Nodes::False
          Arel::Nodes::BindParam
          Arel::Nodes::Casted
          Arel::Nodes::Quoted
        ].freeze

        ALLOWED_ORDER_NODES = %w[
          Arel::Nodes::Ascending
          Arel::Nodes::Descending
        ].freeze

        class Error < StandardError; end
        class UnsupportedRelationError < Error; end
        class TimezoneMismatchError < Error; end
        class ProtocolError < Error; end
        class TransportError < Error; end

        class HttpError < Error
          attr_reader :status, :request_id, :error_message, :body

          def initialize(status:, error_message:, request_id: nil, body: nil)
            @status = status
            @error_message = error_message
            @request_id = request_id
            @body = body
            msg = +"SQLQL HTTP #{status}"
            msg << ": #{error_message}" unless error_message.nil? || error_message.empty?
            msg << " (request_id=#{request_id})" unless request_id.nil? || request_id.empty?
            super(msg)
          end
        end

        class AuthenticationError < HttpError; end
        class AuthorizationError < HttpError; end
        class QueryError < HttpError; end

        class Event
          attr_reader :type, :rows, :subscription_id, :request_id

          def initialize(type:, rows:, subscription_id: nil, request_id: nil)
            @type = type
            @rows = rows
            @subscription_id = subscription_id
            @request_id = request_id
          end
        end

        # Thread-safe cancellation token for stopping an active `subscribe` stream.
        class Cancellation
          def initialize
            @mutex = Mutex.new
            @cancelled = false
            @closer = nil
          end

          def cancelled?
            @mutex.synchronize { @cancelled }
          end

          def cancel!
            closer = @mutex.synchronize do
              @cancelled = true
              @closer
            end
            closer&.call
          end

          def register_closer(&block)
            run_now = @mutex.synchronize do
              @closer = block
              @cancelled
            end
            block.call if run_now
          end

          def clear_closer
            @mutex.synchronize { @closer = nil }
          end
        end

        # Incremental W3C Server-Sent Events parser that reassembles frames
        # split across arbitrary network chunk boundaries (including split
        # CRLF sequences and multi-byte UTF-8 characters).
        class SSEParser
          def initialize
            @buffer = +"".b
            @event_type = nil
            @data_lines = []
            @last_event_id = nil
            @pending_cr = false
          end

          def feed(chunk)
            return if chunk.nil? || chunk.empty?

            bytes = chunk.b
            if @pending_cr
              @pending_cr = false
              bytes = bytes.byteslice(1, bytes.bytesize - 1) if bytes.getbyte(0) == 10 # \n
            end

            @buffer << bytes unless bytes.nil? || bytes.empty?

            while (idx = next_line_break(@buffer))
              line_bytes = @buffer.byteslice(0, idx)
              sep = @buffer.getbyte(idx)
              advance = 1
              if sep == 13 # \r
                if idx + 1 < @buffer.bytesize
                  advance = 2 if @buffer.getbyte(idx + 1) == 10 # \r\n
                else
                  @pending_cr = true
                end
              end
              @buffer = @buffer.byteslice(idx + advance, @buffer.bytesize - idx - advance) || +"".b

              line = line_bytes.force_encoding(Encoding::UTF_8)
              unless line.valid_encoding?
                raise ProtocolError, "invalid UTF-8 in SSE stream"
              end

              process_line(line) { |ev| yield ev }
            end
          end

          # End of stream. An event without its terminating blank line was cut
          # off in transit and must be discarded, not dispatched (WHATWG HTML,
          # "Interpreting an event stream").
          def finish
            @buffer = +"".b
            @event_type = nil
            @data_lines = []
            @pending_cr = false
          end

          private

          def next_line_break(bytes)
            lf = bytes.index("\n".b)
            cr = bytes.index("\r".b)
            if lf && cr
              lf < cr ? lf : cr
            else
              lf || cr
            end
          end

          def process_line(line)
            if line.empty?
              dispatch_event { |ev| yield ev }
              return
            end

            # Comment line (e.g., keep-alive `: ping`)
            return if line.start_with?(":")

            colon = line.index(":")
            if colon.nil?
              field = line
              value = ""
            else
              field = line[0, colon]
              value = line[(colon + 1)..] || ""
              value = value[1..] if value.start_with?(" ")
            end

            case field
            when "event"
              @event_type = value
            when "data"
              @data_lines << value
            when "id"
              @last_event_id = value unless value.include?("\0")
            end
          end

          def dispatch_event
            if @data_lines.empty?
              @event_type = nil
              return
            end

            event = {
              event: (@event_type.nil? || @event_type.empty?) ? "message" : @event_type,
              data: @data_lines.join("\n"),
              id: @last_event_id
            }
            @event_type = nil
            @data_lines = []
            yield event
          end
        end

        attr_reader :uri, :method

        def initialize(
          url:,
          method: "QUERY",
          token: nil,
          why: nil,
          headers: {},
          json_envelope: false,
          instantiate: false,
          decimal_class: defined?(::BigDecimal) ? ::BigDecimal : nil,
          verify_utc: true,
          allowed_models: nil,
          allowed_tables: nil,
          max_limit: nil,
          require_order: false,
          open_timeout: 5,
          read_timeout: 30,
          stream_read_timeout: nil,
          ssl_verify: true
        )
          @uri = parse_uri(url)
          @method = method.to_s.upcase
          unless ALLOWED_METHODS.include?(@method)
            raise ArgumentError, "method must be one of #{ALLOWED_METHODS.join(', ')}"
          end

          unless max_limit.nil? || (max_limit.is_a?(Integer) && max_limit > 0)
            raise ArgumentError, "max_limit must be nil or a positive Integer"
          end

          @token = token
          @why = why
          @default_headers = headers.transform_keys(&:to_s)
          @json_envelope = json_envelope
          @instantiate = instantiate
          @decimal_class = decimal_class
          @verify_utc = verify_utc
          @allowed_tables = build_allowed_tables(allowed_models, allowed_tables)
          @max_limit = max_limit
          @require_order = require_order
          @open_timeout = open_timeout
          @read_timeout = read_timeout
          @stream_read_timeout = stream_read_timeout
          @ssl_verify = ssl_verify
          @utc_mutex = Mutex.new
          @utc_verified = false
        end

        # Verifies that the SQLQL read connection interprets offset-less
        # timestamp literals as UTC year-round (matching Active Record's `to_sql`).
        def verify_utc!(token: nil, why: nil, headers: {}, request_id: nil)
          effective_why = why.nil? ? (@why || "sqlql rails reader UTC timezone check") : why
          rows = execute_sql(
            UTC_PROBE_SQL,
            token: token,
            why: effective_why,
            headers: headers,
            request_id: request_id
          )

          row = rows.first
          unless row.is_a?(Hash) && row.key?("winter_utc") && row.key?("summer_utc")
            raise ProtocolError, "unexpected response from UTC timezone check"
          end

          unless row["winter_utc"] == true && row["summer_utc"] == true
            raise TimezoneMismatchError,
              "SQLQL read connection is not in UTC (winter=#{row['winter_sample']}, summer=#{row['summer_sample']}); " \
              "configure ALTER ROLE <read_role> SET timezone = 'UTC'"
          end

          @utc_mutex.synchronize { @utc_verified = true }
          true
        end

        # Executes a validated single-table ActiveRecord::Relation against SQLQL
        # and returns an Array of string-keyed row Hashes (or readonly model
        # instances when `instantiate: true`).
        def fetch(relation, token: nil, why: nil, headers: {}, min_lsn: nil, request_id: nil, instantiate: @instantiate)
          model = validate_relation!(relation, instantiate: instantiate)
          ensure_utc_verified!(token: token, why: why, headers: headers)
          sql = compile_sql(relation)
          rows = execute_sql(
            sql,
            token: token,
            why: why,
            headers: headers,
            min_lsn: min_lsn,
            request_id: request_id
          )
          materialize_rows(rows, model: model, instantiate: instantiate)
        end

        # Subscribes to a Live Query (`<sql> EMIT CHANGES`) over SSE, yielding
        # the full result set on each `snapshot` and `update` event.
        #
        # Blocks until the block executes `break`, `max_events` events have been
        # yielded, `cancel.cancel!` is invoked, or the server closes the stream
        # (unless `reconnect: true`, which reconnects for a fresh snapshot).
        #
        # Every reconnect delivers a snapshot, so receiving events does not
        # prove the server is healthy. `max_reconnects` counts reconnects in a
        # row, doubling `reconnect_delay` up to `max_reconnect_delay`, and only
        # starts over after a stream stayed up for `reconnect_reset_after` seconds.
        #
        # Exceptions raised by the block propagate unchanged and never trigger
        # a reconnect.
        def subscribe(
          relation,
          token: nil,
          why: nil,
          headers: {},
          min_lsn: nil,
          request_id: nil,
          instantiate: @instantiate,
          max_events: nil,
          reconnect: false,
          max_reconnects: 3,
          reconnect_delay: 0.2,
          max_reconnect_delay: 30,
          reconnect_reset_after: 30,
          cancel: nil,
          &block
        )
          raise ArgumentError, "subscribe requires a block" if block.nil?
          unless max_events.nil? || (max_events.is_a?(Integer) && max_events > 0)
            raise ArgumentError, "max_events must be nil or a positive Integer"
          end

          model = validate_relation!(relation, instantiate: instantiate)
          ensure_utc_verified!(token: token, why: why, headers: headers)
          live_sql = "#{compile_sql(relation)} EMIT CHANGES"

          delivered = 0
          consecutive_reconnects = 0

          loop do
            return delivered if cancel&.cancelled?

            stopped = false
            block_error = nil
            failure = nil
            started_at = monotonic_now

            begin
              stopped = stream_once(
                live_sql,
                model: model,
                instantiate: instantiate,
                token: token,
                why: why,
                headers: headers,
                min_lsn: min_lsn,
                request_id: request_id,
                cancel: cancel
              ) do |rows, event|
                delivered += 1

                # Leave the stream before re-raising, so that an IOError from
                # the block is not mistaken for a transport error.
                begin
                  if block.arity == 2
                    yield(rows, event)
                  else
                    yield(rows)
                  end
                rescue StandardError => e
                  block_error = e
                  throw(:sqlql_stop_stream, true)
                end

                if !max_events.nil? && delivered >= max_events
                  throw(:sqlql_stop_stream, true)
                end
              end
            rescue TransportError => e
              failure = e
            end

            raise block_error unless block_error.nil?
            return delivered if stopped || cancel&.cancelled?

            unless reconnect
              raise failure unless failure.nil?

              return delivered
            end

            consecutive_reconnects = 0 if monotonic_now - started_at >= reconnect_reset_after
            if consecutive_reconnects >= max_reconnects
              raise failure || TransportError.new("SSE stream closed after #{consecutive_reconnects} reconnect attempt(s)")
            end

            delay = reconnect_delay.to_f * (2**consecutive_reconnects)
            delay = max_reconnect_delay if delay > max_reconnect_delay
            consecutive_reconnects += 1
            sleep_with_cancel(delay, cancel)
          end
        end

        private

        def parse_uri(url)
          parsed = url.is_a?(URI) ? url : URI.parse(url.to_s)
          unless %w[http https].include?(parsed.scheme) && !parsed.host.nil? && !parsed.host.empty?
            raise ArgumentError, "url must be an http or https URL"
          end

          parsed
        rescue URI::InvalidURIError => e
          raise ArgumentError, "invalid url: #{e.message}"
        end

        def build_allowed_tables(allowed_models, allowed_tables)
          return nil if allowed_models.nil? && allowed_tables.nil?

          tables = []
          Array(allowed_models).each do |model|
            unless model.respond_to?(:table_name)
              raise ArgumentError, "allowed_models entries must respond to :table_name"
            end

            tables << model.table_name.to_s.downcase
          end
          Array(allowed_tables).each do |table|
            tables << table.to_s.downcase
          end
          tables.uniq
        end

        def ensure_utc_verified!(token:, why:, headers:)
          return unless @verify_utc
          return if @utc_mutex.synchronize { @utc_verified }

          verify_utc!(token: token, why: why, headers: headers)
        end

        def validate_relation!(relation, instantiate:)
          if relation.nil? || !relation.respond_to?(:to_sql)
            raise UnsupportedRelationError, "relation must respond to :to_sql"
          end

          model = extract_model(relation)
          table_name = extract_table_name(relation, model)

          if instantiate && (model.nil? || !model.respond_to?(:instantiate))
            raise UnsupportedRelationError, "instantiate: true requires a relation whose model responds to :instantiate"
          end

          if !@allowed_tables.nil?
            if table_name.nil? || !@allowed_tables.include?(table_name.downcase)
              raise UnsupportedRelationError, "table is not in allowed_tables"
            end
          end

          if relation.respond_to?(:from_clause) && !relation.from_clause.empty?
            raise UnsupportedRelationError, "custom FROM clause is not supported"
          end

          if non_empty_value?(relation, :eager_load_values) ||
             non_empty_value?(relation, :includes_values) ||
             non_empty_value?(relation, :preload_values)
            raise UnsupportedRelationError, "eager loading is not supported"
          end

          if non_empty_value?(relation, :joins_values) ||
             non_empty_value?(relation, :left_outer_joins_values) ||
             non_empty_value?(relation, :references_values)
            raise UnsupportedRelationError, "joins are not supported"
          end

          if non_empty_value?(relation, :with_values)
            raise UnsupportedRelationError, "CTEs (with) are not supported"
          end

          if relation.respond_to?(:lock_value) && relation.lock_value
            raise UnsupportedRelationError, "locking (FOR UPDATE/SHARE) is not supported"
          end

          if relation.respond_to?(:having_clause) && !relation.having_clause.empty?
            raise UnsupportedRelationError, "HAVING clause is not supported"
          end

          if non_empty_value?(relation, :group_values)
            validate_group_values!(relation.group_values, table_name)
          end

          if non_empty_value?(relation, :annotate_values)
            raise UnsupportedRelationError, "SQL annotations are not supported"
          end

          validate_select_values!(relation, table_name)
          validate_where_clause!(relation, table_name)
          validate_order_values!(relation, table_name)
          validate_limit_and_offset!(relation)

          model
        end

        def extract_model(relation)
          if relation.respond_to?(:model)
            relation.model
          elsif relation.respond_to?(:klass)
            relation.klass
          end
        end

        def extract_table_name(relation, model)
          if !model.nil? && model.respond_to?(:table_name)
            model.table_name.to_s
          elsif relation.respond_to?(:table_name)
            relation.table_name.to_s
          end
        end

        def non_empty_value?(relation, method_name)
          return false unless relation.respond_to?(method_name)

          val = relation.public_send(method_name)
          !val.nil? && (!val.respond_to?(:empty?) || !val.empty?)
        end

        def validate_select_values!(relation, table_name)
          unless relation.respond_to?(:select_values)
            raise UnsupportedRelationError, "relation must expose explicit select_values"
          end

          values = relation.select_values
          if values.nil? || values.empty?
            raise UnsupportedRelationError, "explicit select columns are required"
          end

          values.each do |col|
            unless valid_column_selector?(col, table_name)
              raise UnsupportedRelationError, "only explicit column names are supported in select"
            end
          end
        end

        def validate_group_values!(values, table_name)
          values.each do |col|
            unless valid_column_selector?(col, table_name)
              raise UnsupportedRelationError, "only explicit column names are supported in group"
            end
          end
        end

        def valid_column_selector?(value, table_name)
          if value.is_a?(Symbol)
            IDENTIFIER_PATTERN.match?(value.to_s)
          elsif value.instance_of?(String)
            IDENTIFIER_PATTERN.match?(value)
          elsif arel_attribute?(value)
            valid_arel_attribute?(value, table_name)
          else
            false
          end
        end

        def validate_where_clause!(relation, table_name)
          return unless relation.respond_to?(:where_clause)

          clause = relation.where_clause
          return if clause.nil? || clause.empty?

          allow_null_predicate = relation.respond_to?(:null_relation?) && relation.null_relation?
          validate_arel_node!(clause.ast, table_name, allow_null_predicate: allow_null_predicate)
        end

        def validate_arel_node!(node, table_name, allow_null_predicate: false)
          return if node.nil?

          class_name = node.class.name

          if allow_null_predicate && class_name == "Arel::Nodes::SqlLiteral" && node.to_s == "1=0"
            return
          end

          if class_name == "Arel::Attributes::Attribute"
            unless valid_arel_attribute?(node, table_name)
              raise UnsupportedRelationError, "where conditions may only reference the relation's own table"
            end
            return
          end

          if ALLOWED_AREL_CONTAINER_NODES.include?(class_name)
            node.children.each { |child| validate_arel_node!(child, table_name, allow_null_predicate: allow_null_predicate) }
            return
          end

          if class_name == "Arel::Nodes::HomogeneousIn"
            validate_arel_node!(node.attribute, table_name, allow_null_predicate: allow_null_predicate)
            validate_in_values!(node.values, table_name)
            return
          end

          if ALLOWED_AREL_BINARY_NODES.include?(class_name)
            validate_arel_node!(node.left, table_name, allow_null_predicate: allow_null_predicate)
            if node.right.is_a?(Array)
              validate_in_values!(node.right, table_name)
            else
              validate_arel_node!(node.right, table_name, allow_null_predicate: allow_null_predicate)
            end
            return
          end

          if ALLOWED_AREL_UNARY_NODES.include?(class_name)
            validate_arel_node!(node.expr, table_name, allow_null_predicate: allow_null_predicate)
            return
          end

          if ALLOWED_AREL_LEAF_NODES.include?(class_name)
            return
          end

          if active_model_attribute?(node)
            return
          end

          if safe_scalar_value?(node)
            return
          end

          raise UnsupportedRelationError, "SQL fragments, subqueries, and unsupported predicates are not supported in where"
        end

        def validate_in_values!(values, table_name)
          unless values.is_a?(Array)
            raise UnsupportedRelationError, "unsupported IN operand in where"
          end

          values.each do |val|
            unless safe_scalar_value?(val) || active_model_attribute?(val) || ALLOWED_AREL_LEAF_NODES.include?(val.class.name)
              validate_arel_node!(val, table_name)
            end
          end
        end

        def validate_order_values!(relation, table_name)
          values = relation.respond_to?(:order_values) ? Array(relation.order_values) : []
          if @require_order && values.empty?
            raise UnsupportedRelationError, "order is required"
          end

          values.each do |entry|
            if ALLOWED_ORDER_NODES.include?(entry.class.name)
              expr = entry.expr
              unless valid_column_selector?(expr, table_name)
                raise UnsupportedRelationError, "SQL fragments are not supported in order"
              end
            elsif entry.is_a?(Symbol)
              unless IDENTIFIER_PATTERN.match?(entry.to_s)
                raise UnsupportedRelationError, "invalid column name in order"
              end
            elsif entry.is_a?(Hash)
              entry.each do |col, dir|
                unless valid_column_selector?(col, table_name) && %w[asc desc].include?(dir.to_s.downcase)
                  raise UnsupportedRelationError, "invalid column or direction in order"
                end
              end
            else
              raise UnsupportedRelationError, "SQL fragments are not supported in order"
            end
          end
        end

        def validate_limit_and_offset!(relation)
          limit = relation.respond_to?(:limit_value) ? relation.limit_value : nil
          if !@max_limit.nil?
            if limit.nil?
              raise UnsupportedRelationError, "limit is required (max_limit=#{@max_limit})"
            end
            unless limit.is_a?(Integer) && limit >= 1 && limit <= @max_limit
              raise UnsupportedRelationError, "limit must be an Integer between 1 and #{@max_limit}"
            end
          elsif !limit.nil?
            unless limit.is_a?(Integer) && limit >= 1
              raise UnsupportedRelationError, "limit must be a positive Integer"
            end
          end

          offset = relation.respond_to?(:offset_value) ? relation.offset_value : nil
          if !offset.nil?
            unless offset.is_a?(Integer) && offset >= 0
              raise UnsupportedRelationError, "offset must be a non-negative Integer"
            end
          end
        end

        def arel_attribute?(node)
          node.class.name == "Arel::Attributes::Attribute"
        end

        def valid_arel_attribute?(attr, table_name)
          return false unless IDENTIFIER_PATTERN.match?(attr.name.to_s)
          return true if table_name.nil? || table_name.empty?

          rel = attr.relation
          rel_name = rel.respond_to?(:name) ? rel.name.to_s : nil
          rel_name == table_name
        end

        def active_model_attribute?(node)
          node.class.ancestors.any? { |a| a.name == "ActiveModel::Attribute" }
        end

        def safe_scalar_value?(val)
          val.nil? ||
            val == true ||
            val == false ||
            val.is_a?(Integer) ||
            val.is_a?(Float) ||
            (defined?(::BigDecimal) && val.is_a?(::BigDecimal)) ||
            val.instance_of?(String) ||
            val.is_a?(Symbol) ||
            val.is_a?(Time) ||
            val.is_a?(Date)
        end

        def compile_sql(relation)
          sql = relation.to_sql.to_s.strip
          if sql.empty?
            raise UnsupportedRelationError, "relation produced empty SQL"
          end

          sql
        end

        def execute_sql(sql, token:, why:, headers:, min_lsn: nil, request_id: nil)
          req = build_http_request(
            sql,
            token: token,
            why: why,
            headers: headers,
            min_lsn: min_lsn,
            request_id: request_id,
            accept: "application/json"
          )

          response = with_http(read_timeout: @read_timeout) do |http|
            http.request(req)
          end

          handle_http_error!(response) unless response.code.to_i == 200
          verify_content_type!(response, expected: "application/json")
          parse_rows_json(response.body.to_s)
        rescue SystemCallError, SocketError, IOError, EOFError, Net::OpenTimeout, Net::ReadTimeout, OpenSSL::SSL::SSLError => e
          raise TransportError, "HTTP transport error: #{e.class}: #{e.message}"
        end

        def stream_once(sql, model:, instantiate:, token:, why:, headers:, min_lsn:, request_id:, cancel:, &on_event)
          req = build_http_request(
            sql,
            token: token,
            why: why,
            headers: headers,
            min_lsn: min_lsn,
            request_id: request_id,
            accept: "text/event-stream"
          )

          stopped = catch(:sqlql_stop_stream) do
            with_http(read_timeout: @stream_read_timeout, cancel: cancel) do |http|
              http.request(req) do |response|
                unless response.code.to_i == 200
                  # Consume error body so we can report status + server error message + request_id.
                  error_body = +""
                  response.read_body { |chunk| error_body << chunk }
                  handle_http_error!(response, body_override: error_body)
                end

                verify_content_type!(response, expected: "text/event-stream")
                resp_request_id = response["x-request-id"]

                parser = SSEParser.new
                response.read_body do |chunk|
                  parser.feed(chunk) do |raw_event|
                    dispatch_sse_event(raw_event, model: model, instantiate: instantiate, request_id: resp_request_id, &on_event)
                  end
                end
                parser.finish
              end
            end
            false
          end

          stopped == true
        rescue SystemCallError, SocketError, IOError, EOFError, Net::OpenTimeout, Net::ReadTimeout, OpenSSL::SSL::SSLError => e
          return true if cancel&.cancelled?

          raise TransportError, "SSE transport error: #{e.class}: #{e.message}"
        end

        def dispatch_sse_event(raw_event, model:, instantiate:, request_id:)
          event_name = raw_event[:event]
          case event_name
          when "snapshot", "update"
            payload = parse_json_object(raw_event[:data])
            raw_rows = payload["rows"]
            unless raw_rows.is_a?(Array) && raw_rows.all? { |r| r.is_a?(Hash) }
              raise ProtocolError, "SSE #{event_name} event missing rows array"
            end

            rows = materialize_rows(raw_rows, model: model, instantiate: instantiate)
            event = Event.new(
              type: event_name.to_sym,
              rows: rows,
              subscription_id: payload["subscription_id"],
              request_id: request_id
            )
            yield(rows, event)
          when "error"
            payload = begin
              parse_json_object(raw_event[:data])
            rescue ProtocolError
              { "error" => raw_event[:data] }
            end
            raise ProtocolError, "SSE error event: #{payload['error']}"
          end
        end

        def build_http_request(sql, token:, why:, headers:, min_lsn:, request_id:, accept:)
          effective_token = resolve_token(token)
          effective_why = why.nil? ? @why : why
          use_json = @json_envelope || (!effective_why.nil? && !effective_why.to_s.strip.empty?)

          req_headers = @default_headers.dup
          headers.each { |k, v| req_headers[k.to_s] = v.to_s unless v.nil? }
          req_headers["Accept"] ||= accept
          req_headers["Authorization"] = "Bearer #{effective_token}" unless effective_token.nil? || effective_token.empty?
          req_headers["X-SQLQL-Min-LSN"] = min_lsn.to_s unless min_lsn.nil? || min_lsn.to_s.empty?
          req_headers["X-Request-Id"] = request_id.to_s unless request_id.nil? || request_id.to_s.empty?

          if use_json
            req_headers["Content-Type"] = "application/json; charset=utf-8"
            payload = { "sql" => sql }
            payload["why"] = effective_why.to_s unless effective_why.nil? || effective_why.to_s.strip.empty?
            body = JSON.generate(payload)
          else
            req_headers["Content-Type"] = "application/sql"
            body = sql
          end

          req = Net::HTTPGenericRequest.new(@method, true, true, @uri.request_uri, req_headers)
          req.body = body
          req
        end

        def resolve_token(override)
          source = override.nil? ? @token : override
          return nil if source.nil?

          val = source.respond_to?(:call) ? source.call : source
          val.nil? ? nil : val.to_s
        end

        def with_http(read_timeout:, cancel: nil)
          http = Net::HTTP.new(@uri.host, @uri.port)
          http.use_ssl = (@uri.scheme == "https")
          http.verify_mode = @ssl_verify ? OpenSSL::SSL::VERIFY_PEER : OpenSSL::SSL::VERIFY_NONE if http.use_ssl?
          http.open_timeout = @open_timeout
          http.read_timeout = read_timeout

          http.start
          cancel&.register_closer { shutdown_http(http) }
          # cancel! may have run while connecting, before there was a closer.
          throw(:sqlql_stop_stream, true) if cancel&.cancelled?

          yield http
        ensure
          cancel&.clear_closer
          force_close_http(http) unless http.nil?
        end

        # Called from the cancelling thread. Shuts the connection down without
        # closing it: Net::HTTP silently reconnects when it finds its socket
        # closed or the session finished, which would revive a cancelled stream.
        def shutdown_http(http)
          io = http_io(http)
          io.to_io.shutdown unless io.nil? || io.closed?
        rescue IOError, SystemCallError
          nil
        end

        def http_io(http)
          sock = http.instance_variable_get(:@socket)
          sock.respond_to?(:io) ? sock.io : sock
        end

        def force_close_http(http)
          io = http_io(http)
          io.close if io && io.respond_to?(:close) && !io.closed?
        rescue IOError, SystemCallError
          nil
        ensure
          begin
            http.finish if http.started?
          rescue IOError, SystemCallError
            nil
          end
        end

        def handle_http_error!(response, body_override: nil)
          status = response.code.to_i
          request_id = response["x-request-id"]
          raw_body = body_override.nil? ? response.body.to_s : body_override
          error_message = extract_error_message(raw_body)

          error_class = case status
          when 401 then AuthenticationError
          when 403 then AuthorizationError
          when 400, 413, 415, 422 then QueryError
          else HttpError
          end

          raise error_class.new(
            status: status,
            error_message: error_message,
            request_id: request_id,
            body: raw_body
          )
        end

        def extract_error_message(raw_body)
          parsed = JSON.parse(raw_body)
          parsed.is_a?(Hash) && parsed["error"].is_a?(String) ? parsed["error"] : raw_body.strip
        rescue JSON::ParserError
          raw_body.strip
        end

        def verify_content_type!(response, expected:)
          raw = response["content-type"].to_s
          media_type = raw.partition(";").first.strip.downcase
          unless media_type == expected
            raise ProtocolError, "expected Content-Type #{expected}, got #{raw.inspect}"
          end
        end

        def parse_rows_json(raw_body)
          parsed = @decimal_class ? JSON.parse(raw_body, decimal_class: @decimal_class) : JSON.parse(raw_body)
          unless parsed.is_a?(Array) && parsed.all? { |r| r.is_a?(Hash) }
            raise ProtocolError, "expected JSON array of row objects"
          end

          parsed
        rescue JSON::ParserError => e
          raise ProtocolError, "invalid JSON response: #{e.message}"
        end

        def parse_json_object(raw_body)
          parsed = @decimal_class ? JSON.parse(raw_body, decimal_class: @decimal_class) : JSON.parse(raw_body)
          unless parsed.is_a?(Hash)
            raise ProtocolError, "expected JSON object in SSE event"
          end

          parsed
        rescue JSON::ParserError => e
          raise ProtocolError, "invalid JSON in SSE event: #{e.message}"
        end

        def materialize_rows(rows, model:, instantiate:)
          return rows unless instantiate

          rows.map do |row|
            record = model.instantiate(row)
            record.readonly! if record.respond_to?(:readonly!)
            record
          end
        end

        def monotonic_now
          Process.clock_gettime(Process::CLOCK_MONOTONIC)
        end

        def sleep_with_cancel(seconds, cancel)
          return if seconds.nil? || seconds <= 0

          deadline = monotonic_now + seconds
          while monotonic_now < deadline
            return if cancel&.cancelled?

            sleep(0.01)
          end
        end
      end
    end
  end
end
