# frozen_string_literal: true

require_relative "../core/engine"

module SQLQL
  module Adapters
    # Protocol-agnostic invocation path for Query and Command.
    #
    # Core::Engine already validates, authorizes and executes without knowing
    # the transport. What each transport still repeated is the step around it:
    # turning an authenticated caller plus operation parameters into a Core
    # request, the read-your-writes LSN handling, and classifying the engine
    # response. Dispatcher owns that step, so a wire protocol only has to
    # decode its own envelope and encode an Outcome.
    module Invocation
      # What an invocation produced, independent of how it is put on the wire.
      class Outcome
        KINDS = %i[ok confirmation_required error].freeze

        attr_reader :kind, :status, :rows, :result, :lsn, :confirmation_token, :preview, :error

        def initialize(kind:, status:, rows: nil, result: nil, lsn: nil, confirmation_token: nil, preview: nil, error: nil)
          raise ArgumentError, "unknown outcome kind: #{kind.inspect}" unless KINDS.include?(kind)

          @kind = kind
          @status = status
          @rows = rows
          @result = result
          @lsn = lsn
          @confirmation_token = confirmation_token
          @preview = preview
          @error = error
        end

        def ok?
          @kind == :ok
        end

        def confirmation_required?
          @kind == :confirmation_required
        end

        def error?
          @kind == :error
        end
      end

      class Dispatcher
        # executor: the read/write executor, when it supports `with_min_lsn`
        # and `last_write_lsn` (see Adapters::Pg::Executor).
        def initialize(engine:, executor: nil)
          @engine = engine
          @executor = executor
        end

        # auth: { context:, role:, actor:, acting_for: } as produced by the
        # transport's authentication step. `why` is untrusted audit input.
        def query(sql:, auth:, request_id:, why: nil, min_lsn: nil)
          request = Core::QueryRequest.new(
            sql: sql,
            context: auth[:context],
            role: auth[:role],
            actor: auth[:actor],
            acting_for: auth[:acting_for],
            why: why,
            request_id: request_id,
            min_lsn: min_lsn
          )

          response = if !min_lsn.nil? && !@executor.nil? && @executor.respond_to?(:with_min_lsn)
            @executor.with_min_lsn(min_lsn) { @engine.execute_query(request) }
          else
            @engine.execute_query(request)
          end

          if response.ok?
            Outcome.new(kind: :ok, status: 200, rows: response.rows)
          else
            Outcome.new(kind: :error, status: response.status, error: response.error)
          end
        end

        def command(name:, auth:, request_id:, args: {}, why: nil, confirmation_token: nil)
          request = Core::CommandRequest.new(
            name: name,
            args: args,
            context: auth[:context],
            role: auth[:role],
            actor: auth[:actor],
            acting_for: auth[:acting_for],
            why: why,
            request_id: request_id,
            confirmation_token: confirmation_token
          )

          response = @engine.execute_command(request)
          if response.ok?
            lsn = response.lsn
            lsn = @executor.last_write_lsn if lsn.nil? && !@executor.nil? && @executor.respond_to?(:last_write_lsn)
            Outcome.new(kind: :ok, status: 200, result: response.result, lsn: lsn)
          elsif response.confirmation_required?
            Outcome.new(
              kind: :confirmation_required,
              status: 202,
              confirmation_token: response.confirmation_token,
              preview: response.preview
            )
          else
            Outcome.new(kind: :error, status: response.status, error: response.error)
          end
        end
      end
    end
  end
end
