# frozen_string_literal: true

require "uri"
require_relative "../arrow"

module SQLQL
  module Adapters
    module Rack
      # Resolves response format (`:json`, `:arrow_stream`, `:arrow_file`) for
      # read endpoints from explicit `?format=` / JSON body `"format"` parameters
      # and RFC 9110 `Accept` content negotiation.
      module FormatNegotiator
        FORMAT_ALIASES = {
          "json" => :json,
          "arrow" => :arrow_stream,
          "arrow-stream" => :arrow_stream,
          "arrows" => :arrow_stream,
          "arrow-file" => :arrow_file,
          "feather" => :arrow_file
        }.freeze

        CANDIDATES = [
          { format: :json, type: "application", subtype: "json", priority: 0 },
          { format: :arrow_stream, type: "application", subtype: "vnd.apache.arrow.stream", priority: 1 },
          { format: :arrow_file, type: "application", subtype: "vnd.apache.arrow.file", priority: 2 }
        ].freeze

        ARROW_FORMATS = %i[arrow_stream arrow_file].freeze

        def self.resolve_live_query(env, body_format: nil)
          explicit = resolve_explicit(env, body_format: body_format)
          return explicit if explicit[:error]

          if !explicit[:format].nil?
            if arrow_format?(explicit[:format])
              return { status: 406, error: "Arrow format is not supported for EMIT CHANGES live queries" }
            end
            return { format: :sse }
          end

          accept = env["HTTP_ACCEPT"].to_s.strip
          return { format: :sse } if accept.empty?

          ranges = parse_accept(accept)
          return { format: :sse } if ranges.empty?

          sse_q = best_match_q(ranges, "text", "event-stream")
          return { format: :sse } if !sse_q.nil? && sse_q > 0.0

          arrow_stream_q = best_match_q(ranges, "application", "vnd.apache.arrow.stream")
          arrow_file_q = best_match_q(ranges, "application", "vnd.apache.arrow.file")
          if (!arrow_stream_q.nil? && arrow_stream_q > 0.0) || (!arrow_file_q.nil? && arrow_file_q > 0.0)
            return { status: 406, error: "Arrow format is not supported for EMIT CHANGES live queries" }
          end

          { format: :sse }
        end

        def self.resolve_explicit(env, body_format: nil)
          query_format_raw = extract_query_format(env["QUERY_STRING"])

          query_fmt = nil
          unless query_format_raw.nil?
            query_fmt = FORMAT_ALIASES[query_format_raw.downcase]
            return { status: 400, error: "unsupported format: #{query_format_raw}" } if query_fmt.nil?
          end

          body_fmt = nil
          unless body_format.nil?
            return { status: 400, error: "format must be a string" } unless body_format.is_a?(String)

            stripped = body_format.strip
            unless stripped.empty?
              body_fmt = FORMAT_ALIASES[stripped.downcase]
              return { status: 400, error: "unsupported format: #{stripped}" } if body_fmt.nil?
            end
          end

          if !query_fmt.nil? && !body_fmt.nil? && query_fmt != body_fmt
            return { status: 400, error: "conflicting format parameters" }
          end

          { format: query_fmt || body_fmt }
        end

        def self.resolve(env, body_format: nil)
          explicit = resolve_explicit(env, body_format: body_format)
          return explicit if explicit[:error]
          return { format: explicit[:format], explicit: true } unless explicit[:format].nil?

          negotiate_accept(env["HTTP_ACCEPT"])
        end

        def self.arrow_format?(format)
          ARROW_FORMATS.include?(format)
        end

        def self.extract_query_format(query_string)
          return nil if query_string.nil? || query_string.empty?

          URI.decode_www_form(query_string).each do |k, v|
            next unless k == "format"

            stripped = v.to_s.strip
            return stripped unless stripped.empty?
          end
          nil
        rescue ArgumentError
          nil
        end

        def self.negotiate_accept(accept_header)
          raw = accept_header.to_s.strip
          return { format: :json, explicit: false } if raw.empty?

          ranges = parse_accept(raw)
          return { format: :json, explicit: false } if ranges.empty?

          best = nil
          CANDIDATES.each do |cand|
            matched = best_match(ranges, cand[:type], cand[:subtype])
            next if matched.nil? || matched[:q] <= 0.0

            score = [matched[:q], matched[:specificity], -cand[:priority]]
            if best.nil? || (score <=> best[:score]) > 0
              best = { format: cand[:format], score: score }
            end
          end

          if best.nil?
            return {
              status: 406,
              error: "not acceptable: supported media types are application/json, #{Arrow::STREAM_MEDIA_TYPE}, #{Arrow::FILE_MEDIA_TYPE}"
            }
          end

          { format: best[:format], explicit: false }
        end

        def self.parse_accept(header)
          ranges = []
          header.split(",").each do |part|
            segments = part.split(";").map { |s| s.strip }
            media = segments.shift.to_s.downcase
            next if media.empty?

            type, subtype = media.split("/", 2)
            next if type.nil? || subtype.nil? || type.empty? || subtype.empty?

            q = 1.0
            param_count = 0
            valid = true
            segments.each do |seg|
              next if seg.empty?

              k, v = seg.split("=", 2)
              next if k.nil? || v.nil?

              k_down = k.strip.downcase
              v_str = v.strip
              if k_down == "q"
                if /\A(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?)\z/.match?(v_str)
                  q = v_str.to_f
                else
                  valid = false
                end
                break
              else
                param_count += 1
              end
            end
            next unless valid

            ranges << { type: type, subtype: subtype, q: q, param_count: param_count }
          end
          ranges
        end

        def self.best_match(ranges, target_type, target_subtype)
          chosen = nil
          ranges.each do |r|
            spec = if r[:type] == target_type && r[:subtype] == target_subtype
              3 + (r[:param_count] > 0 ? 1 : 0)
            elsif r[:type] == target_type && r[:subtype] == "*"
              2
            elsif r[:type] == "*" && r[:subtype] == "*"
              1
            else
              0
            end
            next if spec == 0

            if chosen.nil? || spec > chosen[:specificity] || (spec == chosen[:specificity] && r[:q] > chosen[:q])
              chosen = { specificity: spec, q: r[:q] }
            end
          end
          chosen
        end

        def self.best_match_q(ranges, target_type, target_subtype)
          m = best_match(ranges, target_type, target_subtype)
          m ? m[:q] : nil
        end
      end
    end
  end
end
