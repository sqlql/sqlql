# frozen_string_literal: true

require "date"

module SQLQL
  module Adapters
    module Arrow
      # Schema selection and encoding must agree on the UTC-adjusted value.
      # nil means valid PG data outside the corresponding Arrow type.
      module Temporal
        EPOCH = Date.new(1970, 1, 1, Date::GREGORIAN)
        DATE = /(?<year>\d{4,7})-(?<month>\d\d)-(?<day>\d\d)/
        CLOCK = /(?<hour>\d\d):(?<minute>\d\d):(?<second>\d\d)(?:\.(?<fraction>\d+))?/
        OFFSET = /(?<sign>[+-])(?<hours>\d\d)(?::?(?<minutes>\d\d)(?::?(?<seconds>\d\d))?)?/
        DATE_RE = /\A#{DATE}(?<bc> BC)?\z/i
        TIME_RE = /\A#{CLOCK}\z/
        TIMESTAMP_RE = /\A#{DATE}[ T]#{CLOCK}(?:Z|#{OFFSET})?(?<bc> BC)?\z/i

        def self.convert(kind, value)
          if kind == :timestamp_us && value.is_a?(Time)
            return timestamp(value.tv_sec * 1_000_000 + value.tv_usec)
          end
          if kind == :date32 && value.is_a?(Date)
            days = value.jd - EPOCH.jd
            return days if days.between?(-2**31, 2**31 - 1)
            return nil
          end

          text = value.to_s.strip
          return nil if kind != :time64_us && /\A[+-]?infinity\z/i.match?(text)

          if kind == :time64_us
            return nil if /\A24:00:00(?:\.0+)?\z/.match?(text)
            return clock(TIME_RE.match(text))
          end

          m = (kind == :date32 ? DATE_RE : TIMESTAMP_RE).match(text)
          raise EncodeError, "invalid date or timestamp" unless m && m[:year].to_i > 0

          year = m[:year].to_i
          year = 1 - year if m[:bc]
          days = Date.new(year, m[:month].to_i, m[:day].to_i, Date::GREGORIAN).jd - EPOCH.jd
          return days.between?(-2**31, 2**31 - 1) ? days : nil if kind == :date32

          offset = m[:hours].to_i * 3600 + m[:minutes].to_i * 60 + m[:seconds].to_i
          offset = -offset if m[:sign] == "-"
          timestamp((days * 86_400 - offset) * 1_000_000 + clock(m))
        rescue Date::Error
          raise EncodeError, "invalid date or timestamp"
        end

        def self.timestamp(us)
          us if us.between?(Types::INT64_MIN, Types::INT64_MAX)
        end

        def self.clock(m)
          unless m && m[:hour].to_i < 24 && m[:minute].to_i < 60 && m[:second].to_i < 60
            raise EncodeError, "invalid time"
          end

          seconds = m[:hour].to_i * 3600 + m[:minute].to_i * 60 + m[:second].to_i
          seconds * 1_000_000 + m[:fraction].to_s[0, 6].ljust(6, "0").to_i
        end
      end
    end
  end
end
