# frozen_string_literal: true

module SQLQL
  module Core
    # Safe SQL literal quoting for policy lambdas.
    # Assumes PostgreSQL standard_conforming_strings = on (default).
    module Quoting
      def self.literal(value)
        case value
        when Integer, Float
          value.to_s
        when true
          "TRUE"
        when false
          "FALSE"
        when nil
          "NULL"
        else
          "'#{value.to_s.gsub("'", "''")}'"
        end
      end
    end
  end
end
