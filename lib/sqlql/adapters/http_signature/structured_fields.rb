# frozen_string_literal: true

require "strscan"
require_relative "error"

module SQLQL
  module Adapters
    module HTTPSignature
      # Minimal, strict Structured Field Values (RFC 8941) support: just the
      # Dictionary subset that Signature-Input, Signature (RFC 9421) and
      # Content-Digest (RFC 9530) need. Anything outside that subset
      # (decimals, dates, display strings, top-level lists) is rejected rather
      # than guessed at, so a signature never verifies over a value this
      # parser only half understood.
      module StructuredFields
        class ParseError < Error
          def initialize(message = "malformed structured field")
            super(:malformed, message)
          end
        end

        Token = Data.define(:value)
        ByteSequence = Data.define(:bytes)
        # params are ordered [key, bare value] pairs; order is significant
        # because it is part of what gets signed.
        Item = Data.define(:value, :params)
        InnerList = Data.define(:items, :params)

        KEY = /[a-z*][a-z0-9_\-.*]*/
        TOKEN = %r{[A-Za-z*][!#$%&'*+\-.^_`|~0-9A-Za-z:/]*}
        INTEGER = /-?\d+/
        MAX_INTEGER_DIGITS = 15
        STRING_BODY = /(?:[\x20\x21\x23-\x5B\x5D-\x7E]|\\["\\])*/
        BASE64 = %r{[A-Za-z0-9+/=]*}

        module_function

        # Returns Hash{String => Item | InnerList}. A later duplicate key
        # replaces an earlier one, as RFC 8941 Section 4.2.2 specifies.
        def parse_dictionary(input)
          raise ParseError unless input.is_a?(String) && input.ascii_only?

          scanner = StringScanner.new(input)
          scanner.skip(/ */)
          raise ParseError if scanner.eos?

          dictionary = {}
          loop do
            key = scanner.scan(KEY) || raise(ParseError)
            dictionary[key] = if scanner.skip(/=/)
              parse_item_or_inner_list(scanner)
            else
              Item.new(value: true, params: parse_params(scanner))
            end

            scanner.skip(/[ \t]*/)
            break if scanner.eos?

            scanner.skip(/,/) || raise(ParseError)
            scanner.skip(/[ \t]*/)
            raise ParseError if scanner.eos?
          end
          dictionary
        end

        def serialize_inner_list(inner_list)
          items = inner_list.items.map { |item| serialize_item(item) }
          "(#{items.join(' ')})#{serialize_params(inner_list.params)}"
        end

        def serialize_item(item)
          "#{serialize_bare_item(item.value)}#{serialize_params(item.params)}"
        end

        def serialize_params(params)
          params.map do |key, value|
            value == true ? ";#{key}" : ";#{key}=#{serialize_bare_item(value)}"
          end.join
        end

        def serialize_bare_item(value)
          case value
          when Integer
            value.to_s
          when String
            %("#{value.gsub(/[\\"]/) { |char| "\\#{char}" }}")
          when Token
            value.value
          when ByteSequence
            ":#{[value.bytes].pack('m0')}:"
          when true
            "?1"
          when false
            "?0"
          else
            raise Error.new(:malformed, "unsupported structured field value")
          end
        end

        def parse_item_or_inner_list(scanner)
          return parse_inner_list(scanner) if scanner.peek(1) == "("

          Item.new(value: parse_bare_item(scanner), params: parse_params(scanner))
        end

        def parse_inner_list(scanner)
          scanner.skip(/\(/) || raise(ParseError)
          items = []
          loop do
            scanner.skip(/ */)
            break if scanner.skip(/\)/)

            items << Item.new(value: parse_bare_item(scanner), params: parse_params(scanner))
            raise ParseError unless [" ", ")"].include?(scanner.peek(1))
          end
          InnerList.new(items: items, params: parse_params(scanner))
        end

        def parse_params(scanner)
          params = []
          while scanner.skip(/;/)
            scanner.skip(/ */)
            key = scanner.scan(KEY) || raise(ParseError)
            value = scanner.skip(/=/) ? parse_bare_item(scanner) : true
            params.reject! { |existing, _| existing == key }
            params << [key, value]
          end
          params
        end

        def parse_bare_item(scanner)
          case scanner.peek(1)
          when '"'
            parse_string(scanner)
          when ":"
            parse_byte_sequence(scanner)
          when "?"
            parse_boolean(scanner)
          when /[-0-9]/
            parse_integer(scanner)
          else
            Token.new(value: scanner.scan(TOKEN) || raise(ParseError))
          end
        end

        def parse_string(scanner)
          scanner.skip(/"/)
          body = scanner.scan(STRING_BODY)
          scanner.skip(/"/) || raise(ParseError)
          body.gsub(/\\(["\\])/, '\1')
        end

        def parse_byte_sequence(scanner)
          scanner.skip(/:/)
          encoded = scanner.scan(BASE64)
          scanner.skip(/:/) || raise(ParseError)
          ByteSequence.new(bytes: decode_base64(encoded))
        end

        def decode_base64(encoded)
          unpadded = encoded.delete("=")
          raise ParseError if unpadded.length % 4 == 1 || encoded.index("=")&.<(unpadded.length)

          "#{unpadded}#{'=' * ((4 - (unpadded.length % 4)) % 4)}".unpack1("m0")
        rescue ArgumentError
          raise ParseError
        end

        def parse_boolean(scanner)
          return true if scanner.skip(/\?1/)
          return false if scanner.skip(/\?0/)

          raise ParseError
        end

        def parse_integer(scanner)
          digits = scanner.scan(INTEGER) || raise(ParseError)
          raise ParseError if scanner.peek(1) == "." || digits.delete("-").length > MAX_INTEGER_DIGITS

          digits.to_i
        end
      end
    end
  end
end
