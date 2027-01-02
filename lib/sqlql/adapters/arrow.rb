# frozen_string_literal: true

require_relative "arrow/types"
require_relative "arrow/flatbuffers"
require_relative "arrow/ipc_encoder"
require_relative "arrow/ipc_decoder"

module SQLQL
  module Adapters
    module Arrow
      STREAM_MEDIA_TYPE = "application/vnd.apache.arrow.stream"
      FILE_MEDIA_TYPE = "application/vnd.apache.arrow.file"

      class Error < StandardError; end
      class EncodeError < Error; end
      class DecodeError < Error; end

      def self.encode_stream(tabular, batch_size: IPCEncoder::DEFAULT_BATCH_SIZE, metadata: nil)
        IPCEncoder.new(batch_size: batch_size).encode_stream(tabular, metadata: metadata)
      end

      def self.encode_file(tabular, batch_size: IPCEncoder::DEFAULT_BATCH_SIZE, metadata: nil)
        IPCEncoder.new(batch_size: batch_size).encode_file(tabular, metadata: metadata)
      end

      # limits: max_rows: / max_cells:, see IPCDecoder.
      def self.decode_stream(bytes, **limits)
        IPCDecoder.new(**limits).decode_stream(bytes)
      end

      def self.decode_file(bytes, **limits)
        IPCDecoder.new(**limits).decode_file(bytes)
      end
    end
  end
end
