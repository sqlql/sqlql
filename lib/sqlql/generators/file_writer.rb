# frozen_string_literal: true

require "fileutils"

module SQLQL
  module Generators
    module FileWriter
      def self.create(root, files)
        targets = files.transform_keys { |name| File.join(root, name) }
        conflict = targets.each_key.find { |path| File.exist?(path) || File.symlink?(path) }
        raise ArgumentError, "refusing to overwrite #{conflict}" if conflict

        targets.each do |path, content|
          FileUtils.mkdir_p(File.dirname(path))
          # Exclusive creation also protects files created after the preflight.
          File.open(path, "wx") { |file| file.write(content) }
        rescue Errno::EEXIST
          raise ArgumentError, "refusing to overwrite #{path}"
        end
        targets.keys
      end
    end
  end
end
