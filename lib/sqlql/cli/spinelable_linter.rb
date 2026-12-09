# frozen_string_literal: true

require "prism"

module SQLQL
  module CLI
    class SpinelableLinter
      FORBIDDEN_METAPRO_METHODS = %i[
        eval
        instance_eval
        class_eval
        module_eval
        binding
        send
        public_send
        __send__
        define_method
        define_singleton_method
        method_missing
        respond_to_missing?
        const_get
        const_set
        const_missing
        remove_method
        undef_method
        instance_variable_get
        instance_variable_set
        extend
      ].freeze

      FORBIDDEN_CONSTANTS = %i[
        ObjectSpace
        TracePoint
      ].freeze

      CORE_PATH_PATTERN = %r{(?:\A|/)lib/sqlql/core(?:/|\z)}

      def self.core_path?(path)
        CORE_PATH_PATTERN.match?(path.to_s.tr("\\", "/"))
      end

      Violation = Data.define(:path, :line, :severity, :rule, :message)

      class Report
        attr_reader :violations

        def initialize(violations)
          @violations = violations
        end

        def error_count
          @violations.count { |v| v.severity == :error }
        end

        def warning_count
          @violations.count { |v| v.severity == :warning }
        end

        def failed?
          error_count > 0
        end
      end

      class Visitor < Prism::Visitor
        attr_reader :violations

        def initialize(path:, check_external_requires:)
          @path = path
          @check_external_requires = check_external_requires
          @violations = []
        end

        def visit_call_node(node)
          name = node.name
          line = node.location.start_line

          if FORBIDDEN_METAPRO_METHODS.include?(name)
            add(:error, "Spinelable/Metaprogramming", line, "Forbidden dynamic method call: `#{name}`")
          elsif name == :require || name == :require_relative || name == :load
            check_require_call(node, line)
          elsif name == :new && node.receiver.is_a?(Prism::ConstantReadNode) && node.receiver.name == :Struct
            add(:error, "Spinelable/StructNew", line, "Avoid `Struct.new`; define an explicit class instead")
          end

          super
        end

        def visit_constant_read_node(node)
          if FORBIDDEN_CONSTANTS.include?(node.name)
            add(:error, "Spinelable/Reflection", node.location.start_line, "Forbidden runtime introspection constant: `#{node.name}`")
          end
          super
        end

        def visit_singleton_class_node(node)
          add(:error, "Spinelable/SingletonClass", node.location.start_line, "Avoid singleton class (`class << ...`); use `def self.method`")
          super
        end

        def visit_assoc_splat_node(node)
          add(:error, "Spinelable/DynamicKeywordSplat", node.location.start_line, "Avoid dynamic keyword splat (`**hash`); pass typed objects or explicit keywords")
          super
        end

        def visit_block_argument_node(node)
          if node.expression.is_a?(Prism::SymbolNode)
            add(:warning, "Spinelable/SymbolToProc", node.location.start_line, "Prefer explicit block over `&:#{node.expression.unescaped}`")
          end
          super
        end

        private

        def check_require_call(node, line)
          args = node.arguments&.arguments
          first = args&.first
          unless first.is_a?(Prism::StringNode)
            add(:error, "Spinelable/DynamicRequire", line, "`#{node.name}` argument must be a string literal")
            return
          end

          if @check_external_requires && node.name == :require
            add(:error, "Spinelable/CoreBoundary", line, "Core must not require external library `#{first.unescaped}`; move to adapters/")
          end
        end

        def add(severity, rule, line, message)
          @violations << Violation.new(path: @path, line: line, severity: severity, rule: rule, message: message)
        end
      end

      def lint_source(source, path: "(inline)", check_external_requires: true)
        parsed = Prism.parse(source)
        visitor = Visitor.new(path: path, check_external_requires: check_external_requires)
        parsed.value.accept(visitor)
        Report.new(visitor.violations)
      end

      def lint_files(paths, check_external_requires: :auto)
        all_violations = []
        paths.each do |path|
          source = File.read(path)
          check_boundary = if check_external_requires == :auto
            self.class.core_path?(path)
          else
            check_external_requires
          end
          report = lint_source(source, path: path, check_external_requires: check_boundary)
          all_violations.concat(report.violations)
        end
        Report.new(all_violations)
      end
    end
  end
end
