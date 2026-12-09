# frozen_string_literal: true

module SQLQL
  module Core
    module Parser
      class ParseError < StandardError; end

      class TableRef
        attr_reader :name, :schema, :alias_name

        def initialize(name:, schema: nil, alias_name: nil)
          @name = name
          @schema = schema
          @alias_name = alias_name
        end

        def schema_qualified?
          !@schema.nil? && !@schema.empty?
        end
      end

      class ColumnRef
        attr_reader :table, :column

        def initialize(column:, table: nil)
          @table = table
          @column = column
        end
      end

      class CteDef
        attr_reader :name, :query

        def initialize(name:, query:)
          @name = name
          @query = query
        end
      end

      class SelectTarget
        attr_reader :kind, :table, :column, :alias_name, :func_name, :literal_type

        def initialize(kind:, table: nil, column: nil, alias_name: nil, func_name: nil, literal_type: nil)
          @kind = kind
          @table = table
          @column = column
          @alias_name = alias_name
          @func_name = func_name
          @literal_type = literal_type
        end
      end

      # Typed representation of a SQL statement / SELECT subtree.
      # Adapters translate parser-specific ASTs into this structure so Core
      # never walks untyped arbitrary JSON hashes.
      class SelectNode
        attr_reader :cte_defs, :table_refs, :column_refs, :select_targets, :children

        def initialize(select: true, recursive_cte: false, cte_defs: [], table_refs: [], column_refs: [], select_targets: [], children: [])
          @select = select
          @recursive_cte = recursive_cte
          @cte_defs = cte_defs
          @table_refs = table_refs
          @column_refs = column_refs
          @select_targets = select_targets
          @children = children
        end

        def select?
          @select
        end

        def recursive_cte?
          @recursive_cte
        end
      end

      class ParsedQuery
        attr_reader :statement_count, :root

        def initialize(statement_count:, root:)
          @statement_count = statement_count
          @root = root
        end
      end
    end
  end
end
