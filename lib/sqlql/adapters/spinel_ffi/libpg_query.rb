# frozen_string_literal: true

require "json"
require_relative "../../core/parser"

module SQLQL
  module Adapters
    module SpinelFFI
      # Translates `libpg_query` JSON parse trees into `SQLQL::Core::Parser::ParsedQuery`
      # without any CRuby `pg_query` gem or protobuf runtime dependency.
      class ASTTranslator
        def translate_json(json_str)
          tree = JSON.parse(json_str)
          stmts = tree.is_a?(Hash) && tree["stmts"].is_a?(Array) ? tree["stmts"] : []
          root = stmts.empty? ? nil : build_stmt_node(stmts[0]["stmt"])

          Core::Parser::ParsedQuery.new(
            statement_count: stmts.length,
            root: root
          )
        rescue JSON::ParserError => e
          raise Core::Parser::ParseError, e.message
        end

        private

        def build_stmt_node(stmt_hash)
          if stmt_hash.is_a?(Hash) && stmt_hash.key?("SelectStmt")
            build_select_node(stmt_hash["SelectStmt"])
          else
            Core::Parser::SelectNode.new(select: false)
          end
        end

        def build_select_node(select_hash)
          with_clause = select_hash["withClause"]
          recursive_cte = with_clause.is_a?(Hash) && with_clause["recursive"] == true

          cte_defs = []
          if with_clause.is_a?(Hash) && with_clause["ctes"].is_a?(Array)
            with_clause["ctes"].each do |cte_entry|
              cte = cte_entry.is_a?(Hash) ? cte_entry["CommonTableExpr"] : nil
              next unless cte.is_a?(Hash)

              name = cte["ctename"]
              next if name.nil?

              query_node = cte.key?("ctequery") ? build_stmt_node(cte["ctequery"]) : nil
              cte_defs << Core::Parser::CteDef.new(name: name, query: query_node)
            end
          end

          table_refs = []
          column_refs = []
          children = []

          select_hash.each do |key, val|
            next if key == "withClause"

            if (key == "larg" || key == "rarg") && val.is_a?(Hash)
              children << build_select_node(val)
            else
              walk_body(val, table_refs, column_refs, children)
            end
          end

          Core::Parser::SelectNode.new(
            select: true,
            recursive_cte: recursive_cte,
            cte_defs: cte_defs,
            table_refs: table_refs,
            column_refs: column_refs,
            children: children
          )
        end

        def walk_body(node, table_refs, column_refs, children)
          if node.is_a?(Hash)
            if node.key?("SelectStmt")
              children << build_select_node(node["SelectStmt"])
            elsif node.key?("RangeVar")
              rv = node["RangeVar"]
              if rv.is_a?(Hash) && !rv["relname"].nil?
                alias_hash = rv["alias"]
                alias_name = alias_hash.is_a?(Hash) ? alias_hash["aliasname"] : nil
                table_refs << Core::Parser::TableRef.new(
                  name: rv["relname"],
                  schema: rv["schemaname"],
                  alias_name: alias_name
                )
              end
            elsif node.key?("ColumnRef")
              extract_column_ref(node["ColumnRef"], column_refs)
            else
              node.each_value { |v| walk_body(v, table_refs, column_refs, children) }
            end
          elsif node.is_a?(Array)
            node.each { |v| walk_body(v, table_refs, column_refs, children) }
          end
        end

        def extract_column_ref(cref_hash, column_refs)
          return unless cref_hash.is_a?(Hash) && cref_hash["fields"].is_a?(Array)

          parts = []
          cref_hash["fields"].each do |field|
            next unless field.is_a?(Hash)

            str_node = field["String"]
            sval = str_node.is_a?(Hash) ? str_node["sval"] : nil
            parts << sval unless sval.nil?
          end

          return if parts.empty?

          if parts.length == 1
            column_refs << Core::Parser::ColumnRef.new(column: parts[0])
          else
            column_refs << Core::Parser::ColumnRef.new(table: parts[parts.length - 2], column: parts[parts.length - 1])
          end
        end
      end

      # Spinel FFI wrapper around `libpg_query` (`pg_query_parse`).
      # When linked with libpg_query via `ffi_lib "pg_query"`, parses SQL directly
      # in a Spinel native binary with zero CRuby gem dependencies.
      class LibpgQueryParser
        def initialize(parse_json_fn: nil)
          @parse_json_fn = parse_json_fn
          @translator = ASTTranslator.new
        end

        def parse(sql)
          if @parse_json_fn.nil?
            raise Core::Parser::ParseError, "libpg_query parse function not configured"
          end

          json_ast = @parse_json_fn.call(sql)
          @translator.translate_json(json_ast)
        end
      end
    end
  end
end
