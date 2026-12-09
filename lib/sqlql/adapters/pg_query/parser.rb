# frozen_string_literal: true

require "json"
require "pg_query"
require_relative "../../core/parser"

module SQLQL
  module Adapters
    module PgQuery
      class Parser
        def parse(sql)
          parsed = ::PgQuery.parse(sql)
          stmts = parsed.tree.stmts
          root = stmts.empty? ? nil : build_stmt_node(JSON.parse(stmts.first.stmt.to_json))

          Core::Parser::ParsedQuery.new(
            statement_count: stmts.length,
            root: root
          )
        rescue ::PgQuery::ParseError => e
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
              cte = cte_entry["CommonTableExpr"]
              next unless cte.is_a?(Hash)

              name = cte["ctename"]
              next if name.nil?

              query_node = cte.key?("ctequery") ? build_stmt_node(cte["ctequery"]) : nil
              cte_defs << Core::Parser::CteDef.new(name: name, query: query_node)
            end
          end

          table_refs = []
          column_refs = []
          select_targets = extract_select_targets(select_hash["targetList"])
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
            select_targets: select_targets,
            children: children
          )
        end

        def walk_body(node, table_refs, column_refs, children)
          case node
          when Hash
            if node.key?("SelectStmt")
              children << build_select_node(node["SelectStmt"])
            elsif node.key?("RangeVar")
              rv = node["RangeVar"]
              if rv.is_a?(Hash) && rv["relname"]
                table_refs << Core::Parser::TableRef.new(
                  name: rv["relname"],
                  schema: rv["schemaname"],
                  alias_name: rv.dig("alias", "aliasname")
                )
              end
            elsif node.key?("ColumnRef")
              extract_column_ref(node["ColumnRef"], column_refs)
            else
              node.each_value { |v| walk_body(v, table_refs, column_refs, children) }
            end
          when Array
            node.each { |v| walk_body(v, table_refs, column_refs, children) }
          end
        end

        def extract_column_ref(cref_hash, column_refs)
          return unless cref_hash.is_a?(Hash) && cref_hash["fields"].is_a?(Array)

          parts = []
          cref_hash["fields"].each do |field|
            next unless field.is_a?(Hash)

            sval = field.dig("String", "sval")
            parts << sval unless sval.nil?
          end

          return if parts.empty?

          if parts.length == 1
            column_refs << Core::Parser::ColumnRef.new(column: parts[0])
          else
            column_refs << Core::Parser::ColumnRef.new(table: parts[-2], column: parts[-1])
          end
        end

        def extract_select_targets(target_list)
          return [] unless target_list.is_a?(Array)

          targets = []
          target_list.each do |entry|
            rt = entry.is_a?(Hash) ? entry["ResTarget"] : nil
            next unless rt.is_a?(Hash)

            alias_name = rt["name"]
            alias_name = nil if alias_name.is_a?(String) && alias_name.empty?
            val = rt["val"]
            next unless val.is_a?(Hash)

            if val.key?("ColumnRef")
              targets << parse_column_target(val["ColumnRef"], alias_name)
            elsif val.key?("FuncCall")
              fc = val["FuncCall"]
              fname = extract_func_name(fc)
              targets << Core::Parser::SelectTarget.new(kind: :func, func_name: fname, alias_name: alias_name)
            elsif val.key?("A_Const")
              lit_type = extract_const_type(val["A_Const"])
              targets << Core::Parser::SelectTarget.new(kind: :literal, literal_type: lit_type, alias_name: alias_name)
            else
              targets << Core::Parser::SelectTarget.new(kind: :unknown, alias_name: alias_name)
            end
          end
          targets.compact
        end

        def parse_column_target(cref, alias_name)
          fields = cref.is_a?(Hash) ? cref["fields"] : nil
          return nil unless fields.is_a?(Array)

          has_star = fields.any? { |f| f.is_a?(Hash) && f.key?("A_Star") }
          parts = []
          fields.each do |f|
            next unless f.is_a?(Hash)

            sval = f.dig("String", "sval")
            parts << sval unless sval.nil?
          end

          if has_star
            if parts.empty?
              Core::Parser::SelectTarget.new(kind: :star)
            else
              Core::Parser::SelectTarget.new(kind: :table_star, table: parts.last)
            end
          elsif parts.length == 1
            Core::Parser::SelectTarget.new(kind: :column, column: parts[0], alias_name: alias_name)
          elsif parts.length >= 2
            Core::Parser::SelectTarget.new(kind: :column, table: parts[-2], column: parts[-1], alias_name: alias_name)
          end
        end

        def extract_func_name(fc)
          return nil unless fc.is_a?(Hash) && fc["funcname"].is_a?(Array)

          names = fc["funcname"].filter_map { |f| f.is_a?(Hash) ? f.dig("String", "sval") : nil }
          names.last
        end

        def extract_const_type(aconst)
          return "unknown" unless aconst.is_a?(Hash)

          if aconst.key?("ival")
            "bigint"
          elsif aconst.key?("fval")
            "numeric"
          elsif aconst.key?("sval")
            "text"
          elsif aconst.key?("boolval")
            "boolean"
          else
            "unknown"
          end
        end
      end
    end
  end
end
