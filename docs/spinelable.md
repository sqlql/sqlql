# Spinelable Coding Conventions

`lib/sqlql/core/` is designed to remain **Spinelable**: plain, statically analyzable Ruby that runs identically on CRuby today and can be AOT-compiled to native binaries (or `wasm32-wasi`) via [`matz/spinel`](https://github.com/matz/spinel).

## Two Zones

| Zone | Path | Rules |
|---|---|---|
| **Core (Spinelable)** | `lib/sqlql/core/**` | Strict Spinelable lint + zero CRuby gem `require`s |
| **Adapters** | `lib/sqlql/adapters/**`, `lib/sqlql/generators/**` | Allowed to use CRuby gems (`pg`, `pg_query`, `rack`, `rails`, `async`) |

## Core Rules (Enforced by `rake lint:spinelable`)

### Errors (Hard Fail)
1. **No dynamic metaprogramming**: `eval`, `instance_eval`, `class_eval`, `module_eval`, `send`, `public_send`, `__send__`, `define_method`, `define_singleton_method`, `method_missing`, `respond_to_missing?`, `const_get`, `const_set`, `const_missing`, `remove_method`, `undef_method`, `instance_variable_get`, `instance_variable_set`, `extend`, `ObjectSpace`, `TracePoint`.
2. **No singleton classes**: `class << obj` / `class << self` (use `def self.foo` instead).
3. **No dynamic `require` / `require_relative` / `load`**: paths must be string literals.
4. **No CRuby-specific external `require` in `core/`**: inject parser, DB executor, JSON serializer, and transport via adapter interfaces.
5. **No dynamic class generation via `Struct.new`**: write explicit classes with `initialize` and `attr_reader`.
6. **No dynamic keyword splats (`**hash`)**: pass typed config objects or explicit keyword arguments.

### Warnings / Guidelines (Type-Inference Friendly)
- Prefer explicit blocks (`items.map { |x| x.downcase }`) over `Symbol#to_proc` (`&:downcase`) when compatibility is uncertain.
- Avoid mixed-value `Hash`es (e.g., `{ columns: Array, policy: Proc }`); define explicit classes (`TableConfig`, `ColumnSpec`, `ValidationResult`).
- Prefer string methods (`delete_prefix`, `start_with?`, `include?`) over `Regexp` literals where trivial.
- Design DSLs with explicit block arguments (`command(:post) { |c| c.insert_into(:posts) { |q| ... } }`) instead of `instance_eval`.

## Two-Layer Verification

1. **Fast static check (local & CI, no `spinel` binary required)**:
   - `bundle exec rake lint:spinelable` (Prism-based AST + `lib/sqlql/core/` dependency boundary checker built into this repo)
2. **Real compiler verification (`rubocop-spinelable` + `matz/spinel`)**:
   - Uses [`bash0C7/rubocop-spinelable`](https://github.com/bash0C7/rubocop-spinelable) (`Spinelable/Refusal`), which invokes `spinel --emit-types` on [`script/spinel_core_entry.rb`](../script/spinel_core_entry.rb) and reports actual Spinel compiler refusals at their exact lines in `lib/sqlql/core/`.
   - Run with `spinel` on `PATH`:
     ```bash
     bundle exec rubocop --only Spinelable/Refusal --cache false lib/sqlql/core script/spinel_core_entry.rb
     ```
   - Or via Rake:
     ```bash
     bundle exec rake lint:spinel
     ```
