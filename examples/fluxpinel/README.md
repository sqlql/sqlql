# SQLQL × Fluxpinel Showcase

This example demonstrates why [**Fluxpinel**](https://github.com/matz/spinel/tree/master/fluxpinel) (two engines—AOT Spinel + embedded Ruby interpreter—on one runtime & heap) fits **SQLQL**'s Core / Adapter split.

## The Problem Neither Pure CRuby Nor Pure Spinel Solves Alone

| Approach | Dynamic DSL (`instance_eval`, `method_missing`, `define_method`) | App/policy swap without recompiling | AOT-compiled core, fast cold start | One native executable |
| --- | :---: | :---: | :---: | :---: |
| **CRuby 4.0** | Yes | Yes | No (51 ms cold start, 27.9 MB RSS) | No |
| **Pure Spinel AOT** | **Refused** (`unsupported call: define_method`) | **No** (must recompile) | Yes | Yes |
| **Fluxpinel (`sqlql-flux`)** | **Yes** | **Yes** | **Yes (7.3 ms cold start, 10.1 MB RSS)** | **Yes (5.7 MB)** |

SQLQL's architecture already separates its **Spinelable Core** (`lib/sqlql/core/`) from outer dynamic application code. With **Fluxpinel**, we compile the real `lib/sqlql/core/` (`Schema`, `LabelPolicy`, `LabelAuth`, `Validator`, `CTEBuilder`, `Quoting`, `CommandDSL`, `Engine`, `TypeInferrer`) to native machine code while keeping Fluxpinel's Ruby interpreter embedded inside the exact same binary:

```
+---------------------- sqlql-flux (one 5.7 MB executable) ---------------------+
|                                                                               |
|  AOT Native C (Spinel)                      Embedded Interpreter (Fluxpinel)  |
|  ┌─────────────────────────────────┐        ┌──────────────────────────────┐  |
|  │ lib/sqlql/core/*                │  load  │ dsl.rb (instance_eval,       │  |
|  │ - Validator (scope-aware CTE)   │ ─────► │   method_missing,            │  |
|  │ - LabelAuth (public..pii)       │        │   define_method)             │  |
|  │ - CTEBuilder + Quoting.literal  │ ◄───── │ apps/blog.rb / blog_strict.rb│  |
|  │ - CommandDSL + TypeInferrer     │  call  │   policy { |ctx, q| ... }    │  |
|  └─────────────────────────────────┘        │ Live Console (fx> REPL)      │  |
|                                             └──────────────────────────────┘  |
|                 Shared Spinel Runtime: single heap, single GC                 |
+-------------------------------------------------------------------------------+
```

## Files

- [`kernel.rb`](kernel.rb) — AOT-compiled by Spinel together with `lib/sqlql/core/`. Exposes `SQLQLFlux.*` entries, AOT-native policies, and `FluxPolicyBridge` (two-way callback to arbitrary Fluxpinel Ruby procs + AOT `Quoting.literal`).
- [`dsl.rb`](dsl.rb) — Executed by Fluxpinel at runtime. Uses `instance_eval`, `method_missing`, `define_method` (which pure Spinel refuses with `unsupported call: define_method`).
- [`apps/blog.rb`](apps/blog.rb) — Standard blog schema, dynamic Ruby row policies, `create_post` command, security checks, and benchmarks.
- [`apps/blog_strict.rb`](apps/blog_strict.rb) — Swapped strict multi-tenant policy file run by the **exact same `sqlql-flux` binary** with **zero recompilation**.
- [`run.sh`](run.sh) — End-to-end script that builds `sqlql-flux`, proves pure Spinel refusal, runs demo + hot-swap + live embedded console, and runs the CRuby vs Fluxpinel benchmark.

## Measured Results

Apple Silicon arm64, macOS 27.2, Ruby 4.0.10 (no JIT), `matz/spinel` `c37cf0644`, 2026-12-10.
Both runtimes execute the **same Ruby source** (`kernel.rb` + `dsl.rb` + `apps/blog.rb`); CRuby uses Fluxpinel's `fluxpinel_cruby` shim.

| Workload | CRuby 4.0.10 | `sqlql-flux` (AOT core + embedded interpreter) | Ratio |
| --- | ---: | ---: | ---: |
| AOT policy (`users JOIN articles`, 50k queries) | 8,959 q/s (111.6 µs/q) | **13,557 q/s (73.8 µs/q)** | **1.5×** |
| Dynamic Ruby proc policy (`posts`, 50k queries, interpreter callback on every query) | 14,923 q/s (67.0 µs/q) | **28,288 q/s (35.4 µs/q)** | **1.9×** |
| Cold start (`demo`, median of 15 runs) | 51.4 ms | **7.3 ms** | **7.0×** |
| Peak RSS (`demo`) | 27.9 MB | **10.1 MB** | **2.8× smaller** |

### What these numbers do and do not show

- **No JIT baseline.** The CRuby used here was built without YJIT, so this is interpreter CRuby vs AOT. A YJIT build would narrow the throughput gap; it would not help cold start or RSS.
- **No database.** `CapturingExecutor` records the rewritten SQL instead of running it. The benchmark measures parse → validate → label auth → CTE rewrite only. In a real deployment PostgreSQL round-trip time dominates, so the throughput win matters far less than the cold-start and memory win.
- **Toy SQL parser.** `MiniSqlParser` in `kernel.rb` is a hand-written, demo-only subset parser that feeds real `SQLQL::Core::Parser` AST nodes to the real `Validator` / `LabelAuth` / `CTEBuilder`. It is **not** a security boundary: production SQLQL parses with `pg_query` (libpg_query). A production `sqlql-flux` needs the Spinel `libpg_query` FFI adapter, which does not exist yet. Much of the per-query time above is this parser.
- **Not fully self-contained.** The executable dynamically links `libffi` and OpenSSL, and loads `dsl.rb` from its source path at startup.

The point of the demo is the architecture, not the multiplier: the code under `lib/sqlql/core/` compiles to native code **unchanged**, and the dynamic Ruby that Spinel refuses still runs in the same process, calls into that core, and gets called back from it.

## How to Run

Requires a local checkout of [`matz/spinel`](https://github.com/matz/spinel) with `make && make fluxpinel` built:

```bash
SPINEL_DIR=~/.ghq/github.com/matz/spinel ./examples/fluxpinel/run.sh
```
