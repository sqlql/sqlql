# SQLQL × Fluxpinel Showcase

This example demonstrates why [**Fluxpinel**](https://github.com/matz/spinel/tree/master/fluxpinel) (two engines—AOT Spinel + embedded Ruby interpreter—on one runtime & heap) fits **SQLQL**'s Core / Adapter split.

## The Problem Neither Pure CRuby Nor Pure Spinel Solves Alone

| Approach | Dynamic DSL (`instance_eval`, `method_missing`, `define_method`) | App/policy swap without recompiling | AOT-compiled core, fast cold start | One native executable |
| --- | :---: | :---: | :---: | :---: |
| **CRuby 4.0** | Yes | Yes | No (48 ms cold start, 26.7 MB RSS; YJIT does not change either) | No |
| **Pure Spinel AOT** | **Refused** (`unsupported call: define_method`) | **No** (must recompile) | Yes | Yes |
| **Fluxpinel (`sqlql-flux`)** | **Yes** | **Yes** | **Yes (6.4 ms cold start, 10.1 MB RSS)** | **Yes (5.7 MB)** |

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

Apple Silicon arm64, macOS 27.2, Ruby 4.0.10, `matz/spinel` `c37cf0644`, 2026-12-10.
All runtimes execute the **same Ruby source** (`kernel.rb` + `dsl.rb` + `apps/blog.rb`); CRuby uses Fluxpinel's `fluxpinel_cruby` shim.
The CRuby columns use the Homebrew build of Ruby 4.0.10, with and without `--yjit`.

| Workload | CRuby (no JIT) | CRuby `--yjit` | `sqlql-flux` | vs no JIT | vs YJIT |
| --- | ---: | ---: | ---: | ---: | ---: |
| AOT policy (`users JOIN articles`, 200k queries) | 8,316 q/s (120.3 µs/q) | 13,444 q/s (74.4 µs/q) | **13,768 q/s (72.6 µs/q)** | 1.66× | **1.02×** |
| Dynamic Ruby proc policy (`posts`, 200k queries, interpreter callback on every query) | 14,036 q/s (71.3 µs/q) | 23,759 q/s (42.1 µs/q) | **28,233 q/s (35.4 µs/q)** | 2.01× | **1.19×** |
| Cold start (`demo`, median of 15 runs) | 48.3 ms | 50.2 ms | **6.4 ms** | 7.5× | **7.8×** |
| Peak RSS (`demo`) | 26.7 MB | 27.5 MB | **10.1 MB** | 2.6× smaller | **2.7× smaller** |

Throughput figures are the better of two runs per runtime; the runs agreed within 3%. A 50k-query run gives the same ratios, so YJIT warm-up is not what separates them.

### What these numbers do and do not show

- **Steady-state throughput is roughly a tie with YJIT.** On the pure-AOT path `sqlql-flux` is within noise of YJIT (1.02×); it is about 1.2× ahead when every query calls back into an interpreted proc. If you only care about a long-running server's throughput, YJIT already gets you there. What Fluxpinel adds is the 7.8× faster cold start and 2.7× smaller footprint, which YJIT does not improve.
- **No database.** `CapturingExecutor` records the rewritten SQL instead of running it. The benchmark measures parse → validate → label auth → CTE rewrite only. In a real deployment PostgreSQL round-trip time dominates, so the throughput win matters far less than the cold-start and memory win.
- **Toy SQL parser.** `MiniSqlParser` in `kernel.rb` is a hand-written, demo-only subset parser that feeds real `SQLQL::Core::Parser` AST nodes to the real `Validator` / `LabelAuth` / `CTEBuilder`. It is **not** a security boundary: production SQLQL parses with `pg_query` (libpg_query). A production `sqlql-flux` needs the Spinel `libpg_query` FFI adapter, which does not exist yet. Much of the per-query time above is this parser.
- **Not fully self-contained.** The executable dynamically links `libffi` and OpenSSL, and loads `dsl.rb` from its source path at startup.

The point of the demo is the architecture, not the multiplier: the code under `lib/sqlql/core/` compiles to native code **unchanged**, and the dynamic Ruby that Spinel refuses still runs in the same process, calls into that core, and gets called back from it.

## How to Run

Requires a local checkout of [`matz/spinel`](https://github.com/matz/spinel) with `make && make fluxpinel` built:

```bash
SPINEL_DIR=~/.ghq/github.com/matz/spinel ./examples/fluxpinel/run.sh
```
