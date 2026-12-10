#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
SPINEL_DIR="${SPINEL_DIR:-$HOME/.ghq/github.com/matz/spinel}"
BUILD_DIR="${BUILD_DIR:-${TMPDIR:-/tmp}/sqlql_flux_build}"
ITERS="${ITERS:-50000}"

if [[ ! -d "$SPINEL_DIR/fluxpinel" ]]; then
  echo "Error: matz/spinel with fluxpinel/ not found at SPINEL_DIR=$SPINEL_DIR" >&2
  echo "Set SPINEL_DIR=/path/to/spinel (with \`make fluxpinel\` built)." >&2
  exit 1
fi

SDK_FFI="$(xcrun --show-sdk-path 2>/dev/null)/usr/include/ffi"
if [[ -d "$SDK_FFI" ]]; then
  export CPATH="${SDK_FFI}${CPATH:+:$CPATH}"
fi

echo "==> 1. Building sqlql-flux (AOT SQLQL::Core + embedded Fluxpinel interpreter)"
make -C "$SPINEL_DIR/fluxpinel" host \
  HOST="$BUILD_DIR" \
  HOST_NAME=sqlql-flux \
  KERNEL="$REPO_DIR/examples/fluxpinel/kernel.rb" \
  KERNEL_FLAGS="-I$SPINEL_DIR/fluxpinel/kernel" \
  KERNEL_MAIN=SQLQLFlux.main \
  KERNEL_ENTRIES=SQLQLFlux.main,SQLQLFlux.reset!,SQLQLFlux.add_role,SQLQLFlux.begin_table,SQLQLFlux.add_column,SQLQLFlux.finish_table,SQLQLFlux.define_insert_command,SQLQLFlux.build_engine!,SQLQLFlux.run_query,SQLQLFlux.infer_typescript,SQLQLFlux.command_sql,SQLQLFlux.bench_query

BIN="$BUILD_DIR/sqlql-flux"
echo ""
echo "==> 2. Pure Spinel AOT refuses dynamic DSL (define_method / method_missing)"
TRY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sqlql_pure_spinel.XXXXXX")"
trap 'rm -rf "$TRY_DIR"' EXIT
cat <<RUBY > "$TRY_DIR/try.rb"
require_relative "$REPO_DIR/examples/fluxpinel/kernel"
require_relative "$REPO_DIR/examples/fluxpinel/dsl"
require_relative "$REPO_DIR/examples/fluxpinel/apps/blog"
APP_DSL.run_demo
RUBY
REFUSAL="$("$SPINEL_DIR/bin/spinel" -I"$SPINEL_DIR/fluxpinel/kernel" "$TRY_DIR/try.rb" -c -o "$TRY_DIR/try.c" 2>&1 || true)"
echo "$REFUSAL"
if ! grep -q "unsupported call" <<<"$REFUSAL"; then
  echo "Error: expected pure Spinel to refuse dsl.rb, but it did not." >&2
  exit 1
fi

echo ""
echo "==> 3. Running sqlql-flux with apps/blog.rb (dynamic DSL -> AOT SQLQL::Core)"
"$BIN" "$REPO_DIR/examples/fluxpinel/apps/blog.rb" demo

echo ""
echo "==> 4. Hot-swapping apps/blog_strict.rb with the EXACT SAME binary (ZERO recompile!)"
"$BIN" "$REPO_DIR/examples/fluxpinel/apps/blog_strict.rb" demo

echo ""
echo "==> 5. Running embedded Fluxpinel console against live AOT SQLQL::Core"
"$BIN" "$REPO_DIR/examples/fluxpinel/apps/blog.rb" console

echo ""
echo "==> 6. Head-to-head Benchmark ($ITERS iterations, identical Ruby source)"
echo "--- CRuby ($(ruby -v)) ---"
ruby -I"$SPINEL_DIR/fluxpinel/kernel" -r fluxpinel_cruby -r "$REPO_DIR/examples/fluxpinel/kernel.rb" \
  -e 'SQLQLFlux.main(ARGV)' "$REPO_DIR/examples/fluxpinel/apps/blog.rb" bench "$ITERS"

echo "--- Fluxpinel AOT host binary ($BIN) ---"
"$BIN" "$REPO_DIR/examples/fluxpinel/apps/blog.rb" bench "$ITERS"
