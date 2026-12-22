#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TOOLS="$ROOT/target/near-sandbox-tools"
if [ ! -d "$TOOLS/node_modules/near-workspaces" ] || [ ! -d "$TOOLS/node_modules/near-sandbox" ] || [ ! -d "$TOOLS/node_modules/wabt" ]; then
  npm install --no-save --prefix "$TOOLS" near-workspaces@5.0.0 near-sandbox@0.3.6 wabt@1.0.36
fi

# Rust 1.99 defaults emit bulk-memory; near-sandbox rejects those features, so
# build the MVP target and normalize the artifact through wabt for a clean ABI.
RUSTFLAGS="-C link-arg=-zstack-size=131072 -C target-cpu=mvp" cargo build -p rattle-near --target wasm32-unknown-unknown --release

WABT="$TOOLS/node_modules/wabt/bin"
WASM="$ROOT/target/wasm32-unknown-unknown/release/rattle_near.wasm"
DIST_DIR="$TOOLS/dist"
mkdir -p "$DIST_DIR"
"$WABT/wasm2wat" "$WASM" -o "$DIST_DIR/rattle_near.wat"
"$WABT/wat2wasm" "$DIST_DIR/rattle_near.wat" -o "$DIST_DIR/rattle_near.wasm"

"$WABT/wasm-objdump" -x "$DIST_DIR/rattle_near.wasm" > "$DIST_DIR/rattle_near.objdump"
grep -q '"rattle_run"' "$DIST_DIR/rattle_near.objdump"
grep -q '"view"' "$DIST_DIR/rattle_near.objdump"

if [ "${1:-smoke}" = "benchmark" ]; then
  RATTLE_NEAR_WASM="$DIST_DIR/rattle_near.wasm" NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_gas_benchmark.cjs"
else
  RATTLE_NEAR_WASM="$DIST_DIR/rattle_near.wasm" NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_sandbox_smoke.cjs"
fi
