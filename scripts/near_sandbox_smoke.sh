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
WABT="$TOOLS/node_modules/wabt/bin"
build_wasm() {
  local target=$1 dist=$2
  shift 2
  RUSTFLAGS="-C link-arg=-zstack-size=131072 -C target-cpu=mvp" \
    cargo build --locked -p rattle-near --target wasm32-unknown-unknown --release --target-dir "$target" "$@"
  mkdir -p "$dist"
  "$WABT/wasm2wat" "$target/wasm32-unknown-unknown/release/rattle_near.wasm" -o "$dist/rattle_near.wat"
  "$WABT/wat2wasm" "$dist/rattle_near.wat" -o "$dist/rattle_near.wasm"
}

if [ "${1:-}" = recovery ]; then
  OUT="$TOOLS/recovery"
  # Pin both sides so the experiment survives a change to the shipped profile.
  build_wasm "$OUT/size/target" "$OUT/size" --config 'profile.release.package.k256.opt-level="s"'
  build_wasm "$OUT/speed/target" "$OUT/speed" --config 'profile.release.package.k256.opt-level=2'
  cargo run --locked -p rattle-near --example build_lifecycle_fixtures -- --recovery "$OUT"
  NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_recovery_benchmark.cjs" \
    "$OUT/size/rattle_near.wasm" "$OUT/speed/rattle_near.wasm" "$OUT" | tee "$OUT/results.json"
  exit 0
fi

DIST_DIR="$TOOLS/dist"
build_wasm "$ROOT/target" "$DIST_DIR"

"$WABT/wasm-objdump" -x "$DIST_DIR/rattle_near.wasm" > "$DIST_DIR/rattle_near.objdump"
grep -q '"rattle_run"' "$DIST_DIR/rattle_near.objdump"
grep -q '"view"' "$DIST_DIR/rattle_near.objdump"

if [ "${1:-smoke}" = "benchmark" ]; then
  RATTLE_NEAR_WASM="$DIST_DIR/rattle_near.wasm" NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_gas_benchmark.cjs"
else
  RATTLE_NEAR_WASM="$DIST_DIR/rattle_near.wasm" NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_sandbox_smoke.cjs"
fi
