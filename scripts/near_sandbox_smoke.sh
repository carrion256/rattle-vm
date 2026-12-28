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

# Only the kernel scheduler can dispatch KERNEL_CALL. Link the same test
# export into disposable copies, never into the ordinary adapter.
kernel_build() {
  local src=$1 dist=$2
  (cd "$src" && build_wasm "$dist/target" "$dist/plain")
  cp "$ROOT/scripts/kernel_call_bench.rs" "$OUT/caller.rvm" "$src/crates/rattle-near/src/"
  cp "$ROOT/crates/rattle-near/tests/fixtures/lifecycle_lowered.rvm" "$src/crates/rattle-near/src/child.rvm"
  printf '\nmod kernel_call_bench;\n' >> "$src/crates/rattle-near/src/lib.rs"
  (cd "$src" && build_wasm "$dist/target" "$dist")
}

case "${1:-}" in
  storage-read) revision=768cc4eafee9eed72f22e550434880d37d89eda3 ;;
  storage-write) revision=3957194dff917d371adc6d04cbe6768cbb9a9a4c ;;
  storage-remove) revision=69e30faf1f34e30708fc302cd36e1a7eeff2d6b6 ;;
  kernel-call) revision=4c10069638e6800976b7346d0fb4ef3f828c0863 ;;
  emit-log) revision=3fd8a3f44524ec4c3a8283ba552aa641fca0f92d ;;
  *) revision= ;;
esac
if [ -n "$revision" ]; then
  OUT=$(mktemp -d "$TOOLS/$1.XXXXXXXX")
  BASE=$(mktemp -d)
  trap 'rm -rf "$BASE"' EXIT
  git archive "$revision" | tar -x -C "$BASE"
  if [ "$1" = kernel-call ]; then
    cargo run --locked -p rattle-near --example build_lifecycle_fixtures -- --kernel-call "$OUT"
    mkdir "$BASE/current"
    git ls-files -z | tar --null -T - -cf - | tar -xf - -C "$BASE/current"
    kernel_build "$BASE" "$OUT/baseline"
    kernel_build "$BASE/current" "$OUT/candidate"
  else
    # Cargo can reuse a newer archive's output when switching to an older revision.
    (cd "$BASE" && build_wasm "$TOOLS/storage-base-$revision" "$OUT/baseline")
    build_wasm "$TOOLS/storage-candidate-target" "$OUT/candidate"
  fi
  if [ "$1" = emit-log ]; then
    cargo run --locked -p rattle-near --example build_lifecycle_fixtures -- --emit-log "$OUT"
  fi
  echo "Samples: $OUT/results.json" >&2
  NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_sandbox_smoke.cjs" "$1" "$OUT"
  exit 0
fi

if [ "${1:-}" = muldiv ]; then
  OUT=$(mktemp -d "$TOOLS/muldiv.XXXXXXXX")
  BASE=$(mktemp -d)
  trap 'rm -rf "$BASE"' EXIT
  git archive d74f87907587ca7ce2bdd7894ae9a4715605a7ab | tar -x -C "$BASE"
  (cd "$BASE" && build_wasm "$TOOLS/muldiv-base-target" "$OUT/baseline")
  build_wasm "$TOOLS/muldiv-candidate-target" "$OUT/candidate"
  cargo run --locked -p rattle-near --example build_lifecycle_fixtures -- --muldiv "$OUT"
  echo "Samples: $OUT/results.json" >&2
  NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_muldiv_benchmark.cjs" "$OUT" | tee "$OUT/results.json"
  exit 0
fi

if [ "${1:-}" = keccak ]; then
  OUT="$TOOLS/keccak"
  # Build the pre-optimization tree without switching branches or touching local edits.
  BASE=$(mktemp -d)
  trap 'rm -rf "$BASE"' EXIT
  git archive eabe59489850de1c8651df454d4683897ee34da5 | tar -x -C "$BASE"
  (cd "$BASE" && build_wasm "$OUT/baseline/target" "$OUT/baseline")
  build_wasm "$OUT/candidate/target" "$OUT/candidate"
  cargo run --locked -p rattle-near --example build_lifecycle_fixtures -- --keccak "$OUT"
  NODE_PATH="$TOOLS/node_modules" node "$ROOT/scripts/near_keccak_benchmark.cjs" "$OUT" | tee "$OUT/results.json"
  exit 0
fi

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
