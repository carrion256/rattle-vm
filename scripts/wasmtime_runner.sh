#!/bin/sh
# Cargo test runner for wasm32-wasip1: cargo invokes the runner from the package
# directory, so expose the workspace root at its host path for fixtures such as
# `docs/gas-schedules/gas-v1.json`.
ROOT=$(CDPATH= cd -- "$PWD/../.." && pwd) || exit 1
exec wasmtime --dir "$ROOT::$ROOT" "$@"
