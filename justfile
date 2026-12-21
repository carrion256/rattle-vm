set positional-arguments

# Jujutsu multi-agent swarm workflow (see AGENTS.md and .agents/skills/jj-swarm).
default:
	@just --list

# Verify workspace compilation and lint (devenv enterTest / CI gate).
check:
	cargo check --workspace
	cargo clippy --workspace --all-targets

# Run workspace tests and the wasm32 vm-interp build (devenv enterTest / CI gate).
test:
	cargo test --workspace --no-fail-fast
	cargo build -p vm-interp --target wasm32-unknown-unknown --release

# Gate 2 artifact checks for a built NEAR contract wasm (docs/design/conformance.md (f)).
gate2 path:
	python3 scripts/wasm_gate.py "$@"

# Run vm-conformance tests on wasm32-wasip1 inside wasmtime (needs wasmtime on PATH).
conformance-wasm32:
	CARGO_TARGET_WASM32_WASIP1_RUNNER="$PWD/scripts/wasmtime_runner.sh" cargo test -p vm-conformance --target wasm32-wasip1

# One-time: initialize colocated jj repo + set auto-track/snapshot guardrails.
jj-setup:
	python3 scripts/jj_swarm.py setup

# Verify jj is colocated and guardrail config is present.
jj-check:
	python3 scripts/jj_swarm.py check

# Fan out agents: just jj-swarm-fanout RUN_ID "slug:prompt" ...
jj-swarm-fanout run_id *specs:
	python3 scripts/jj_swarm.py fanout "$@"

# Snapshot and show status/diffs for every workspace in a run.
jj-swarm-status run_id:
	python3 scripts/jj_swarm.py status "$@"

# Octopus-merge agent revisions into one commit: just jj-swarm-merge RUN_ID BRANCH [--push]
jj-swarm-merge run_id branch *flags:
	python3 scripts/jj_swarm.py merge "$@"

# Rebase agent revisions into a linear stack: just jj-swarm-stack RUN_ID BRANCH [--push]
jj-swarm-stack run_id branch *flags:
	python3 scripts/jj_swarm.py stack "$@"

# Remove agent workspaces for a run while preserving commits and bookmarks.
jj-swarm-cleanup run_id:
	python3 scripts/jj_swarm.py cleanup "$@"
