---
name: jj-swarm
description: "Use when orchestrating parallel agents with Jujutsu workspaces or when working inside a VCS-blind jj agent workspace. Covers setup, fan-out, merge/stack, conflict handling, cleanup, and hard guardrails."
---

# Jujutsu multi-agent swarm workflow

This repo uses Jujutsu (jj >= 0.46) for parallel agent work. The primary human
workspace is **colocated** (`.jj` + `.git`); child agent workspaces are
**non-colocated** (`jj workspace add --no-colocate`, no `.git`). The outer
orchestrator handles all VCS operations.

## Hard rules

- **Agents are VCS-blind.** Inside an assigned agent workspace, edit files and
  run tests only. Do not run `git`, `jj`, `just jj-*`, or any other VCS/orchestrator
  command; never initialize a VCS directory. If you need history or a branch,
  stop and report to the operator.
- **Never run `jj op restore`, `jj undo`, or `jj redo`** (add `jj op restore`
  to the harness command denylist). Those commands can rewind shared repository
  history across workspaces.
- **Never run `git worktree remove --force` or `jj workspace remove --force`.**
  Cleanup is done by the orchestrator only after inspecting the run manifest.
- **Secret auto-snapshotting:** jj snapshots the working copy on read commands
  such as `jj status`. Ensure `.env*` and scratch artifacts are gitignored
  before copying secrets into any workspace.
- Prefer Git/Jujutsu porcelain commands in the primary workspace; no raw
  plumbing.

## One-time setup

```sh
just jj-setup   # jj git init --colocate + auto-track bookmarks + snapshot guardrail
just jj-check   # verify colocation and config
```

`just jj-setup` runs `jj git init --colocate`, sets
`remotes.origin.auto-track-bookmarks=glob:*`, and sets
`snapshot.max-new-file-size=1MiB` (run
`python3 scripts/jj_swarm.py setup --max-new-file-size ""` to skip the last
guardrail). Enter the flake dev shell with `direnv allow` or
`nix develop --no-pure-eval .#default` for jj/just/python/git/Rust; see
`flake.nix`/`devenv.nix`.

## Workflow commands

All commands delegate to `scripts/jj_swarm.py` and are wrapped in `justfile`.
The default base revision is `main@origin` (override with `BASE_REV=...`);
the default agent command is `claude -p` (override with `AGENT_CMD=...`).

```sh
just jj-swarm-fanout sprint-42 \
  "auth:Refactor JWT validation in src/auth/jwt.ts and update tests" \
  "billing:Add idempotency keys to Stripe webhooks in src/billing/"

just jj-swarm-status sprint-42

# Octopus merge into one integration commit (optional --push)
just jj-swarm-merge sprint-42 feat/sprint-42-combined --push

# Linear rebased stack (optional --push)
just jj-swarm-stack sprint-42 feat/sprint-42-stack --push

just jj-swarm-cleanup sprint-42
```

Fan-out creates workspaces under `<repo-parent>/.jj-swarms/<run-id>/` with a
`workspaces.tsv` manifest (workspace name, path, task) and per-task logs.
Workspaces branch from `BASE_REV`. The script copies ignored `.env*` files
only and CoW-clones ignored `node_modules` when available.

## Conflict handling

Merge/stack never push a conflict: they print the conflicted revision(s) and
exit 2, leaving the graph intact. In the primary workspace:

```sh
jj resolve --list -r <rev>
jj log -r '(<rev>) & conflicts()'
```

Do not force-push; resolve with `jj resolve`, rerun the relevant tests, then
push the bookmark only after `conflicts()` is empty. If fan-in went sideways,
the human operator may inspect `jj op log -n 5` and restore an operation in the
primary workspace (never from an agent workspace).
