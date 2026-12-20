#!/usr/bin/env python3
"""Parallel AI-agent orchestrator using Jujutsu workspaces.

Python port of the jj swarm workflow documented in AGENTS.md. The primary
workspace stays colocated (.jj + .git); child agent workspaces are created with
jj workspace add --no-colocate so agents stay VCS-blind. Requires jj >= 0.46
for --no-colocate (older releases fall back to a colocated workspace).

Commands: setup, check, fanout, status, merge, stack, cleanup.
Env overrides: BASE_REV (default main@origin), AGENT_CMD (default "claude -p").
"""
from __future__ import annotations

import contextlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Final, NewType, TextIO

BASE_REV_DEFAULT: Final[str] = "main@origin"
AGENT_CMD_DEFAULT: Final[str] = "claude -p"
SAFE_NAME: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9._-]+")
CMD_TIMEOUT_SECONDS: Final[float] = 120.0

RunId = NewType("RunId", str)
TaskName = NewType("TaskName", str)
WorkspaceName = NewType("WorkspaceName", str)
ChangeId = NewType("ChangeId", str)

HELP_TEXT: Final[str] = """usage: jj-swarm <command> [args]

Parallel AI-agent orchestrator using Jujutsu workspaces.

commands:
  setup [--max-new-file-size SIZE]  one-time colocated jj init + guardrail config
  check                             verify jj colocation and guardrail config
  fanout RUN_ID SLUG:PROMPT ...     create non-colocated workspaces and run agents
  status RUN_ID                     show status/diffs for every workspace in a run
  merge RUN_ID BRANCH [--push]      octopus-merge agent revisions into one commit
  stack RUN_ID BRANCH [--push]      rebase agent revisions into a linear stack
  cleanup RUN_ID                    remove agent workspaces for a run
  help                              show this help

Env overrides: BASE_REV (default main@origin), AGENT_CMD (default "claude -p").
"""


@dataclass(frozen=True, slots=True)
class ManifestRow:
    ws_name: WorkspaceName
    ws_path: Path
    task_name: TaskName


@dataclass(frozen=True, slots=True)
class SwarmContext:
    repo: Path
    run_id: RunId
    swarm_dir: Path
    manifest: Path


@dataclass(frozen=True, slots=True)
class SetupOptions:
    max_new_file_size: str


@dataclass(frozen=True, slots=True)
class FanoutOptions:
    run_id: RunId
    specs: tuple[tuple[TaskName, str], ...]


@dataclass(frozen=True, slots=True)
class RunOptions:
    run_id: RunId


@dataclass(frozen=True, slots=True)
class FaninOptions:
    run_id: RunId
    branch: str
    push: bool


@dataclass(frozen=True, slots=True)
class RunningAgent:
    task_name: TaskName
    ws_path: Path
    proc: subprocess.Popen[str] | None
    log: TextIO | None


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    capture: bool = False,
    check: bool = True,
    timeout: float = CMD_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    try:
        res = subprocess.run(
            cmd,
            cwd=cwd,
            text=True,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise SystemExit(f"command timed out: {shlex.join(cmd)}") from exc
    if check and res.returncode != 0:
        detail = f"\n{res.stderr.strip()}" if capture and res.stderr else ""
        raise SystemExit(f"command failed ({res.returncode}): {shlex.join(cmd)}{detail}")
    return res


def jj(args: list[str], repo: Path, *, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["jj", "-R", str(repo), *args], capture=capture, check=check)


def jj_in(args: list[str], cwd: Path, *, capture: bool = False, check: bool = True) -> subprocess.CompletedProcess[str]:
    return run(["jj", *args], cwd=cwd, capture=capture, check=check)


def repo_root() -> Path:
    if shutil.which("jj") is None:
        raise SystemExit("jj is not installed or not on PATH")
    res = run(["jj", "workspace", "root"], capture=True)
    root = Path(res.stdout.strip()).resolve()
    if not root.is_dir():
        raise SystemExit(f"not inside a Jujutsu workspace: {root}")
    return root


def base_rev() -> str:
    return os.environ.get("BASE_REV", BASE_REV_DEFAULT)


def agent_cmd() -> list[str]:
    parts = shlex.split(os.environ.get("AGENT_CMD", AGENT_CMD_DEFAULT))
    if not parts:
        raise SystemExit("AGENT_CMD is empty")
    return parts


def validate_name(value: str, label: str) -> str:
    if value in (".", "..") or not SAFE_NAME.fullmatch(value):
        raise SystemExit(
            f"invalid {label}: {value!r} (use only letters, digits, '.', '_', '-')"
        )
    return value


def parse_run_id(value: str) -> RunId:
    return RunId(validate_name(value, "run id"))


def parse_task_name(value: str) -> TaskName:
    return TaskName(validate_name(value, "task slug"))


def swarm_context(repo: Path, run_id: RunId) -> SwarmContext:
    safe_run_id = RunId(validate_name(run_id, "run id"))
    swarm_root = (repo.parent / ".jj-swarms").resolve()
    swarm_dir = (swarm_root / safe_run_id).resolve()
    if swarm_dir.parent != swarm_root:
        raise SystemExit(f"refusing unsafe swarm directory: {swarm_dir}")
    return SwarmContext(repo, safe_run_id, swarm_dir, swarm_dir / "workspaces.tsv")


def write_text_atomic(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            _ = handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        raise SystemExit(f"failed to write {path}: {exc}") from exc
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()


def write_manifest(path: Path, rows: list[ManifestRow]) -> None:
    body = "".join(f"{row.ws_name}\t{row.ws_path}\t{row.task_name}\n" for row in rows)
    write_text_atomic(path, body)


def read_manifest(manifest: Path) -> list[ManifestRow]:
    rows: list[ManifestRow] = []
    for lineno, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) != 3:
            raise SystemExit(f"{manifest}:{lineno}: expected 3 tab-separated fields")
        rows.append(
            ManifestRow(
                WorkspaceName(validate_name(parts[0], "workspace name")),
                Path(parts[1]),
                parse_task_name(parts[2]),
            )
        )
    return rows


def supports_no_colocate() -> bool:
    res = run(["jj", "workspace", "add", "--help"], capture=True, check=False)
    return "--no-colocate" in (res.stdout or "") + (res.stderr or "")


def supports_workspace_remove() -> bool:
    res = run(["jj", "workspace", "remove", "--help"], capture=True, check=False)
    return res.returncode == 0


def git_ignored(repo: Path, name: str) -> bool:
    git = shutil.which("git")
    if git is None:
        return False
    res = run([git, "-C", str(repo), "check-ignore", "-q", name], check=False)
    return res.returncode == 0


def clone_dir_cow(src: Path, dst: Path) -> None:
    if not src.is_dir() or dst.exists():
        return
    for cmd in (
        ["cp", "-cR", str(src), str(dst)],
        ["cp", "--reflink=auto", "-R", str(src), str(dst)],
    ):
        if shutil.which(cmd[0]) is None:
            continue
        if run(cmd, check=False).returncode == 0:
            return


def copy_agent_env(repo: Path, ws_path: Path) -> None:
    for env_file in sorted(repo.glob(".env*")):
        if not env_file.is_file():
            continue
        if git_ignored(repo, env_file.name):
            _ = shutil.copy2(env_file, ws_path / env_file.name)
        else:
            print(
                f"Warning: {env_file.name} is not gitignored! Skipping copy to avoid committing secrets.",
                file=sys.stderr,
            )


def copy_heavy_ignored(repo: Path, ws_path: Path) -> None:
    node_modules = repo / "node_modules"
    if node_modules.is_dir() and git_ignored(repo, "node_modules"):
        clone_dir_cow(node_modules, ws_path / "node_modules")


def snapshot_workspace(ws_path: Path) -> None:
    if (ws_path / ".jj").is_dir():
        _ = jj(["status"], ws_path, capture=True)


def jj_change_id(repo: Path, revset: str) -> ChangeId | None:
    res = jj(
        ["log", "--no-graph", "-r", revset, "-T", 'change_id.short() ++ "\n"'],
        repo,
        capture=True,
    )
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    return ChangeId(lines[0]) if lines else None


def jj_count(repo: Path, revset: str) -> int:
    res = jj(["log", "--count", "-r", revset], repo, capture=True)
    lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    if not lines:
        raise SystemExit(f"could not parse jj log --count output for {revset}")
    return int(lines[0])


def snapshot_and_collect_tips(ctx: SwarmContext, base: str) -> tuple[list[ChangeId], list[ManifestRow]]:
    tips: list[ChangeId] = []
    active: list[ManifestRow] = []
    for row in read_manifest(ctx.manifest):
        snapshot_workspace(row.ws_path)
        tip = jj_change_id(ctx.repo, f"heads({base}..({row.ws_name}@) ~ empty())")
        if tip:
            tips.append(tip)
            active.append(row)
        else:
            print(f"Note: [{row.task_name}] produced no file changes; skipping.", file=sys.stderr)
    return tips, active


def parse_specs(raw_specs: list[str]) -> list[tuple[TaskName, str]]:
    specs: list[tuple[TaskName, str]] = []
    for spec in raw_specs:
        if ":" not in spec:
            raise SystemExit(f"invalid task spec {spec!r}; expected slug:prompt")
        task_name, prompt = spec.split(":", 1)
        specs.append((parse_task_name(task_name), prompt))
    return specs


def create_workspace(ctx: SwarmContext, task_name: TaskName, no_colocate: bool) -> ManifestRow:
    ws_name = WorkspaceName(f"swarm-{ctx.run_id}-{task_name}")
    ws_path = ctx.swarm_dir / task_name
    cmd = ["workspace", "add"]
    if no_colocate:
        cmd.append("--no-colocate")
    cmd += [
        "--name", ws_name, "-r", base_rev(),
        "-m", f"swarm({ctx.run_id}): {task_name}", str(ws_path),
    ]
    _ = jj(cmd, ctx.repo)
    copy_agent_env(ctx.repo, ws_path)
    copy_heavy_ignored(ctx.repo, ws_path)
    return ManifestRow(ws_name, ws_path, task_name)


def spawn_agent(ctx: SwarmContext, task_name: TaskName, ws_path: Path, prompt: str) -> RunningAgent:
    log_path = ctx.swarm_dir / f"{task_name}.log"
    print(f"Spawning agent [{task_name}] in {ws_path}...")
    log = log_path.open("w", encoding="utf-8")
    try:
        proc = subprocess.Popen(
            agent_cmd() + [prompt], cwd=ws_path,
            stdout=log, stderr=subprocess.STDOUT, text=True,
        )
    except OSError as exc:
        _ = log.write(f"failed to launch agent: {exc}\n")
        log.close()
        print(f"✗ Agent [{task_name}] failed to launch: {exc}", file=sys.stderr)
        return RunningAgent(task_name, ws_path, None, None)
    return RunningAgent(task_name, ws_path, proc, log)


def wait_agents(ctx: SwarmContext, running: list[RunningAgent]) -> int:
    failed = 0
    for agent in running:
        if agent.proc is None:
            failed += 1
            snapshot_workspace(agent.ws_path)
            continue
        rc = agent.proc.wait()
        if agent.log is not None:
            agent.log.close()
        if rc == 0:
            print(f"✓ Agent [{agent.task_name}] finished.")
        else:
            log_path = ctx.swarm_dir / f"{agent.task_name}.log"
            print(f"✗ Agent [{agent.task_name}] exited non-zero (see {log_path}).", file=sys.stderr)
            failed += 1
        snapshot_workspace(agent.ws_path)
    return failed


def print_fanout_log(ctx: SwarmContext, rows: list[ManifestRow], base: str) -> None:
    revset = f"{base} | ({base}.. & bookmarks())"
    for row in rows:
        revset += f" | {row.ws_name}@"
    revset += " | none()"
    print()
    _ = jj(["log", "-r", revset], ctx.repo)


def git_toplevel(cwd: Path) -> Path:
    git = shutil.which("git")
    if git is None:
        if (cwd / ".git").exists():
            return cwd
        raise SystemExit(f"no Git repository found at {cwd}; run this in the repo root")
    res = run([git, "rev-parse", "--show-toplevel"], cwd=cwd, capture=True, check=False)
    repo = Path(res.stdout.strip()).resolve() if res.returncode == 0 else cwd
    if not (repo / ".git").exists():
        raise SystemExit(f"no Git repository found at {repo}; run this in the repo root")
    return repo


def cmd_setup(options: SetupOptions) -> int:
    if shutil.which("jj") is None:
        raise SystemExit("jj is not installed or not on PATH")
    cwd = Path.cwd().resolve()
    jj_root = run(["jj", "workspace", "root"], cwd=cwd, capture=True, check=False)
    if jj_root.returncode == 0 and Path(jj_root.stdout.strip()).is_dir():
        repo = Path(jj_root.stdout.strip()).resolve()
    else:
        repo = git_toplevel(cwd)
        if not (repo / ".jj").is_dir():
            _ = jj_in(["git", "init", "--colocate"], repo)
    if not (repo / ".jj").is_dir():
        raise SystemExit(f"jj init did not create {repo / '.jj'}")
    _ = jj_in(["config", "set", "--repo", "remotes.origin.auto-track-bookmarks", "glob:*"], repo)
    if options.max_new_file_size:
        _ = jj_in(
            ["config", "set", "--repo", "snapshot.max-new-file-size", options.max_new_file_size],
            repo,
        )
    print(f"Jujutsu colocated repo ready at {repo}")
    print("  remotes.origin.auto-track-bookmarks = glob:*")
    if options.max_new_file_size:
        print(f"  snapshot.max-new-file-size = {options.max_new_file_size}")
    print('Next: just jj-check, then just jj-swarm-fanout <run-id> "slug:prompt" ...')
    return 0


def cmd_check() -> int:
    repo = repo_root()
    problems: list[str] = []
    if not (repo / ".jj").is_dir():
        problems.append(f"no .jj directory at {repo}")
    if not (repo / ".git").exists():
        problems.append(f"primary workspace is not colocated (missing .git at {repo})")
    auto = jj_in(
        ["config", "get", "remotes.origin.auto-track-bookmarks"],
        repo, capture=True, check=False,
    )
    if auto.returncode != 0 or auto.stdout.strip() != "glob:*":
        problems.append("remotes.origin.auto-track-bookmarks is not glob:*")
    max_size = jj_in(["config", "get", "snapshot.max-new-file-size"], repo, capture=True, check=False)
    if max_size.returncode != 0:
        problems.append("snapshot.max-new-file-size is not set (optional guardrail)")
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    print(f"jj guardrails OK in {repo}")
    return 0


def cmd_fanout(options: FanoutOptions) -> int:
    ctx = swarm_context(repo_root(), options.run_id)
    ctx.swarm_dir.mkdir(parents=True, exist_ok=True)
    write_manifest(ctx.manifest, [])
    print(f"Fetching latest {base_rev()}...")
    _ = jj(["git", "fetch"], ctx.repo)
    no_colocate = supports_no_colocate()
    rows: list[ManifestRow] = []
    running: list[RunningAgent] = []
    for task_name, prompt in options.specs:
        row = create_workspace(ctx, task_name, no_colocate)
        rows.append(row)
        write_manifest(ctx.manifest, rows)
        running.append(spawn_agent(ctx, task_name, row.ws_path, prompt))
    failed = wait_agents(ctx, running)
    print_fanout_log(ctx, rows, base_rev())
    if failed:
        print(f"Warning: {failed} agent(s) reported errors. Inspect logs before fan-in.", file=sys.stderr)
    return 0


def load_run(run_id: RunId) -> SwarmContext:
    ctx = swarm_context(repo_root(), run_id)
    if not ctx.manifest.is_file():
        raise SystemExit(f"No manifest found for run {run_id}")
    return ctx


def cmd_status(options: RunOptions) -> int:
    ctx = load_run(options.run_id)
    for row in read_manifest(ctx.manifest):
        snapshot_workspace(row.ws_path)
        print(f"=== [{row.task_name}] ({row.ws_name}@) ===")
        _ = jj(["diff", "--stat", "-r", f"{row.ws_name}@"], ctx.repo)
    return 0


def cmd_merge(options: FaninOptions) -> int:
    ctx = load_run(options.run_id)
    tips, _ = snapshot_and_collect_tips(ctx, base_rev())
    if not tips:
        raise SystemExit("No non-empty agent changes to merge.")
    _ = jj(
        ["new", "--no-edit", *tips, "-m", f"swarm({ctx.run_id}): integrate {len(tips)} agent tasks"],
        ctx.repo,
    )
    child_expr = f"({tips[0]})+"
    for tip in tips[1:]:
        child_expr += f" & ({tip})+"
    merge_rev = jj_change_id(ctx.repo, f"heads({child_expr})")
    if not merge_rev:
        raise SystemExit("could not locate the new integration commit")
    _ = jj(["bookmark", "set", options.branch, "-r", merge_rev], ctx.repo)
    if jj_count(ctx.repo, f"{merge_rev} & conflicts()") > 0:
        print(f"⚠ Merge commit {merge_rev} created on bookmark '{options.branch}', with conflicts stored in-tree.")
        print(f"  Inspect conflicted files: jj resolve --list -r {merge_rev}")
        print("  Push skipped until conflicts are resolved.")
        return 2
    print(f"✓ Clean octopus merge {merge_rev} assigned to Git bookmark '{options.branch}'.")
    if options.push:
        _ = jj(["git", "push", "--bookmark", options.branch], ctx.repo)
    return 0


def cmd_stack(options: FaninOptions) -> int:
    ctx = load_run(options.run_id)
    tips, active = snapshot_and_collect_tips(ctx, base_rev())
    if not active:
        raise SystemExit("No non-empty agent changes to stack.")
    prev_tip = tips[0]
    for row in active[1:]:
        _ = jj(["rebase", "-b", f"{row.ws_name}@", "-o", prev_tip], ctx.repo)
        _ = run(["jj", "-R", str(row.ws_path), "workspace", "update-stale"], capture=True, check=False)
        new_tip = jj_change_id(ctx.repo, f"heads({base_rev()}..({row.ws_name}@) ~ empty())")
        if not new_tip:
            raise SystemExit(f"could not find a tip for workspace {row.ws_name}")
        prev_tip = new_tip
    _ = jj(["bookmark", "set", options.branch, "-r", prev_tip], ctx.repo)
    conflicts = jj_count(ctx.repo, f"({base_rev()}..{prev_tip}) & conflicts()")
    if conflicts > 0:
        print(f"⚠ Stack completed up to tip {prev_tip} (bookmark '{options.branch}'), with {conflicts} conflicted revision(s):")
        _ = jj(["log", "-r", f"({base_rev()}..{prev_tip}) & conflicts()"], ctx.repo)
        print("  Push skipped until conflicts are resolved.")
        return 2
    print(f"✓ Clean linear stack ending at {prev_tip} assigned to Git bookmark '{options.branch}'.")
    if options.push:
        _ = jj(["git", "push", "--bookmark", options.branch], ctx.repo)
    return 0


def cmd_cleanup(options: RunOptions) -> int:
    ctx = load_run(options.run_id)
    has_remove = supports_workspace_remove()
    for row in read_manifest(ctx.manifest):
        resolved = row.ws_path.resolve()
        if not resolved.is_relative_to(ctx.swarm_dir):
            raise SystemExit(f"refusing to remove path outside swarm dir: {resolved}")
        removed = False
        if has_remove:
            removed = jj(["workspace", "remove", row.ws_name], ctx.repo, check=False).returncode == 0
        if not removed:
            _ = jj(["workspace", "forget", row.ws_name], ctx.repo, check=False)
            if resolved.exists():
                shutil.rmtree(resolved)
        print(f"Removed workspace [{row.ws_name}]")
    shutil.rmtree(ctx.swarm_dir)
    return 0


def parse_setup(argv: list[str]) -> SetupOptions:
    max_size = "1MiB"
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg in ("-h", "--help"):
            print(HELP_TEXT)
            raise SystemExit(0)
        if arg == "--max-new-file-size":
            if index + 1 >= len(argv):
                raise SystemExit("missing value for --max-new-file-size")
            max_size = argv[index + 1]
            index += 2
            continue
        raise SystemExit(f"unknown setup argument: {arg}")
    return SetupOptions(max_size)


def parse_run_only(argv: list[str], command_name: str) -> RunOptions:
    if not argv or argv[0] in ("-h", "--help"):
        print(HELP_TEXT)
        raise SystemExit(0 if argv else f"usage: jj-swarm {command_name} <run-id>")
    if len(argv) != 1:
        raise SystemExit(f"usage: jj-swarm {command_name} <run-id>")
    return RunOptions(parse_run_id(argv[0]))


def parse_fanout(argv: list[str]) -> FanoutOptions:
    if not argv or argv[0] in ("-h", "--help"):
        print(HELP_TEXT)
        raise SystemExit(0 if argv else 'usage: jj-swarm fanout <run-id> "slug:prompt" ...')
    if len(argv) < 2:
        raise SystemExit('usage: jj-swarm fanout <run-id> "slug:prompt" ...')
    specs = parse_specs(argv[1:])
    return FanoutOptions(parse_run_id(argv[0]), tuple(specs))


def parse_fanin(argv: list[str], command_name: str) -> FaninOptions:
    usage = f"usage: jj-swarm {command_name} <run-id> <branch> [--push]"
    if not argv or argv[0] in ("-h", "--help"):
        print(HELP_TEXT)
        raise SystemExit(0 if argv else usage)
    if len(argv) not in (2, 3):
        raise SystemExit(usage)
    run_id = parse_run_id(argv[0])
    branch = argv[1]
    if not branch or any(ch.isspace() for ch in branch):
        raise SystemExit(f"invalid branch name: {branch!r}")
    push = False
    if len(argv) == 3:
        if argv[2] != "--push":
            raise SystemExit(usage)
        push = True
    return FaninOptions(run_id, branch, push)


def cmd_check_cli(argv: list[str]) -> int:
    if argv and argv[0] in ("-h", "--help"):
        print(HELP_TEXT)
        return 0
    if argv:
        raise SystemExit(f"unknown check argument: {argv[0]}")
    return cmd_check()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or args[0] in ("help", "-h", "--help"):
        print(HELP_TEXT)
        return 0
    command, rest = args[0], args[1:]
    if command == "setup":
        return cmd_setup(parse_setup(rest))
    if command == "check":
        return cmd_check_cli(rest)
    if command == "fanout":
        return cmd_fanout(parse_fanout(rest))
    if command == "status":
        return cmd_status(parse_run_only(rest, "status"))
    if command == "merge":
        return cmd_merge(parse_fanin(rest, "merge"))
    if command == "stack":
        return cmd_stack(parse_fanin(rest, "stack"))
    if command == "cleanup":
        return cmd_cleanup(parse_run_only(rest, "cleanup"))
    raise SystemExit(f"unknown command: {command}")


if __name__ == "__main__":
    raise SystemExit(main())
