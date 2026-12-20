import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scripts import jj_swarm


class HelperTests(unittest.TestCase):
    def test_validate_name(self) -> None:
        self.assertEqual(jj_swarm.validate_name("sprint-42_ok.v1", "run id"), "sprint-42_ok.v1")
        for bad in ("", "../escape", "a/b", "a b", ".", "..", "a\0b"):
            with self.assertRaises(SystemExit):
                _ = jj_swarm.validate_name(bad, "run id")

    def test_parse_specs_splits_first_colon(self) -> None:
        specs = jj_swarm.parse_specs(["auth:fix jwt: and tests", "docs:update"])
        self.assertEqual(specs, [("auth", "fix jwt: and tests"), ("docs", "update")])
        with self.assertRaises(SystemExit):
            _ = jj_swarm.parse_specs(["missing-colon"])
        with self.assertRaises(SystemExit):
            _ = jj_swarm.parse_specs(["../bad:prompt"])

    def test_swarm_context_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            ctx = jj_swarm.swarm_context(repo, jj_swarm.parse_run_id("run-1"))
            self.assertEqual(ctx.swarm_dir, repo.parent / ".jj-swarms" / "run-1")
            self.assertEqual(ctx.manifest, ctx.swarm_dir / "workspaces.tsv")
            for bad in ("..", "../escape", "a/b"):
                with self.assertRaises(SystemExit):
                    _ = jj_swarm.parse_run_id(bad)

    def test_manifest_round_trip_and_atomic_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "workspaces.tsv"
            rows = [
                jj_swarm.ManifestRow(jj_swarm.WorkspaceName("swarm-r-a"), Path(tmp) / "a", jj_swarm.TaskName("a")),
                jj_swarm.ManifestRow(jj_swarm.WorkspaceName("swarm-r-b"), Path(tmp) / "b", jj_swarm.TaskName("b")),
            ]
            jj_swarm.write_manifest(manifest, rows)
            self.assertEqual(jj_swarm.read_manifest(manifest), rows)
            jj_swarm.write_manifest(manifest, rows[:1])
            self.assertEqual(jj_swarm.read_manifest(manifest), rows[:1])
            leftovers = [p.name for p in Path(tmp).iterdir() if p.name != "workspaces.tsv"]
            self.assertEqual(leftovers, [])

    def test_write_text_atomic_replaces_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "state.txt"
            jj_swarm.write_text_atomic(target, "one\n")
            jj_swarm.write_text_atomic(target, "two\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "two\n")
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["state.txt"])

    def test_read_manifest_rejects_bad_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "workspaces.tsv"
            _ = manifest.write_text("only-two\tfields\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                _ = jj_swarm.read_manifest(manifest)

    def test_help_and_bad_cli(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(jj_swarm.main(["help"]), 0)
            self.assertEqual(jj_swarm.main(["--help"]), 0)
        for argv in (["bogus"], ["setup", "--nope"], ["merge", "only-run"]):
            with self.assertRaises(SystemExit):
                _ = jj_swarm.main(argv)


class SwarmIntegrationTests(unittest.TestCase):
    tmp: Path
    repo: Path
    origin: Path
    home: Path
    env: dict[str, str]
    agent: Path

    def setUp(self) -> None:
        if shutil.which("jj") is None or shutil.which("git") is None:
            raise RuntimeError("jj and git are required for integration tests")
        self.tmp_dir = tempfile.TemporaryDirectory(prefix="jj-swarm-test-")
        self.addCleanup(self.tmp_dir.cleanup)
        self.tmp = Path(self.tmp_dir.name)
        self.repo = self.tmp / "repo"
        self.origin = self.tmp / "origin.git"
        self.home = self.tmp / "home"
        self.repo.mkdir()
        self.home.mkdir()
        config_dir = self.home / ".config" / "jj"
        config_dir.mkdir(parents=True)
        _ = (config_dir / "config.toml").write_text(
            'user.name = "Test"\nuser.email = "test@example.invalid"\n',
            encoding="utf-8",
        )
        self.env = {
            **os.environ,
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
        }
        self.agent = self.tmp / "fake_agent.py"
        _ = self.agent.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, sys\n"
            "name = sys.argv[-1].split()[0] + '.txt'\n"
            "pathlib.Path(name).write_text(sys.argv[-1] + '\\n', encoding='utf-8')\n",
            encoding="utf-8",
        )
        self.agent.chmod(0o755)
        self.env["AGENT_CMD"] = f"{sys.executable} {self.agent}"
        _ = (self.repo / "README.txt").write_text("seed\n", encoding="utf-8")
        _ = self._git(["init", "-q", "-b", "main"], self.repo)
        _ = self._git(["config", "user.email", "test@example.invalid"], self.repo)
        _ = self._git(["config", "user.name", "Test"], self.repo)
        _ = self._git(["add", "README.txt"], self.repo)
        _ = self._git(["commit", "-qm", "initial"], self.repo)
        _ = self._git(["init", "-q", "--bare", str(self.origin)], self.tmp)
        _ = self._git(["remote", "add", "origin", str(self.origin)], self.repo)
        _ = self._git(["push", "-q", "-u", "origin", "main"], self.repo)

    def _git(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args], cwd=cwd, env=self.env,
            text=True, capture_output=True, timeout=60, check=False,
        )

    def _swarm(self, *args: str) -> subprocess.CompletedProcess[str]:
        script = Path(__file__).resolve().with_name("jj_swarm.py")
        return subprocess.run(
            [sys.executable, str(script), *args], cwd=self.repo, env=self.env,
            text=True, capture_output=True, timeout=120, check=False,
        )

    def test_full_workflow_and_conflict_guard(self) -> None:
        for _unused in range(2):
            res = self._swarm("setup")
            self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.repo / ".jj").is_dir())
        res = self._swarm("check")
        self.assertEqual(res.returncode, 0, res.stderr)

        res = self._swarm("fanout", "run1", "alpha:alpha task", "beta:beta task")
        self.assertEqual(res.returncode, 0, res.stderr)
        manifest = self.repo.parent / ".jj-swarms" / "run1" / "workspaces.tsv"
        rows = jj_swarm.read_manifest(manifest)
        self.assertEqual([str(r.task_name) for r in rows], ["alpha", "beta"])
        for row in rows:
            self.assertTrue((row.ws_path / f"{row.task_name}.txt").is_file())
            if jj_swarm.supports_no_colocate():
                self.assertFalse((row.ws_path / ".git").exists())

        res = self._swarm("status", "run1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("alpha.txt", res.stdout)

        res = self._swarm("merge", "run1", "feat/merged", "--push")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Clean octopus merge", res.stdout)
        pushed = self._git(["rev-parse", "--verify", "refs/heads/feat/merged"], self.origin)
        self.assertEqual(pushed.returncode, 0, pushed.stderr)

        res = self._swarm("stack", "run1", "feat/stacked")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Clean linear stack", res.stdout)

        res = self._swarm("cleanup", "run1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertFalse((manifest.parent).exists())
        for row in rows:
            self.assertFalse(row.ws_path.exists())

        res = self._swarm("fanout", "run2", "a:shared alpha", "b:shared beta")
        self.assertEqual(res.returncode, 0, res.stderr)
        res = self._swarm("merge", "run2", "feat/conflict")
        self.assertEqual(res.returncode, 2, res.stderr)
        self.assertIn("conflicts stored in-tree", res.stdout)
        not_pushed = self._git(["rev-parse", "--verify", "refs/heads/feat/conflict"], self.origin)
        self.assertNotEqual(not_pushed.returncode, 0)
        res = self._swarm("cleanup", "run2")
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_cleanup_missing_manifest_fails(self) -> None:
        setup = self._swarm("setup")
        self.assertEqual(setup.returncode, 0, setup.stderr)
        res = self._swarm("cleanup", "missing-run")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("No manifest found", res.stderr)


if __name__ == "__main__":
    unittest.main()
