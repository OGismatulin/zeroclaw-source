"""The nightly platform workflow runs Linux only and hides no failure."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
TESTS = [
    "nextest",
    "run",
    "--locked",
    "--workspace",
    "--exclude",
    "zeroclaw-desktop",
    "--no-fail-fast",
]


class PlatformLinux(unittest.TestCase):
    def setUp(self):
        path = ROOT / ".github" / "workflows" / "platform-tests.yml"
        self.workflow = yaml.load(
            path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader
        )
        self.job = self.workflow["jobs"]["platform-tests"]

    def test_linux_only(self):
        jobs = self.workflow["jobs"]
        assert set(jobs) == {"fmt", "platform-tests"}, set(jobs)
        assert self.job["runs-on"] == "ubuntu-latest", self.job["runs-on"]
        self.assertEqual(self.job["name"], "Platform Test (Linux)")
        self.assertEqual(self.job["needs"], ["fmt"])
        self.assertEqual(self.job["timeout-minutes"], "60")
        for key in ("strategy", "if"):
            self.assertNotIn(key, self.job)
        triggers = self.workflow["on"]
        self.assertEqual(
            triggers["pull_request"],
            {"branches": ["master"], "paths": [".github/workflows/platform-tests.yml"]},
        )
        self.assertEqual(triggers["schedule"], [{"cron": "17 3 * * *"}])
        self.assertIn("workflow_dispatch", triggers)

    def test_linux_setup(self):
        steps = self.job["steps"]
        names = [s.get("name") for s in steps]
        before = steps[: names.index("Run tests")]
        for step in before:
            self.assertNotIn("if", step)
        setup = "\n".join(s.get("run", "") for s in before)
        assert "bash scripts/ci/apt_install.sh expect python3" in setup, setup
        assert "bash scripts/ci/install_mold.sh" in setup, setup
        self.assertIn("mkdir -p web/dist && touch web/dist/.gitkeep", setup)
        uses = {s["uses"].split("@")[0]: s for s in before if "uses" in s}
        self.assertEqual(
            uses["dtolnay/rust-toolchain"]["with"]["toolchain"], "1.98.0"
        )
        cache = uses["Swatinem/rust-cache"]["with"]
        self.assertEqual(cache["shared-key"], "platform-test")
        self.assertEqual(cache["cache-on-failure"], "true")
        self.assertEqual(cache["save-if"], "${{ github.ref == 'refs/heads/master' }}")
        env = {**self.workflow.get("env", {}), **self.job.get("env", {})}
        env.update(steps[names.index("Run tests")].get("env", {}))
        self.assertEqual(env["RUST_MIN_STACK"], "8388608")
        self.assertEqual(env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"], "clang")
        self.assertEqual(
            env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS"],
            "-C link-arg=-fuse-ld=mold",
        )
        nextest = steps[names.index("Install cargo-nextest")]
        self.assertEqual(nextest["shell"], "bash")
        script = nextest["run"]
        for piece in (
            "set -euo pipefail",
            "--retry 5 --retry-delay 3 --retry-all-errors",
            "https://get.nexte.st/latest/linux",
            '>> "$GITHUB_PATH"',
        ):
            self.assertIn(piece, script)
        self.assertLess(script.index('mkdir -p "$bin"'), script.index("tar zxf"))

    def test_exit_100_fails(self):
        assert "continue-on-error" not in self.job, self.job["continue-on-error"]
        for step in self.job["steps"]:
            self.assertNotIn("continue-on-error", step)
        (run,) = [s for s in self.job["steps"] if s.get("name") == "Run tests"]
        assert "if" not in run, run["if"]
        with tempfile.TemporaryDirectory() as directory:
            cargo = Path(directory) / "cargo"
            cargo.write_text(
                f"#!{sys.executable}\nimport sys\n"
                "print(*sys.argv[1:], sep='\\n')\nsys.exit(100)\n",
                encoding="utf-8",
            )
            cargo.chmod(0o755)
            result = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", run["run"]],
                cwd=directory,
                env={"PATH": f"{directory}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True,
                text=True,
                timeout=60,
            )
        assert result.returncode == 100, (result.returncode, result.stderr)
        self.assertEqual(result.stdout.splitlines(), TESTS)


if __name__ == "__main__":
    unittest.main()
