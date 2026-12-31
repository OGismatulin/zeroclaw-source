"""Dependency updates are manual: no bot config, the daily scan stays."""

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
GITHUB = ROOT / ".github"


def load(path):
    return yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


class ManualUpdates(unittest.TestCase):
    def test_manual_only(self):
        for name in ("dependabot.yml", "dependabot.yaml"):
            config = GITHUB / name
            assert not config.exists(), f"{name} is back"
        owners = (GITHUB / "CODEOWNERS").read_text(encoding="utf-8")
        assert "dependabot" not in owners.lower(), "CODEOWNERS names the bot config"
        labeler = load(GITHUB / "labeler.yml")
        assert "dependabot" not in str(labeler).lower(), "labeler names the bot config"
        for path in (GITHUB / "workflows").glob("*.y*ml"):
            workflow = str(load(path))
            for name in ("dependabot.yml", "dependabot.yaml"):
                self.assertNotIn(name, workflow, path.name)

        self.assertTrue((ROOT / "deny.toml").is_file())
        self.assertIn("\n/.github/** ", owners)
        self.assertIn("\n/.github/codeql/**", owners)
        audit = load(GITHUB / "workflows" / "daily-audit.yml")
        self.assertEqual(audit["on"]["schedule"], [{"cron": "0 9 * * *"}])
        scans = [
            s
            for s in audit["jobs"]["advisories"]["steps"]
            if "cargo deny check advisories" in s.get("run", "")
        ]
        self.assertEqual(len(scans), 1)
        gate = load(GITHUB / "workflows" / "ci.yml")["jobs"]["gate"]
        self.assertIn("security", gate["needs"])


if __name__ == "__main__":
    unittest.main()
