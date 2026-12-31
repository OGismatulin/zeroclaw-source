"""Pinned action runtime and the step that runs these contract tests."""

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"
# v7.1.0, runs.using node24. Verify action.yml before moving to another SHA.
SETUP_PYTHON = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
COMMAND = "python3 -m unittest discover -v -s .github/tests -p 'test_*.py'"


def jobs():
    return yaml.load(CI.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)["jobs"]


class ActionRuntime(unittest.TestCase):
    def test_setup_python_runtime(self):
        steps = jobs()["python-runtime"]["steps"]
        index, setup = next(
            (i, s)
            for i, s in enumerate(steps)
            if s.get("uses", "").startswith("actions/setup-python@")
        )
        uses = setup["uses"]
        assert uses == SETUP_PYTHON, (
            f"{uses}: pinned for Node 24; before moving, check runs.using and "
            "inputs in action.yml at the new SHA"
        )
        self.assertEqual(setup["with"], {"python-version": "3.12"})
        later = [s.get("run", "") for s in steps[index + 1 :]]
        self.assertIn("prometheus-client==0.26.0", later[0])
        self.assertEqual(later[1], "python3 scripts/ci/zc_python_runtime_gate.py")
        self.assertIn("python-runtime", jobs()["gate"]["needs"])
        self.assertTrue(
            re.search(re.escape(SETUP_PYTHON) + r" # v7\.1\.0$", CI.read_text(), re.M)
        )

    def test_workflow_contracts_run(self):
        steps = jobs()["security"]["steps"]
        names = [s.get("name") for s in steps]
        assert "Test fork workflow contracts" in names, names
        step = steps[names.index("Test fork workflow contracts")]
        command = step["run"].strip()
        assert command == COMMAND, command
        self.assertLess(
            names.index("Validate YAML workflow syntax"),
            names.index("Test fork workflow contracts"),
        )
        for key in ("if", "continue-on-error"):
            self.assertNotIn(key, step)
            self.assertNotIn(key, jobs()["security"])
        self.assertIn("security", jobs()["gate"]["needs"])


if __name__ == "__main__":
    unittest.main()
