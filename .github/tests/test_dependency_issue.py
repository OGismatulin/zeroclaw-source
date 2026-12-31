"""Contract tests for the npm audit and cargo outdated issue paths.

Every case runs the `run` block taken from the workflow file, with a stub `gh`
(and `npm`) first on PATH. Nothing reaches the network.
"""

import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
URL = "https://github.test/owner/repo/issues/7"
RUN_URL = "https://github.test/owner/repo/actions/runs/1"
ARTIFACT_URL = "https://github.test/owner/repo/actions/runs/1/artifacts/2"
BOT = {"login": "github-actions[bot]"}
MODES = {
    "npm": {
        "workflow": "daily-npm-audit.yml",
        "job": "npm-audit",
        "step": "npm_audit_issue",
        "prefix": "ci: npm audit failed — ",
        "other": "ci: Outdated dependencies found — ",
        "propagate": "Propagate npm audit failure",
    },
    "outdated": {
        "workflow": "monthly-outdated.yml",
        "job": "outdated",
        "step": "outdated_issue",
        "prefix": "ci: Outdated dependencies found — ",
        "other": "ci: npm audit failed — ",
        "propagate": "Propagate scan failure",
    },
}

GH_STUB = r"""
import json, os, shutil, sys

args = sys.argv[1:]
box = os.environ["STUB_DIR"]
with open(os.path.join(box, "calls.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps(args) + "\n")
with open(os.path.join(box, "scenario.json"), encoding="utf-8") as handle:
    scenario = json.load(handle)

if args == ["api", "repos/owner/repo", "--jq", ".has_issues"]:
    reply = scenario["has_issues"]
elif args == [
    "api",
    "--paginate",
    "repos/owner/repo/issues?state=open&per_page=100",
    "--slurp",
]:
    reply = scenario["pages"]
elif args[:2] == ["issue", "create"]:
    shutil.copy(args[args.index("--body-file") + 1], os.path.join(box, "body.md"))
    reply = scenario["create"]
else:
    sys.stderr.write("unexpected gh argv\n")
    sys.exit(97)
sys.stdout.write(reply[1])
sys.exit(reply[0])
"""

NPM_STUB = r"""
import os, sys

with open(os.environ["NPM_REPORT"], encoding="utf-8") as handle:
    sys.stdout.write(handle.read())
sys.exit(int(os.environ["NPM_EXIT"]))
"""


def load(mode):
    path = ROOT / ".github" / "workflows" / MODES[mode]["workflow"]
    workflow = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    return workflow["jobs"][MODES[mode]["job"]]["steps"]


def step(mode, key):
    found = [s for s in load(mode) if key in (s.get("id"), s.get("name"))]
    assert len(found) == 1, f"step {key!r} not found once in {mode}"
    return found[0]


def evaluate(condition, values, cancelled=False):
    """Evaluate the small GitHub expression subset used by these `if` lines."""
    token = re.compile(
        r"\s*(always\(\)|!cancelled\(\)|&&|\|\||==|!=|\(|\)|'[^']*'|steps\.[\w.-]+)"
    )
    parts, position = [], 0
    condition = condition.strip()
    while position < len(condition):
        match = token.match(condition, position)
        assert match, f"unsupported expression near {condition[position:]!r}"
        word, position = match.group(1), match.end()
        if word.startswith("steps."):
            parts.append(repr(values.get(word, "")))
        else:
            parts.append(
                {
                    "always()": "True",
                    "!cancelled()": str(not cancelled),
                    "&&": "and",
                    "||": "or",
                }.get(word, word)
            )
    return eval(" ".join(parts), {"__builtins__": {}})


class Box:
    """One runner temp directory with stub tools."""

    def __init__(self, path):
        self.path = Path(path)
        tools = self.path / "bin"
        tools.mkdir()
        for name, source in (("gh", GH_STUB), ("npm", NPM_STUB)):
            tool = tools / name
            tool.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
            tool.chmod(0o755)
        (self.path / "npm-audit-output.json").write_text(
            '{"metadata":{"vulnerabilities":{"high":3,"critical":0}}}\n',
            encoding="utf-8",
        )
        (self.path / "outdated-output.txt").write_text(
            "crate\t1.0.0\t2.0.0\n", encoding="utf-8"
        )
        self.values = {
            "runner.temp": str(self.path),
            "secrets.GITHUB_TOKEN": "stub-token",
            "github.server_url": "https://github.test",
            "github.repository": "owner/repo",
            "github.run_id": "1",
            "steps.audit.outputs.high_critical_count": "3",
            "steps.report.outputs.artifact-url": ARTIFACT_URL,
        }
        self.runs = 0

    def expand(self, text):
        return re.sub(
            r"\$\{\{\s*(.*?)\s*\}\}", lambda m: self.values[m.group(1)], text
        )

    def run(self, workflow_step, env=None, cwd=ROOT, shell=("-eo", "pipefail")):
        self.runs += 1
        output = self.path / f"output-{self.runs}"
        output.touch()
        environment = {
            "PATH": f"{self.path / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.path),
            "TMPDIR": str(self.path),
            "LANG": "C.UTF-8",
            "GH_CONFIG_DIR": str(self.path / "gh-config"),
            "STUB_DIR": str(self.path),
            "PYTHONDONTWRITEBYTECODE": "1",
            "GITHUB_REPOSITORY": "owner/repo",
            "GITHUB_OUTPUT": str(output),
        }
        for name, value in workflow_step.get("env", {}).items():
            environment[name] = self.expand(value)
        for name, value in (env or {}).items():
            if value is None:
                environment.pop(name, None)
            else:
                environment[name] = value
        result = subprocess.run(
            ["bash", *shell, "-c", self.expand(workflow_step["run"])],
            cwd=cwd,
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
        )
        return result, output.read_text(encoding="utf-8").splitlines()

    def publish(
        self,
        mode,
        has_issues=(0, "true\n"),
        pages=(0, "[[]]"),
        create=(0, URL + "\n"),
        env=None,
    ):
        (self.path / "scenario.json").write_text(
            json.dumps({"has_issues": has_issues, "pages": pages, "create": create}),
            encoding="utf-8",
        )
        (self.path / "calls.jsonl").write_text("", encoding="utf-8")
        result, out = self.run(step(mode, MODES[mode]["step"]), env=env)
        calls = (self.path / "calls.jsonl").read_text(encoding="utf-8").splitlines()
        self.argv = [json.loads(line) for line in calls]
        return result, out, [a for a in self.argv if a[:2] == ["issue", "create"]]


def issue(title, url=URL, user=BOT, **extra):
    return {"title": title, "html_url": url, "user": user, **extra}


def listing(*pages):
    return (0, json.dumps(list(pages)))


class DependencyIssue(unittest.TestCase):
    def box(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Box(directory.name)

    def test_create_then_reuse(self):
        for mode, spec in MODES.items():
            for labels in ([], [{"name": "dependencies"}, {"name": "security"}]):
                with self.subTest(mode=mode, labels=labels):
                    box = self.box()
                    if mode == "npm":
                        report = box.path / "npm-audit-output.json"
                        report.write_text(
                            '{"a":"' + "x" * 59993 + "Я" * 10 + '"}', encoding="utf-8"
                        )
                    today = datetime.datetime.now(datetime.timezone.utc).date()
                    result, out, calls = box.publish(mode)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    for argv in calls:
                        assert "--label" not in argv, argv
                    assert len(calls) == 1, box.argv
                    title = calls[0][calls[0].index("--title") + 1]
                    self.assertEqual(title, f"{spec['prefix']}{today}")
                    self.assertEqual(out, ["issue_url=" + URL])
                    body = (box.path / "body.md").read_text(encoding="utf-8")
                    self.assertIn(RUN_URL, body)
                    if mode == "npm":
                        self.assertIn("High/critical findings: 3\n", body)
                        # 60000 bytes of the report, never half a character.
                        self.assertIn('{"a":"' + "x" * 59993 + "\n```", body)
                        self.assertIn("web/package-lock.json", body)
                    else:
                        self.assertIn(f"]({ARTIFACT_URL})", body)
                        self.assertIn("crate\t1.0.0\t2.0.0", body)

                    again = issue(title, labels=labels)
                    pages = listing([issue("unrelated", url=URL + "1")], [again])
                    result, out, second = box.publish(mode, pages=pages)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    assert second == [], second
                    assert out == ["issue_url=" + URL], out

    def test_bot_prefix_and_pages(self):
        for mode, spec in MODES.items():
            title = spec["prefix"] + "2026-01-01"
            decoys = [
                issue(title, pull_request={"url": "x"}),
                issue(title, user={"login": "someone"}),
                issue(title, user=None),
                issue("re: " + title),
                issue(spec["other"] + "2026-01-01"),
            ]
            for decoy in decoys:
                with self.subTest(mode=mode, decoy=decoy):
                    result, _, calls = self.box().publish(mode, pages=listing([decoy]))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    assert len(calls) == 1, "a decoy suppressed the issue"
            with self.subTest(mode=mode, case="first of two matches"):
                box = self.box()
                pages = listing(
                    decoys, [issue(title, url=URL + "0")], [issue(title, url=URL + "1")]
                )
                result, out, calls = box.publish(mode, pages=pages)
                self.assertEqual(result.returncode, 0, result.stderr)
                assert calls == [], calls
                self.assertEqual(out, ["issue_url=" + URL + "0"])
                listed = [a for a in box.argv if "--slurp" in a]
                self.assertEqual(len(listed), 1)
                self.assertIn("--paginate", listed[0])

    def test_disabled_or_unknown(self):
        for mode in MODES:
            with self.subTest(mode=mode, case="disabled"):
                box = self.box()
                result, out, calls = box.publish(mode, has_issues=(0, "false\n"))
                assert result.returncode == 0 and out == ["issue_url="], result.stderr
                self.assertIn("::notice::", result.stdout)
                self.assertEqual(len(box.argv), 1, "searched with issues disabled")
            for reply in ((0, ""), (0, "null\n"), (1, "true\n")):
                with self.subTest(mode=mode, reply=reply):
                    result, out, calls = self.box().publish(mode, has_issues=reply)
                    assert result.returncode != 0 and not calls, result.stdout
                    self.assertEqual(out, [])

    def test_untrusted_pages(self):
        for mode, spec in MODES.items():
            match = issue(spec["prefix"] + "2026-01-01")
            without = [
                {k: v for k, v in match.items() if k != key}
                for key in ("title", "html_url", "user")
            ]
            bad = [
                (0, "[]"),
                (0, "not json"),
                (0, "{}"),
                (0, "[{}]"),
                listing([{**match, "user": {}}]),
                listing([{**match, "html_url": ""}]),
                *[listing([row]) for row in without],
                listing([match], [{"title": 1}]),
                (1, "[[]]"),
            ]
            for pages in bad:
                with self.subTest(mode=mode, pages=pages):
                    result, out, calls = self.box().publish(mode, pages=pages)
                    assert result.returncode != 0 and not calls and not out, (
                        result.returncode,
                        calls,
                        out,
                    )

    def test_create_failure(self):
        for mode in MODES:
            for create in ((1, URL + "\n"), (0, ""), (0, URL + "\n" + URL + "\n")):
                with self.subTest(mode=mode, create=create):
                    result, out, calls = self.box().publish(mode, create=create)
                    assert (
                        result.returncode != 0 and len(calls) == 1 and not out
                    ), result.stderr

            empty = self.box()
            (empty.path / "empty").touch()
            reports = [None, str(empty.path / "missing"), str(empty.path / "empty")]
            for report in reports:
                with self.subTest(mode=mode, report=report):
                    self.refused(empty, mode, {"REPORT_FILE": report})

        for url in (
            "",
            " ",
            "http://github.test/a",
            "https://",
            "https://github.test/a b",
            "https://github.test/a\nb",
            "https://:443/report",
            "https://github.test:port/a",
        ):
            with self.subTest(artifact_url=url):
                self.refused(self.box(), "outdated", {"ARTIFACT_URL": url})

    def refused(self, box, mode, env):
        result, out, calls = box.publish(mode, env=env)
        assert result.returncode != 0 and calls == [] and out == [], (
            result.returncode,
            calls,
            out,
        )

    def test_scan_outputs(self):
        def scan(report, exit_code=1):
            box = self.box()
            fixture = box.path / "npm.json"
            fixture.write_text(report, encoding="utf-8")
            result, out = box.run(
                step("npm", "audit"),
                env={"NPM_REPORT": str(fixture), "NPM_EXIT": str(exit_code)},
                cwd=box.path,
            )
            self.assertEqual(result.returncode, exit_code, result.stderr)
            return dict(line.split("=", 1) for line in out)

        def counts(high, critical):
            vulnerabilities = {"high": high, "critical": critical}
            return json.dumps({"metadata": {"vulnerabilities": vulnerabilities}})

        found = scan(counts(2, 1))
        self.assertEqual(found["audit_exit_code"], "1")
        self.assertEqual(found["audit_parse_ok"], "true")
        assert found["high_critical_count"] == "3", found
        clean = scan(counts(0, 0), exit_code=0)
        self.assertEqual(clean["high_critical_count"], "0")

        unsafe = 2**53
        for report in (
            "not json",
            "{}",
            '{"metadata":{"vulnerabilities":{}}}',
            '{"metadata":{"vulnerabilities":{"critical":0}}}',
            '{"metadata":{"vulnerabilities":{"high":0}}}',
            counts("2", 1),
            counts(-1, 2),
            counts(1.5, 0.5),
            counts(unsafe, 0),
            counts(unsafe - 1, 1),
        ):
            with self.subTest(report=report):
                outputs = scan(report)
                assert outputs["audit_parse_ok"] == "false", outputs
                self.assertEqual(outputs["high_critical_count"], "0")

        # A finding exits non-zero; without this flag every later step is skipped.
        for mode, name in (("npm", "audit"), ("outdated", "scan")):
            flag = step(mode, name).get("continue-on-error")
            assert flag == "true", f"{mode} scan failure would skip publishing"
        for mode, order in (
            ("npm", ["audit", "npm_audit_issue"]),
            ("outdated", ["scan", "report", "outdated_issue"]),
        ):
            order = [step(mode, key) for key in [*order, MODES[mode]["propagate"]]]
            positions = [load(mode).index(s) for s in order]
            self.assertEqual(positions, sorted(positions), mode)
        upload_if = step("outdated", "report")["if"]
        self.assertEqual(
            upload_if,
            "steps.scan.outputs.scan_result == 'outdated' || "
            "steps.scan.outputs.scan_result == 'failure'",
        )
        for result, expected in (
            ("outdated", True),
            ("failure", True),
            ("clean", False),
        ):
            values = {"steps.scan.outputs.scan_result": result}
            self.assertEqual(evaluate(upload_if, values), expected, result)

        npm = step("npm", "npm_audit_issue")
        self.assertEqual(
            npm["if"],
            "steps.audit.outputs.audit_exit_code != '' && "
            "steps.audit.outputs.audit_parse_ok == 'true' && "
            "steps.audit.outputs.high_critical_count != '' && "
            "steps.audit.outputs.high_critical_count != '0'",
        )
        ready = {
            "steps.audit.outputs.audit_exit_code": "1",
            "steps.audit.outputs.audit_parse_ok": "true",
            "steps.audit.outputs.high_critical_count": "3",
        }
        self.assertTrue(evaluate(npm["if"], ready))
        for key, value in (
            ("steps.audit.outputs.audit_exit_code", ""),
            ("steps.audit.outputs.audit_parse_ok", "false"),
            ("steps.audit.outputs.high_critical_count", ""),
            ("steps.audit.outputs.high_critical_count", "0"),
        ):
            self.assertFalse(evaluate(npm["if"], {**ready, key: value}), key)

        monthly = step("outdated", "outdated_issue")
        self.assertEqual(
            monthly["if"],
            "steps.scan.outputs.scan_result == 'outdated' && "
            "steps.report.outcome == 'success'",
        )
        for result, report, expected in (
            ("outdated", "success", True),
            ("outdated", "failure", False),
            ("outdated", "skipped", False),
            ("clean", "success", False),
            ("failure", "success", False),
            ("", "success", False),
        ):
            values = {
                "steps.scan.outputs.scan_result": result,
                "steps.report.outcome": report,
            }
            self.assertEqual(evaluate(monthly["if"], values), expected, values)
        self.assertEqual(
            monthly["env"]["REPORT_FILE"], "${{ runner.temp }}/outdated-output.txt"
        )
        self.assertEqual(
            monthly["env"]["ARTIFACT_URL"],
            "${{ steps.report.outputs.artifact-url }}",
        )
        upload = step("outdated", "report")["with"]
        self.assertEqual(upload["retention-days"], "30")
        for suffix in ("output.txt", "output.json", "error.txt"):
            self.assertIn(f"outdated-{suffix}", upload["path"])
        self.assertEqual(
            npm["env"]["HIGH_CRITICAL_COUNT"],
            "${{ steps.audit.outputs.high_critical_count }}",
        )
        for mode in MODES:
            publish = step(mode, MODES[mode]["step"])
            self.assertEqual(publish["env"]["GH_TOKEN"], "${{ secrets.GITHUB_TOKEN }}")
            self.assertEqual(
                publish["run"].strip(),
                f"python3 .github/scripts/dependency_issue.py {mode}",
            )
            publishers = [
                s for s in load(mode) if "dependency_issue" in s.get("run", "")
            ]
            self.assertEqual(len(publishers), 1)
            self.assertFalse([s for s in load(mode) if "gh issue" in s.get("run", "")])

    def test_propagation(self):
        npm = step("npm", MODES["npm"]["propagate"])
        monthly = step("outdated", MODES["outdated"]["propagate"])
        self.assertEqual(
            " ".join(npm["if"].split()),
            "always() && !cancelled() && "
            "(steps.audit.outcome == 'success' || steps.audit.outcome == 'failure') "
            "&& (steps.audit.outcome == 'failure' || "
            "steps.audit.outputs.audit_exit_code != '0' || "
            "steps.audit.outputs.audit_parse_ok != 'true' || "
            "steps.audit.outputs.high_critical_count != '0')",
        )
        self.assertEqual(
            " ".join(monthly["if"].split()),
            "always() && !cancelled() && "
            "(steps.scan.outcome == 'success' || steps.scan.outcome == 'failure') && "
            "(steps.scan.outcome == 'failure' || "
            "steps.scan.outputs.scan_result != 'clean')",
        )
        self.assertEqual(
            npm["env"],
            {
                "ISSUE_URL": "${{ steps.npm_audit_issue.outputs.issue_url }}",
                "AUDIT_EXIT_CODE": "${{ steps.audit.outputs.audit_exit_code }}",
                "AUDIT_PARSE_OK": "${{ steps.audit.outputs.audit_parse_ok }}",
                "HIGH_CRITICAL_COUNT": (
                    "${{ steps.audit.outputs.high_critical_count }}"
                ),
            },
        )
        self.assertEqual(
            monthly["env"],
            {
                "ISSUE_URL": "${{ steps.outdated_issue.outputs.issue_url }}",
                "SCAN_RESULT": "${{ steps.scan.outputs.scan_result }}",
                "SCANNER_EXIT_CODE": "${{ steps.scan.outputs.scanner_exit_code }}",
            },
        )

        def npm_values(outcome, code="0", parsed="true", count="0"):
            return {
                "steps.audit.outcome": outcome,
                "steps.audit.outputs.audit_exit_code": code,
                "steps.audit.outputs.audit_parse_ok": parsed,
                "steps.audit.outputs.high_critical_count": count,
            }

        def monthly_values(outcome, result="clean"):
            return {
                "steps.scan.outcome": outcome,
                "steps.scan.outputs.scan_result": result,
            }

        for condition, values, expected in (
            (npm["if"], npm_values("success"), False),
            (npm["if"], npm_values("failure", "1", count="3"), True),
            (npm["if"], npm_values("success", count="3"), True),
            (npm["if"], npm_values("success", parsed="false"), True),
            (npm["if"], npm_values("success", "", "", ""), True),
            (npm["if"], npm_values("skipped", "", "", ""), False),
            (npm["if"], npm_values("cancelled", "", "", ""), False),
            (monthly["if"], monthly_values("success"), False),
            (monthly["if"], monthly_values("failure", "outdated"), True),
            (monthly["if"], monthly_values("success", ""), True),
            (monthly["if"], monthly_values("skipped", ""), False),
            (monthly["if"], monthly_values("cancelled", ""), False),
        ):
            with self.subTest(values=values):
                self.assertEqual(evaluate(condition, values), expected)
                self.assertFalse(evaluate(condition, values, cancelled=True))

        def propagate(workflow_step, env):
            box = self.box()
            box.values.update(
                {
                    name: ""
                    for name in re.findall(
                        r"\$\{\{ (steps\.[\w.-]+) \}\}",
                        " ".join(workflow_step["env"].values()),
                    )
                }
            )
            result, _ = box.run(workflow_step, env=env, shell=("-e",))
            assert result.returncode == 1, (result.returncode, result.stderr)
            errors = [
                line for line in result.stdout.splitlines() if "::error::" in line
            ]
            self.assertEqual(len(errors), 1, result.stdout)
            return errors[0]

        def npm_error(code="1", parsed="true", count="3", url=""):
            return propagate(
                npm,
                {
                    "AUDIT_EXIT_CODE": code,
                    "AUDIT_PARSE_OK": parsed,
                    "HIGH_CRITICAL_COUNT": count,
                    "ISSUE_URL": url,
                },
            )

        finding = "::error::npm audit found high/critical vulnerabilities."
        self.assertEqual(npm_error(url=URL), f"{finding} See {URL} for details.")
        self.assertEqual(
            npm_error(), f"{finding} Inspect this workflow log for details."
        )
        self.assertIn("failed without high/critical findings", npm_error(count="0"))
        for case in (
            {"code": ""},
            {"parsed": "false"},
            {"parsed": ""},
            {"count": ""},
            {"count": "three"},
            {"code": "", "parsed": "", "count": ""},
        ):
            with self.subTest(case=case):
                line = npm_error(**case)
                self.assertTrue(
                    line.startswith(
                        "::error::npm audit failed before producing a parseable report"
                    ),
                    line,
                )

        def monthly_error(result="outdated", code="10", url=""):
            return propagate(
                monthly,
                {"SCAN_RESULT": result, "SCANNER_EXIT_CODE": code, "ISSUE_URL": url},
            )

        finding = "::error::Outdated dependencies detected."
        self.assertEqual(monthly_error(url=URL), f"{finding} See {URL} for details.")
        self.assertEqual(
            monthly_error(), f"{finding} Inspect this workflow log for details."
        )
        for result, code, shown in (
            ("failure", "101", "101"),
            ("failure", "", "unknown"),
            ("", "", "unknown"),
        ):
            with self.subTest(result=result, code=code):
                self.assertIn(
                    f"::error::cargo outdated failed with exit code {shown}.",
                    monthly_error(result, code),
                )


if __name__ == "__main__":
    unittest.main()
