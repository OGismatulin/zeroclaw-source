#!/usr/bin/env python3
"""Keep one open bot issue per dependency scan, without relying on labels.

Usage: dependency_issue.py <npm|outdated>
Deduplication follows scripts/ci/daily_audit_open_issue.sh.
"""

import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

PREFIXES = {
    "npm": "ci: npm audit failed — ",
    "outdated": "ci: Outdated dependencies found — ",
}
NPM_REPORT_BYTES = 60000


def run(*argv: str) -> str:
    result = subprocess.run(
        argv, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    )
    return result.stdout


def find_existing(pages: object, prefix: str) -> str | None:
    """Validate every page, then return the first open bot issue with prefix."""
    if not isinstance(pages, list) or not pages:
        raise ValueError("expected a nonempty list of issue pages")
    found = None
    for page in pages:
        if not isinstance(page, list):
            raise ValueError("expected an array for each issue page")
        for issue in page:
            if (
                not isinstance(issue, dict)
                or not isinstance(issue.get("title"), str)
                or "user" not in issue
                or (
                    issue["user"] is not None
                    and (
                        not isinstance(issue["user"], dict)
                        or not isinstance(issue["user"].get("login"), str)
                    )
                )
                or not isinstance(issue.get("html_url"), str)
                or not issue["html_url"]
            ):
                raise ValueError("unexpected issue response shape")
            if (
                found is None
                and "pull_request" not in issue
                and issue["user"] is not None
                and issue["user"]["login"] == "github-actions[bot]"
                and issue["title"].startswith(prefix)
            ):
                found = issue["html_url"]
    return found


def body(mode: str) -> bytes:
    report = os.environ["REPORT_FILE"]
    if not Path(report).is_file() or not Path(report).stat().st_size:
        raise ValueError("scan report is missing or empty")
    run_url = os.environ["RUN_URL"]
    if mode == "outdated":
        artifact = os.environ["ARTIFACT_URL"]
        parts = urlsplit(artifact)
        if (
            any(char.isspace() for char in artifact)
            or parts.scheme != "https"
            or not parts.hostname
            or parts.port == 0  # reading .port raises on a malformed one
        ):
            raise ValueError("report artifact URL is missing or invalid")
        return run(
            "bash",
            "scripts/ci/monthly_outdated_result.sh",
            "issue-body",
            report,
            run_url,
            artifact,
        ).encode()
    with open(report, "rb") as handle:
        # "ignore" drops a character cut in half by the byte limit.
        preview = handle.read(NPM_REPORT_BYTES).decode("utf-8", "ignore")
    preview = preview.rstrip("\n")
    return (
        "## npm audit failed\n\n"
        f"Workflow run: {run_url}\n\n"
        f"High/critical findings: {os.environ['HIGH_CRITICAL_COUNT']}\n\n"
        f"```json\n{preview}\n```\n\n"
        "Review `web/package-lock.json` and update affected npm packages.\n"
    ).encode()


def write_url(url: str) -> None:
    if not url or "\n" in url or "\r" in url:
        raise ValueError("expected exactly one issue URL")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
        handle.write(f"issue_url={url}\n")


def publish(mode: str) -> None:
    repository = os.environ["GITHUB_REPOSITORY"]
    enabled = run("gh", "api", f"repos/{repository}", "--jq", ".has_issues")
    enabled = enabled.removesuffix("\n")
    if enabled == "false":
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as handle:
            handle.write("issue_url=\n")
        print("::notice::Repository issues are disabled; skipping issue creation.")
        return
    if enabled != "true":
        raise ValueError("unable to verify whether repository issues are enabled")

    prefix = PREFIXES[mode]
    pages = run(
        "gh",
        "api",
        "--paginate",
        f"repos/{repository}/issues?state=open&per_page=100",
        "--slurp",
    )
    existing = find_existing(json.loads(pages), prefix)
    if existing:
        write_url(existing)
        print(f"An open issue already exists: {existing}")
        return

    body_file = os.environ["ISSUE_BODY"]
    Path(body_file).write_bytes(body(mode))
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    # One attempt only: after an unclear outcome the next run searches again.
    created = run(
        "gh",
        "issue",
        "create",
        "--repo",
        repository,
        "--title",
        prefix + today,
        "--body-file",
        body_file,
    )
    write_url(created.removesuffix("\n"))


def main(mode: str) -> int:
    if mode not in PREFIXES:
        print(f"::error::Unknown scan mode: {mode}", file=sys.stderr)
        return 2
    try:
        publish(mode)
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"::error::Unable to publish the scan issue: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) == 2 else ""))
