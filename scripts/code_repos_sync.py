#!/usr/bin/env python3
"""
Clone, update, and discover Lalafo microservice and frontend repositories for agent code browsing.

Shallow-clones services into a shared directory (no vendor, no node_modules).
The ZeroClaw agent uses built-in file_read/content_search/glob_search to browse code.

Commands:
    clone                   First-time bulk clone of the initial bootstrap set (SERVICES + frontends + shared)
    pull [<name>]           Update all cloned repos, or a single one
    add <name>              Clone a single repo from gitlab.lalafo.com.ua/lalafo/<name> (any repo in the group).
                            Mobile clients: lalafo-android/client or lalafo-android-client,
                            lalafo-ios/v2 or lalafo-ios-v2 (pull takes the same names)
    list-remote [--output PATH]
                            Fetch full list of projects in the lalafo GitLab group and write a Markdown snapshot
                            (split into cloned / not-cloned) to references/REPOS.md

Usage:
    # Local
    uv run python scripts/code_repos_sync.py clone
    uv run python scripts/code_repos_sync.py pull
    uv run python scripts/code_repos_sync.py pull user-microservice
    uv run python scripts/code_repos_sync.py add marketplace-microservice
    uv run python scripts/code_repos_sync.py list-remote

    # On Fly (via ssh)
    fly ssh console -a ai-forge-zeroclaw -C 'python3 /usr/local/bin/code_repos_sync.py pull'

Environment:
    GITLAB_DEPLOY_USER          GitLab deploy token username
    GITLAB_DEPLOY_TOKEN         GitLab deploy token password
    ZEROCLAW_DATA_ROOT          base dir for code-repos (default: ./code-repos locally, /zeroclaw-data on Fly)
    ZEROCLAW_SKILL_OUTPUT_ROOT  optional override for where list-remote writes REPOS.md
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

GITLAB_HOST = "gitlab.lalafo.com.ua"
GITLAB_GROUP = "lalafo"
GITLAB_API_BASE = f"https://{GITLAB_HOST}/api/v4"

# Initial bootstrap set used by `clone` / `pull` without args.
# NOT a whitelist — `add <name>` can clone any repo in the group.
SERVICES = [
    "user-microservice",
    "payment-microservice",
    "campaign-microservice",
    "catalog-microservice",
    "crm-microservice",
    "business-profile-microservice",
    "fraud-microservice",
    "moderation-microservice",
    "micromarket-microservice",
    "trigger-microservice",
    "wallet-microservice",
    "tds-microservice",
    "promo-microservice",
    "experiment-microservice",
]

FRONTEND_SERVICES = [
    "react-next-client",
]

SHARED_PACKAGES = [
    "platform",
]

ALL_REPOS = SERVICES + FRONTEND_SERVICES + SHARED_PACKAGES

EXTRA_GROUPS = ("lalafo-android", "lalafo-ios")

_NAME_RE = re.compile(r"^(?!\.{1,2}$)[a-zA-Z0-9._-]+$")
_URL_CREDENTIALS_RE = re.compile(r"://\S+@")


def resolve_repo(name: str) -> tuple[str, str, str]:
    """Split a repo name into (GitLab group, project, directory under code-repos)."""
    group, slash, project = name.partition("/")
    if not slash:
        group, project = GITLAB_GROUP, name
        for extra in EXTRA_GROUPS:
            if name.startswith(f"{extra}-"):
                group, project = extra, name[len(extra) + 1:]
    if group not in (GITLAB_GROUP, *EXTRA_GROUPS) or not _NAME_RE.match(project):
        print(f"ERROR: Invalid repo name: {name!r}")
        sys.exit(1)
    return group, project, project if group == GITLAB_GROUP else f"{group}-{project}"


def get_repos_dir() -> Path:
    """Determine code-repos directory based on environment.

    Precedence:
    1. ZEROCLAW_DATA_ROOT env (explicit override).
    2. /zeroclaw-data (Fly volume) if present — robust even when the daemon
       shell strips ZEROCLAW_DATA_ROOT from the agent's env (it is NOT in
       shell_env_passthrough). Without this, `add` from the agent shell fell
       back to <script_parent>/code-repos = /usr/local/code-repos, which is
       both off-volume and blocked by security policy.
    3. <script_parent>/code-repos (local dev checkout).
    """
    data_root = os.environ.get("ZEROCLAW_DATA_ROOT")
    if data_root:
        return Path(data_root) / "code-repos"
    if Path("/zeroclaw-data").is_dir():
        return Path("/zeroclaw-data") / "code-repos"
    return Path(__file__).resolve().parent.parent / "code-repos"


def _get_credentials() -> tuple[str, str]:
    user = os.environ.get("GITLAB_DEPLOY_USER", "")
    token = os.environ.get("GITLAB_DEPLOY_TOKEN", "")
    if not user or not token:
        print("ERROR: GITLAB_DEPLOY_USER and GITLAB_DEPLOY_TOKEN must be set")
        sys.exit(1)
    return user, token


def get_clone_url(service: str, group: str = GITLAB_GROUP) -> str:
    """Build HTTPS clone URL with deploy token credentials."""
    user, token = _get_credentials()
    return f"https://{user}:{token}@{GITLAB_HOST}/{group}/{service}.git"


def run_git(args: list[str], cwd: Path | None = None) -> bool:
    """Run a git command, return True on success."""
    result = subprocess.run(
        ["git"] + args,
        cwd=cwd,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        report = f"  FAIL: git {' '.join(args)}"
        if result.stderr:
            report += f"\n  stderr: {result.stderr.strip()}"
        print(_URL_CREDENTIALS_RE.sub("://***@", report))
        return False
    return True


def clone_all() -> None:
    """Shallow-clone the initial bootstrap set (ALL_REPOS)."""
    repos_dir = get_repos_dir()
    repos_dir.mkdir(parents=True, exist_ok=True)

    total = len(ALL_REPOS)
    cloned = 0
    skipped = 0
    failed = 0

    for i, service in enumerate(ALL_REPOS, 1):
        dest = repos_dir / service
        print(f"[{i}/{total}] {service} ... ", end="", flush=True)

        if dest.exists() and (dest / ".git").exists():
            print("already cloned, skipping")
            skipped += 1
            continue

        url = get_clone_url(service)
        if run_git(["clone", "--depth", "1", url, str(dest)]):
            print("OK")
            cloned += 1
        else:
            print("FAILED")
            failed += 1

    print(f"\nDone: {cloned} cloned, {skipped} skipped, {failed} failed")


def pull_all() -> None:
    """Git pull in all cloned service repos (bootstrap set)."""
    repos_dir = get_repos_dir()

    if not repos_dir.exists():
        print(f"ERROR: {repos_dir} does not exist. Run 'clone' first.")
        sys.exit(1)

    total = len(ALL_REPOS)
    updated = 0
    skipped = 0
    failed = 0

    for i, service in enumerate(ALL_REPOS, 1):
        dest = repos_dir / service
        print(f"[{i}/{total}] {service} ... ", end="", flush=True)

        if not dest.exists() or not (dest / ".git").exists():
            print("not cloned, skipping")
            skipped += 1
            continue

        if run_git(["pull"], cwd=dest):
            print("OK")
            updated += 1
        else:
            print("FAILED")
            failed += 1

    print(f"\nDone: {updated} updated, {skipped} skipped, {failed} failed")


def pull_one(name: str) -> None:
    """Update a single cloned repository."""
    dest = get_repos_dir() / resolve_repo(name)[2]
    if not (dest / ".git").is_dir():
        print(f"ERROR: repo not cloned: {name}")
        sys.exit(1)
    if run_git(["pull"], cwd=dest):
        print(f"updated: {dest}")
    else:
        print(f"FAILED to pull {name}")
        sys.exit(1)


def add_repo(name: str) -> None:
    """Clone a single repo from the lalafo or a mobile client group by name.

    Validates the name, checks repo existence via GitLab API, skips if already cloned,
    otherwise does a shallow clone.
    """
    group, project, directory = resolve_repo(name)
    _, token = _get_credentials()
    repos_dir = get_repos_dir()
    repos_dir.mkdir(parents=True, exist_ok=True)
    dest = repos_dir / directory

    if (dest / ".git").is_dir():
        print(f"already cloned: {dest}")
        return

    probe_url = f"{GITLAB_API_BASE}/projects/{group}%2F{project}"
    resp = requests.get(probe_url, headers={"PRIVATE-TOKEN": token}, timeout=30)
    if resp.status_code == 404:
        print(f"ERROR: repo not found in group {group}: {project}")
        sys.exit(1)
    if resp.status_code >= 400:
        print(f"ERROR: GitLab API returned {resp.status_code} for {name}")
        sys.exit(1)

    url = get_clone_url(project, group)
    if run_git(["clone", "--depth", "1", url, str(dest)]):
        print(f"cloned: {dest}")
    else:
        print(f"FAILED to clone {name}")
        sys.exit(1)


def fetch_all_projects() -> list[dict]:
    """Fetch all projects in the lalafo group via GitLab API with pagination."""
    _, token = _get_credentials()

    projects: list[dict] = []
    page = 1
    while True:
        url = (
            f"{GITLAB_API_BASE}/groups/{GITLAB_GROUP}/projects"
            f"?per_page=100&simple=true&archived=false&page={page}"
        )
        resp = requests.get(url, headers={"PRIVATE-TOKEN": token}, timeout=30)
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break
        projects.extend(batch)
        next_page = resp.headers.get("X-Next-Page", "")
        if not next_page:
            break
        page = int(next_page)
    return projects


def render_repos_md(projects: list[dict], repos_dir: Path, now: str) -> str:
    """Render a Markdown snapshot splitting cloned vs not-cloned repos."""
    rows: list[tuple[str, str, str, bool]] = []
    for p in projects:
        name = p["path"]
        activity = (p.get("last_activity_at") or "")[:10]
        desc = (p.get("description") or "").replace("|", "/").strip()
        cloned = (repos_dir / name / ".git").is_dir()
        rows.append((name, activity, desc, cloned))
    rows.sort(key=lambda r: r[0])

    cloned_rows = [r for r in rows if r[3]]
    not_cloned_rows = [r for r in rows if not r[3]]

    lines = [
        "# Lalafo GitLab Repositories",
        "",
        f"Snapshot of https://{GITLAB_HOST}/{GITLAB_GROUP} — refreshed {now}.",
        "Refresh command: `code_repos_sync.py list-remote`",
        "",
        (
            f"Total: {len(rows)} repos. "
            f"Cloned locally: {len(cloned_rows)}. "
            f"Not cloned: {len(not_cloned_rows)}."
        ),
        "",
        f"## Cloned locally ({len(cloned_rows)})",
        "",
        "| Repo | Last activity | Description |",
        "|---|---|---|",
    ]
    for name, activity, desc, _ in cloned_rows:
        lines.append(f"| {name} | {activity} | {desc} |")
    lines += [
        "",
        f"## Not cloned ({len(not_cloned_rows)})",
        "",
        "| Repo | Last activity | Description |",
        "|---|---|---|",
    ]
    for name, activity, desc, _ in not_cloned_rows:
        lines.append(f"| {name} | {activity} | {desc} |")
    lines.append("")
    return "\n".join(lines)


def resolve_repos_md_path(explicit: str | None) -> Path:
    """Resolve where to write REPOS.md. Priority: explicit > env > local layout > CWD > fallback."""
    if explicit:
        return Path(explicit)
    env_root = os.environ.get("ZEROCLAW_SKILL_OUTPUT_ROOT")
    if env_root:
        return Path(env_root) / "skills" / "lalafo-code" / "references" / "REPOS.md"
    script = Path(__file__).resolve()
    if script.parent.name == "scripts" and (script.parent.parent / "workspace").is_dir():
        return (
            script.parent.parent
            / "workspace"
            / "skills"
            / "lalafo-code"
            / "references"
            / "REPOS.md"
        )
    cwd_candidate = Path.cwd() / "skills" / "lalafo-code" / "references" / "REPOS.md"
    if (Path.cwd() / "skills").is_dir():
        return cwd_candidate
    return Path("/zeroclaw-data/template/workspace/skills/lalafo-code/references/REPOS.md")


def list_remote(explicit_output: str | None) -> None:
    """Fetch projects from GitLab and write a Markdown snapshot."""
    projects = fetch_all_projects()
    repos_dir = get_repos_dir()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    md = render_repos_md(projects, repos_dir, now=now)
    out = resolve_repos_md_path(explicit_output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md)
    print(f"Wrote {len(projects)} projects to {out}")


def _parse_list_remote_output() -> str | None:
    for i, a in enumerate(sys.argv):
        if a == "--output" and i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return None


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in ("clone", "pull", "list-remote", "add"):
        print("Usage: code_repos_sync.py <clone|pull [<name>]|add <name>|list-remote [--output PATH]>")
        sys.exit(1)

    command = sys.argv[1]
    repos_dir = get_repos_dir()
    print(f"Code repos directory: {repos_dir}")
    print(f"Command: {command}\n")

    if command == "clone":
        clone_all()
    elif command == "pull":
        if len(sys.argv) >= 3:
            pull_one(sys.argv[2])
        else:
            pull_all()
    elif command == "add":
        if len(sys.argv) < 3:
            print("Usage: code_repos_sync.py add <name>")
            sys.exit(1)
        add_repo(sys.argv[2])
    elif command == "list-remote":
        list_remote(_parse_list_remote_output())


if __name__ == "__main__":
    main()
