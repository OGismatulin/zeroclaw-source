"""Deterministic retention sweeper for the ZeroClaw data volume.

Allowlist-only: it deletes exactly what RULES describes and nothing else.
See docs/superpowers/specs/2026-08-26-volume-retention-janitor-design.md
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

# No rule may ever delete something younger than this, whatever its window is.
MIN_AGE_SECS = 86_400.0

_USER_DIR_RE = re.compile(r"^tg_\d+$")

# A match here vetoes every rule. fnmatch does not treat "/" specially, so
# "memory/*" also covers "memory/retro/2026-01-01.md".
DENY_PATTERNS: tuple[str, ...] = (
    "memory/*",
    "cron/*",
    ".zeroclaw/*",
    "skills/*",
    "scripts/*",
    "state/jira_watch/*",
    "state/retention/*",
    "state/agent-browser/profile/*",
    "state/agent-browser/audit.log",
    "*.db",
    "*.db-shm",
    "*.db-wal",
    "*brain.db*",
    "MEMORY.md",
    "MEMORY_SNAPSHOT.md",
    "USER.md",
    "SOUL.md",
    "IDENTITY.md",
    "TOOLS.md",
    "HEARTBEAT.md",
    "logs/runtime-trace.jsonl",
    "logs/prompt-trace.jsonl",
    "logs/daemon-stderr.log",
)


@dataclass(frozen=True, slots=True)
class Rule:
    name: str
    kind: str  # "file" | "dir"
    patterns: tuple[str, ...]
    max_age_days: float
    guard: Callable[[Path], bool] | None = None
    # other paths that stay or leave together with a match
    group: Callable[[Path], list[Path]] | None = None


@dataclass(frozen=True, slots=True)
class Candidate:
    rule: str
    path: Path
    rel: str
    size_bytes: int
    age_secs: float


def is_denied(rel_posix: str) -> bool:
    return any(fnmatch.fnmatch(rel_posix, pattern) for pattern in DENY_PATTERNS)


def entry_age_secs(path: Path, now: float) -> float:
    """Age of a file, or of the newest file inside a directory tree."""
    try:
        if path.is_file():
            return now - path.stat().st_mtime
    except OSError:
        return 0.0
    newest = 0.0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                newest = max(newest, os.stat(os.path.join(root, name)).st_mtime)
            except OSError:
                continue
    if newest == 0.0:
        try:
            newest = path.stat().st_mtime
        except OSError:
            return 0.0
    return now - newest


def workspace_dirs(data_root: Path) -> list[Path]:
    """Per-user workspaces, fail-closed.

    Only `tg_<digits>` dirs qualify, and the workspace itself must not be a
    symlink: a symlinked workspace would make every workspace-relative
    allowlist glob resolve into some other directory (template, another user).
    """
    root = data_root / "workspaces"
    if not root.is_dir():
        return []
    found: list[Path] = []
    for entry in sorted(root.iterdir()):
        if not _USER_DIR_RE.match(entry.name) or entry.is_symlink():
            continue
        workspace = entry / "workspace"
        if workspace.is_symlink() or not workspace.is_dir():
            continue
        found.append(workspace)
    return found


def open_paths() -> set[str]:
    """Absolute paths currently held open by any live process (Linux only).

    A snapshot, not a lock: it lowers the odds of touching something in use,
    it does not eliminate the TOCTOU window. Acceptable because every candidate
    is at least 24h old.
    """
    held: set[str] = set()
    proc = Path("/proc")
    if not proc.is_dir():
        return held
    for pid_dir in proc.iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            entries = list((pid_dir / "fd").iterdir())
        except OSError:
            continue
        for fd in entries:
            try:
                held.add(os.readlink(fd))
            except OSError:
                continue
    return held


def _is_held(real: Path, kind: str, open_files: set[str]) -> bool:
    """A directory counts as held when any file *inside* it is open.

    /proc/<pid>/fd links point at files, never at their parent directory, so an
    exact-path check alone would happily rmtree a directory in active use.
    """
    if str(real) in open_files:
        return True
    if kind != "dir":
        return False
    prefix = str(real) + os.sep
    return any(path.startswith(prefix) for path in open_files)


def _dir_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.stat(os.path.join(root, name)).st_size
            except OSError:
                continue
    return total


def _verdict(
    workspace: Path, rule: Rule, match: Path, now: float, open_files: set[str]
) -> str | None:
    """Why `match` has to stay (a key of the skip counters), None when it is due.

    Asked twice: for the plan and again right before the deletion.
    """
    # resolve first: a broken symlink answers False to is_file()/is_dir(), and
    # skipping it silently would hide a real oddity.
    try:
        real = match.resolve(strict=True)
    except OSError:
        return "unresolvable"
    if not (match.is_file() if rule.kind == "file" else match.is_dir()):
        return "kind"
    rel = match.relative_to(workspace).as_posix()
    if is_denied(rel):
        return "denied"
    # a symlink on the way would delete a file under another name
    if real != workspace.resolve() / rel:
        return "outside"
    members = [match, *(rule.group(match) if rule.group else [])]
    if any(_is_held(m.resolve(), rule.kind, open_files) for m in members):
        return "open"
    window = max(rule.max_age_days * 86_400.0, MIN_AGE_SECS)
    if min(entry_age_secs(m, now) for m in members) < window:
        return "too_young"
    if rule.kind == "dir" and any(
        is_denied(entry.relative_to(workspace).as_posix())
        for entry in match.rglob("*")
    ):
        return "denied"
    if rule.guard is not None and not rule.guard(match):
        return "guard"
    return None


def plan_workspace(
    workspace: Path,
    rules: Sequence[Rule],
    now: float,
    open_files: set[str],
) -> tuple[list[Candidate], dict[str, int]]:
    plan: list[Candidate] = []
    skipped: dict[str, int] = {
        "denied": 0,
        "too_young": 0,
        "open": 0,
        "outside": 0,
        "guard": 0,
        "unresolvable": 0,
    }
    seen: set[Path] = set()
    for rule in rules:
        for pattern in rule.patterns:
            for match in sorted(workspace.glob(pattern)):
                if match in seen:
                    continue
                reason = _verdict(workspace, rule, match, now, open_files)
                if reason is not None:
                    if reason in skipped:
                        skipped[reason] += 1
                    continue
                size = match.stat().st_size if rule.kind == "file" else _dir_size(match)
                age = entry_age_secs(match, now)
                seen.add(match)
                rel = match.relative_to(workspace).as_posix()
                plan.append(Candidate(rule.name, match, rel, size, age))
    return plan, skipped


def jira_run_is_delivered(run_dir: Path) -> bool:
    """True only when the analysis result reached the user. Fail-closed.

    `done_at` is NOT a run field (it lives on the queue entry — see
    jira_analysis_run.py:5951). `exhausted_at` alone is not enough either:
    _exhaust_terminal() sets it even for delivery_status not_started/partial,
    and those artifacts are the only local evidence of a failed run.
    """
    try:
        data = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    return data.get("delivery_status") == "complete" or data.get("status") == "delivered"


# Mirrors CLOSED in workspace/skills/replicate/scripts/replicate_lib/tasks.py.
REPLICATE_CLOSED_STATUSES = frozenset({"delivered", "failed", "expired"})
REPLICATE_MAX_AGE_DAYS = 30.0

# File names come from workspace/skills/catalog-db/scripts/ads_bulk_edit.py.
_BULK_EDIT_ID_RE = re.compile(
    r"^(?:plan|apply|batch)-(\d{8}T\d{6}Z-[0-9a-f]{8})[-.]"
)


def _workspace_and_replicate_rel(path: Path) -> tuple[Path, str] | None:
    """Locate the workspace root for a path under uploads/replicate/."""
    if path.is_absolute():
        ancestors = list(path.parents)
    else:
        ancestors = [Path(*path.parts[:i]) for i in range(len(path.parts) - 1, -1, -1)]
    for ancestor in ancestors:
        try:
            rel = path.relative_to(ancestor)
        except ValueError:
            continue
        parts = rel.parts
        if len(parts) >= 3 and parts[0] == "uploads" and parts[1] == "replicate":
            return ancestor, "/".join(parts)
    return None


def _safe_ref_id(value: object) -> str | None:
    if (
        isinstance(value, str)
        and value
        and "/" not in value
        and "\\" not in value
        and ".." not in value
    ):
        return value
    return None


def _read_object(path: Path) -> dict[str, object]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"not a JSON object: {path}")
    return data


def _named_paths(workspace: Path, value: object) -> Iterator[str]:
    """Real paths behind every string of a JSON value, resolved as the CLI does."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from _named_paths(workspace, item)
    elif isinstance(value, str):
        # the whole string, and each word of a saved command line
        for word in {value, *value.split()}:
            ref = word.removeprefix("@path:").removeprefix("@data:")
            if "/" in ref and len(ref) <= 4096:
                yield os.path.realpath(os.path.join(workspace, ref))


def _replicate_use(workspace: Path) -> tuple[list[str], list[str], set[str]] | None:
    """What Replicate tasks still need: (dirs of long closed tasks, dirs of live
    tasks, files named by live tasks). None means it cannot be told.

    Live is open or closed less than REPLICATE_MAX_AGE_DAYS ago. `input_file` is
    a JSON that names the media, only `dub` keeps the media path itself there.
    """
    root = workspace / "state" / "replicate"
    tasks_dir = root / "tasks"
    closed: list[str] = []
    live: list[str] = []
    sources: list[dict[str, object]] = []
    now = time.time()
    cutoff = now - REPLICATE_MAX_AGE_DAYS * 86_400.0
    if tasks_dir.is_symlink():
        return None
    try:
        tasks = sorted(tasks_dir.iterdir()) if tasks_dir.exists() else []
        for task_file in tasks:
            if not task_file.name.endswith(".json"):
                continue
            if task_file.is_symlink():
                return None
            changed_at = task_file.stat().st_mtime
            task = _read_object(task_file)
            status = task.get("status")
            if not isinstance(status, str):
                return None
            attempts = [a for a in task.get("attempts") or [] if isinstance(a, dict)]
            run_ids = [r for a in attempts if (r := _safe_ref_id(a.get("run_id")))]
            ids = run_ids + [
                p for a in attempts if (p := _safe_ref_id(a.get("prediction_id")))
            ]
            dirs = [f"uploads/replicate/{ref_id}/" for ref_id in ids]
            if task_id := _safe_ref_id(task.get("task_id")):
                dirs.append(f"uploads/replicate/dub/{task_id}/")
            if status in REPLICATE_CLOSED_STATUSES and changed_at <= cutoff:
                closed += dirs
                continue
            live += dirs
            sources.append(task)
            inputs = [
                a.get("input_file") for a in attempts if a.get("model") != "yandex/vot"
            ]
            if isinstance(pending := task.get("pending"), dict):
                inputs.append(pending.get("input_file"))
            named = [workspace / name for name in inputs if isinstance(name, str)]
            named += [root / "runs" / run_id / "run.json" for run_id in run_ids]
            sources += [_read_object(path) for path in named]
        # a chain interrupted before it got a task is resumed from its run.json
        sources += [
            _read_object(path)
            for path in root.glob("runs/*/run.json")
            if path.stat().st_mtime > cutoff
        ]
        # `@file:<id>` works until the upload expires on Replicate
        uploads = root / "files.jsonl"
        lines = uploads.read_text(encoding="utf-8") if uploads.exists() else ""
        for line in lines.splitlines():
            try:
                record = json.loads(line)
                if record["expires_at"] > now:
                    sources.append(record)
            except (ValueError, KeyError, TypeError):
                continue
        used = {path for item in sources for path in _named_paths(workspace, item)}
    except (OSError, ValueError, TypeError):
        return None
    return closed, live, used


def replicate_upload_is_deletable(path: Path) -> bool:
    """Fail-closed guard for uploads/replicate/**.

    Deletable only when the file lies in the output directory of a task closed
    long enough ago and no live task made or names it. Files without a task
    stay: the owner allowed closed tasks only.
    """
    located = _workspace_and_replicate_rel(path)
    if located is None:
        return False
    workspace, rel_posix = located
    use = _replicate_use(workspace)
    if use is None:
        return False
    closed, live, used = use
    return (
        rel_posix.startswith(tuple(closed))
        and not rel_posix.startswith(tuple(live))
        and not _is_held(path.resolve(), "file", used)
    )


def youtube_run_is_deletable(run_dir: Path) -> bool:
    """Only `delivered` goes, and not while a Replicate task needs the video."""
    try:
        data = _read_object(run_dir / "result.json")
    except (OSError, ValueError):
        return False
    # the receipt names its own run: a linked or copied one proves nothing
    own = f"uploads/youtube/{run_dir.parent.name}/{run_dir.name}/result.json"
    if data.get("status") != "delivered" or data.get("receipt_path") != own:
        return False
    use = _replicate_use(run_dir.parents[3])
    return use is not None and not _is_held(run_dir.resolve(), "dir", use[2])


def bulk_edit_set(path: Path) -> list[Path]:
    """A plan, its receipt and batches leave together: apply/verify need the plan."""
    match = _BULK_EDIT_ID_RE.match(path.name)
    return [] if match is None else list(path.parent.glob(f"*-{match[1]}[-.]*"))


RULES: tuple[Rule, ...] = (
    Rule("graylog-dumps", "file", ("uploads/graylog/*",), 7.0),
    Rule(
        "gsheets-exports",
        "file",
        ("uploads/google_sheets/*", "state/gsheets_jobs/*", "logs/gsheets_jobs/*"),
        7.0,
    ),
    # legacy orphan names only; fork patch #35 stops new ones from accumulating
    Rule("trace-temp", "file", ("logs/runtime-trace.tmp.*",), 1.0),
    Rule("stderr-prev", "file", ("logs/*.prev.log",), 14.0),
    Rule("prompt-trace-rotated", "file", ("logs/prompt-trace.jsonl.[123]",), 14.0),
    Rule("images", "file", ("images/*",), 30.0),
    Rule(
        "uploads-agent",
        "file",
        ("uploads/jira/**/*", "uploads/diagrams/**/*"),
        30.0,
    ),
    Rule(
        "replicate-uploads",
        "file",
        ("uploads/replicate/**/*",),
        REPLICATE_MAX_AGE_DAYS,
        guard=replicate_upload_is_deletable,
    ),
    Rule(
        "jira-runs",
        "dir",
        ("state/jira_tasks/*/runs/*",),
        30.0,
        guard=jira_run_is_delivered,
    ),
    Rule("commits-digest-state", "dir", ("state/lalafo_commits_digest/*",), 30.0),
    Rule(
        "agent-browser-scratch",
        "file",
        (
            "state/agent-browser/*.js",
            "state/agent-browser/*.png",
            "state/agent-browser/shots/*",
        ),
        30.0,
    ),
    Rule("sql-scratch", "file", ("state/sql/*",), 30.0),
    # выгрузки агентов с данными людей; история и реестр лежат рядом и не чистятся
    Rule("errors-digest-work", "dir", ("state/lalafo_errors_digest/work/*",), 14.0),
    Rule(
        "youtube-runs",
        "dir",
        ("uploads/youtube/*/run-*",),
        30.0,
        guard=youtube_run_is_deletable,
    ),
    Rule(
        "catalog-bulk-edit",
        "file",
        ("state/catalog_bulk_edit/*",),
        90.0,
        group=bulk_edit_set,
    ),
)


def _delete(candidate: Candidate) -> None:
    if candidate.path.is_dir():
        shutil.rmtree(candidate.path)
    else:
        candidate.path.unlink()


def _normalize_users(users: Sequence[str] | None) -> set[str] | None:
    """Accept both `83292437` and `tg_83292437` — a silent 0-workspace scan is
    worse than a lenient filter."""
    if users is None:
        return None
    return {u if u.startswith("tg_") else f"tg_{u}" for u in users}


def _write_report(
    workspace: Path,
    *,
    rows: Sequence[dict[str, object]],
    skipped: dict[str, int],
    moment: float,
    dry_run: bool,
) -> str | None:
    """Write the per-workspace report atomically. Returns an error, never raises.

    The report is the only artifact the operator reads before enabling deletion,
    so it is written in BOTH modes and reflects real outcomes.
    """
    payload = {
        "ran_at": datetime.fromtimestamp(moment, tz=UTC).isoformat(),
        "dry_run": dry_run,
        "planned": len(rows),
        "deleted": sum(1 for r in rows if r["outcome"] == "deleted"),
        "failed": sum(1 for r in rows if r["outcome"] == "failed"),
        "freed_bytes": sum(
            int(r["size_bytes"]) for r in rows if r["outcome"] == "deleted"
        ),
        "skipped": skipped,
        "candidates": list(rows),
    }
    report_dir = workspace / "state" / "retention"
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
        tmp = report_dir / "last-run.json.tmp"
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        tmp.replace(report_dir / "last-run.json")
    except OSError as exc:
        return str(exc)
    return None


def sweep(
    data_root: Path,
    *,
    rules: Sequence[Rule] = RULES,
    apply: bool = False,
    now: float | None = None,
    users: Sequence[str] | None = None,
    rule_names: Sequence[str] | None = None,
) -> dict[str, object]:
    moment = time.time() if now is None else now
    active = [r for r in rules if rule_names is None or r.name in set(rule_names)]
    by_name = {rule.name: rule for rule in active}
    wanted = _normalize_users(users)
    held = open_paths()

    per_rule: dict[str, dict[str, int]] = {}
    skipped_total: dict[str, int] = {}
    errors: list[dict[str, str]] = []
    candidates: list[dict[str, object]] = []
    planned = deleted = failed = freed = workspaces = 0

    for workspace in workspace_dirs(data_root):
        if wanted is not None and workspace.parent.name not in wanted:
            continue
        workspaces += 1
        plan, skipped = plan_workspace(workspace, active, moment, held)
        for reason, count in skipped.items():
            skipped_total[reason] = skipped_total.get(reason, 0) + count

        rows: list[dict[str, object]] = []
        for candidate in plan:
            planned += 1
            row: dict[str, object] = {
                "rule": candidate.rule,
                "rel": candidate.rel,
                "size_bytes": candidate.size_bytes,
                "age_days": round(candidate.age_secs / 86_400, 1),
                "outcome": "planned",
            }
            bucket = per_rule.setdefault(candidate.rule, {"files": 0, "bytes": 0})
            # the plan may be minutes old: ask every question again
            if apply and _verdict(
                workspace, by_name[candidate.rule], candidate.path, moment, open_paths()
            ):
                row["outcome"] = "kept"
            elif apply:
                try:
                    _delete(candidate)
                except OSError as exc:
                    row["outcome"] = "failed"
                    row["error"] = str(exc)
                    failed += 1
                    errors.append({"path": candidate.rel, "error": str(exc)})
                else:
                    row["outcome"] = "deleted"
                    deleted += 1
                    freed += candidate.size_bytes
                    bucket["files"] += 1
                    bucket["bytes"] += candidate.size_bytes
            else:
                bucket["files"] += 1
                bucket["bytes"] += candidate.size_bytes
            rows.append(row)
            candidates.append({"user": workspace.parent.name, **row})

        report_error = _write_report(
            workspace, rows=rows, skipped=skipped, moment=moment, dry_run=not apply
        )
        if report_error is not None:
            errors.append(
                {
                    "path": f"{workspace.parent.name}/state/retention",
                    "error": report_error,
                }
            )

    usage = shutil.disk_usage(data_root)
    return {
        "dry_run": not apply,
        "scanned_workspaces": workspaces,
        "planned": planned,
        "deleted": deleted,
        "failed": failed,
        "freed_bytes": freed,
        "per_rule": [
            {"rule": name, **counts} for name, counts in sorted(per_rule.items())
        ],
        "skipped": skipped_total,
        "errors": errors,
        "candidates": candidates,
        "free_bytes": usage.free,
        "total_bytes": usage.total,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Delete stale ZeroClaw artifacts by the retention rule table."
    )
    parser.add_argument("--data-root", required=True)
    parser.add_argument(
        "--apply", action="store_true", help="actually delete (default: dry-run)"
    )
    parser.add_argument("--user", action="append", default=None)
    parser.add_argument("--rule", action="append", default=None)
    args = parser.parse_args(argv)

    data_root = Path(args.data_root)
    if not data_root.is_dir():
        print(json.dumps({"error": f"data-root not a directory: {data_root}"}))
        return 2
    unknown = sorted(set(args.rule or []) - {rule.name for rule in RULES})
    if unknown:
        print(json.dumps({"error": f"unknown rules: {unknown}"}))
        return 2

    report = sweep(data_root, apply=args.apply, users=args.user, rule_names=args.rule)
    print(json.dumps(report, ensure_ascii=False))
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
