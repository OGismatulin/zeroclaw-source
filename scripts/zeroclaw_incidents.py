#!/usr/bin/env python3
"""Deterministic incident digest over per-user runtime evidence.

Reads what actually broke (tool failures, provider failures, cron runs,
delegate results) and keeps it in a durable daily snapshot, because the
runtime trace is a 5000-entry ring that no longer covers a full report
window for an active user.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from collections import Counter
from contextlib import closing
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta, timezone
from functools import partial
from itertools import chain
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo
import argparse
import ast
import hashlib
import fcntl
import time
import unicodedata
import warnings
import json
import os
import posixpath
import re
import shlex
import sqlite3
import sys

try:  # the image ships both scripts side by side; tests import from scripts/
    import volume_janitor
except ImportError:  # pragma: no cover - packaging guard
    from scripts import volume_janitor  # type: ignore[no-redef]

MAX_ERROR_CHARS = 400
MAX_DETAIL_CHARS = 300
#: The report covers a LOCAL day; every stamp it prints is in this zone.
DEFAULT_TIMEZONE = "Asia/Bishkek"
DEFAULT_SWEEP_INTERVAL_SECS = 1800.0


def _clip(text: object, limit: int) -> str:
    value = "" if text is None else str(text)
    value = " ".join(value.split())
    return value if len(value) <= limit else value[:limit] + "…"


REDACTED = "[REDACTED]"
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)", re.DOTALL),
     REDACTED),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), rf"\1 {REDACTED}"),
    (re.compile(
        r"(?i)\b([\w.-]*(?:token|secret|password|passwd|api[_-]?key|authorization|credential)[\w.-]*)"
        r"(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
    ), rf"\1\2{REDACTED}"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), REDACTED),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{10,}"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), REDACTED),
    (re.compile(r"\bfo1_[A-Za-z0-9_-]{10,}"), REDACTED),
    (re.compile(r"\bFlyV1\s+\S+"), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), REDACTED),
)


def _scrub(text: object) -> str:
    value = "" if text is None else str(text)
    for pattern, replacement in _SECRET_PATTERNS:
        value = pattern.sub(replacement, value)
    return value


_QUESTION_SUBSTITUTIONS = (
    (re.compile(r"https?://\S+", re.I), " tokenurl "),
    (re.compile(r"[\w.+-]+@[\w.-]+\.[a-z]{2,}", re.I), " tokenemail "),
    (re.compile(r"(?<!\w)@[\w_]+"), " tokenhandle "),
    (re.compile(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", re.I), " tokenuuid "),
    (re.compile(r"\b\d{1,4}[./-]\d{1,2}[./-]\d{1,4}\b"), " tokendate "),
    (re.compile(r"(?<!\w)\+?\d[\d ()-]{7,}\d(?!\w)"), " tokenphone "),
    (re.compile(r"(?<!\w)\d+(?:[.,]\d+)?(?!\w)"), " tokennumber "),
)


def _question_hash(text: str, version: str) -> str | None:
    value = unicodedata.normalize("NFKC", text).lower().replace("ё", "е")
    value = _scrub(value)
    for pattern, replacement in _QUESTION_SUBSTITUTIONS:
        value = pattern.sub(replacement, value)
    value = " ".join(re.sub(r"[^\w\s]", " ", value).split())
    if not value:
        return None
    return "sha256:" + hashlib.sha256((version + "\0" + value).encode()).hexdigest()


def question_hash(text: str) -> str | None:
    return _question_hash(text, "v1")


_TELEGRAM_QUESTION_HEADER = "Current Telegram context (request-scoped):"
_TELEGRAM_QUESTION_FIELDS = ("user_id", "username", "chat_id", "chat_type", "chat_title")
_TELEGRAM_QUESTION_SUFFIX = [
    "", "Rules:",
    "- Use this context only when relevant to the current request.",
    "- If the user asks about their Telegram identity or current chat, answer from this context.",
    "- Do not infer the current Telegram user from USER.md or global owner context.",
    "- Do not mention these identifiers unless the user asked or the task requires it.",
    "", "Current user message:",
]
_QUESTION_ENVELOPE_MARKERS = (
    _TELEGRAM_QUESTION_HEADER, "Current user message:", "Conversation history:",
    "File attached by user:", "Files attached by user:", "[IMAGE:", "[Voice",
)


def question_body_hash_v2(text: str) -> str | None:
    if text.startswith(_TELEGRAM_QUESTION_HEADER + "\n"):
        parts = text.split("\n", 14)
        if len(parts) != 15 or parts[6:14] != _TELEGRAM_QUESTION_SUFFIX:
            return None
        for line, field in zip(parts[1:6], _TELEGRAM_QUESTION_FIELDS, strict=True):
            prefix = f"- {field}: "
            if not line.startswith(prefix) or not line[len(prefix):].strip() or "\r" in line:
                return None
        text = parts[14]
    elif any(marker in text for marker in _QUESTION_ENVELOPE_MARKERS):
        return None
    if text.startswith("[в ответ на сообщение ") or "[Voice" in text or "[IMAGE:" in text:
        return None
    return _question_hash(text, "v2")


def _safe_clip(text: object, limit: int) -> str:
    return _clip(_scrub(text), limit)


@dataclass(frozen=True, slots=True)
class Incident:
    id: str
    ts: str
    user: str
    source: str
    severity: str
    channel: str
    channel_ref: str | None
    kind: str
    tool: str | None
    agent_alias: str | None
    model: str | None
    provider: str | None
    error_kind: str | None
    error_disposition: str | None
    error: str
    detail: str | None
    location: str | None
    turn_id: str | None
    gate: bool
    tool_call_id: str | None = None
    task_ids: list[str] | None = None
    policy_reason: str | None = None
    input_path: str | None = None
    parent_tool: str | None = None
    gate_reason: str | None = None
    skill: str | None = None
    blocked_command: str | None = None
    tail: dict | None = None

    def as_dict(self) -> dict:
        return {f.name: getattr(self, f.name) for f in fields(self)}

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), ensure_ascii=False, sort_keys=True)


def _native_kind(row: dict) -> str | None:
    event = row.get("event") or {}
    category = event.get("category")
    severity = row.get("severity_text")
    if event.get("outcome") == "failure":
        if category == "tool":
            return "tool_failure"
        if category == "provider":
            return "provider_failure"
        return "runtime_error"
    if severity == "ERROR":
        return "runtime_error"
    attrs = row.get("attributes") or {}
    if severity == "WARN" and category == "provider" and attrs.get("error_kind"):
        return "provider_retry"
    return None


def _legacy_kind(row: dict) -> str | None:
    if row.get("success") is not False:
        return None
    etype = row.get("event_type") or ""
    if etype == "mcp_connect_failure":
        return "mcp_failure"
    if etype == "tool_call_result":
        return "tool_failure"
    return "runtime_error"


def classify_channel(row: dict, zc: dict) -> tuple[str, str | None]:
    """Attribute one trace row to its ORIGIN channel. Order is load-bearing.

    A jira run is launched from a cron job and executes through delegates, so
    the most specific profile must win or jira incidents dissolve into cron.
    Provider and MCP failures are a `kind`, never a channel: nearly all of
    them happen inside a cron job, and a separate "provider" section would
    empty the section the operator actually looks at.
    """
    if str(zc.get("runtime_profile") or "").startswith("jira_"):
        return "jira", zc.get("agent_alias")
    if zc.get("cron_job_id"):
        return "cron", zc.get("cron_job_id")
    if zc.get("agent_alias"):
        return "delegate", zc.get("agent_alias")
    return "chat", None


_POLICY_BLOCK_PREFIX = "Command not allowed by security policy: "
# Verbs the shell policy blocks outright: the block IS the guard working.
# pip/pip3/npm/cargo are IN autonomy.allowed_commands (config.toml:499-533),
# so a block naming them is about how the command was written, not the
# guard doing its job — removed (fix round 1, F6). sed/mkdir/awk/tee are the
# original's four; rm/mv/chmod/chown/sudo/kill/dd are genuinely outside the
# live allowlist and stay.
_GUARD_DIRECT_CMD_RE = re.compile(
    r"^\s*(sed|mkdir|awk|tee|rm|mv|chmod|chown|sudo|kill|dd)\b"
)
# Coordinator poking directly at cron/jobs.db is discovery-ban territory
# (fix round 1, F2), but only when attributable to a known, non-"unknown"
# alias — an unknown/missing alias must never be assumed to be the
# coordinator.
_CRON_DB_RE = re.compile(r"\bcron/jobs\.db\b")
_CANCELLED_BY_USER = "request cancelled by user"
# Exact literal (fix round 1, F3): equality against the WHOLE stripped
# error, never a substring — the same JSON embedded in a larger genuinely
# broken message is a real defect, not the idempotency fence.
_VIS_WORKER_BOUND = '{"error": "visualization worker is already bound"}'
_TIMEOUT_RE = re.compile(r"tim(ed|e) ?out", re.IGNORECASE)
_ANALYST_ALIAS_RE = re.compile(r"^analyst(_|$)")
# Whitelists only the two ported actions (fix round 1, F5) — the old
# pattern silenced EVERY disabled jira action, including a genuinely
# misconfigured create_ticket. Accepts straight quotes (the live form),
# backticks (the brief's original test), or no quote at all.
_JIRA_MYSELF_RE = re.compile(r"^Action ['`]?(myself|list_projects)['`]? is not enabled")
# Load-bearing, not belt (fix round 1, F4): the live text is lowercase
# `state_conflict: attachment[0] is missing: ...`, which the case-sensitive
# "StateConflict" check does not catch. Checked before any literal/pattern
# match so it wins even over an apparent guard-literal prefix.
_ATTACHMENT_MISSING_RE = re.compile(r"attachment\[[^\]]*\]\s+is\s+missing")
_GATE_LITERALS = (
    "Skipped duplicate tool call",
    "Cancelled by hook:",
    # Defensive only: this WARN is not captured by the rules in spec 4.2.
    "Cost tracking: no pricing entry found",
)


def is_expected_gate(error: str, tool: str | None, agent_alias: str | None) -> bool:
    """True when the failure is a guard doing its job, not a defect.

    Ported (not imported) from the nightly-retro classifier: that file lives
    in the user workspace and syncs on its own cadence, so the image cannot
    depend on it. Disqualifications come first — never mask a real bug.
    """
    if not error:
        return False
    if _ATTACHMENT_MISSING_RE.search(error):
        return False
    # A policy refusal quotes the command itself, so `timeout` in it is not an outcome.
    if not error.startswith(_POLICY_BLOCK_PREFIX) and _TIMEOUT_RE.search(error):
        return False
    if "StateConflict" in error:
        return False
    if agent_alias and _ANALYST_ALIAS_RE.match(agent_alias):
        return False
    stripped = error.strip()
    if stripped == _VIS_WORKER_BOUND:
        return True
    if tool == "jira" and _JIRA_MYSELF_RE.match(stripped):
        return True
    if error.startswith(_POLICY_BLOCK_PREFIX):
        cmd = error[len(_POLICY_BLOCK_PREFIX):]
        if _GUARD_DIRECT_CMD_RE.match(cmd):
            return True
        if _CRON_DB_RE.search(cmd):
            return bool(agent_alias) and agent_alias != "unknown"
        return False
    return any(error.startswith(literal) for literal in _GATE_LITERALS)


POLICY_REASONS = frozenset({
    "readonly", "command_not_allowed", "shell_expansion", "process_substitution",
    "output_redirect", "input_redirect", "background", "argument_not_allowed",
    "path_not_allowed", "approval_required", "high_risk", "invalid_syntax",
})
LEGACY_OUTPUT_LIMIT = 262144
MAX_TASK_IDS = 20
MAX_ID_CHARS = 128
_SECRET_PATH_RE = re.compile(
    r"(^|/)(\.env[^/]*|\.ssh|\.aws|\.gnupg|\.netrc|secrets?|credentials?|auth[-_.]?profiles?[^/]*"
    r"|[^/]*\.(pem|key|p12|pfx)|id_(rsa|dsa|ecdsa|ed25519)|[^/]*(token|password|secret)[^/]*)(/|$)",
    re.IGNORECASE,
)
_WORKSPACE_ABS_RE = re.compile(r"^/zeroclaw-data/workspaces/tg_[^/]+/workspace/")


def _as_diagnostic(value: object) -> dict | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and len(value) <= LEGACY_OUTPUT_LIMIT:
        try:
            parsed = json.loads(value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _legacy_output_diagnostic(output: object) -> dict | None:
    if isinstance(output, dict):
        data = output.get("data")
        if isinstance(data, dict):
            return data
        output = output.get("text")
    if not isinstance(output, str) or len(output) > LEGACY_OUTPUT_LIMIT:
        return None
    if output.startswith("{"):
        start = 0
    else:
        marker = output.find("\n{")
        if marker < 0:
            return None
        start = marker + 1
    try:
        parsed, _end = json.JSONDecoder().raw_decode(output, start)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _diagnostic(attrs: dict) -> dict | None:
    if "tool_diagnostic" in attrs:
        return _as_diagnostic(attrs.get("tool_diagnostic"))
    return _legacy_output_diagnostic(attrs.get("output"))


def _policy_reason(diagnostic: dict | None) -> str | None:
    if not diagnostic or "policy_reason" not in diagnostic:
        return None
    value = diagnostic.get("policy_reason")
    return value if isinstance(value, str) and value in POLICY_REASONS else "unknown"


def _id_list(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    return [
        _clip(item, 64) for item in value[:MAX_TASK_IDS]
        if isinstance(item, (str, int)) and not isinstance(item, bool)
    ]


def _await_outcome(diagnostic: dict | None) -> tuple[str | None, list[str] | None]:
    if not diagnostic or diagnostic.get("status") not in ("timeout", "complete"):
        return None, None
    pending = _id_list(diagnostic.get("pending"))
    missing = _id_list(diagnostic.get("missing"))
    failed = _id_list(diagnostic.get("failed"))
    if pending is None or missing is None or failed is None:
        return None, None
    task_ids = list(dict.fromkeys([*failed, *pending, *missing])) or None
    if failed:
        return "tool_failure", task_ids
    if missing:
        return "delegate_missing", task_ids
    if pending:
        return "delegate_wait", task_ids
    return None, None


def _normalize_input_path(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    raw = _WORKSPACE_ABS_RE.sub("", raw)
    if raw.startswith("/") or raw.startswith("~") or "\x00" in raw:
        return "outside_workspace"
    parts = [part for part in raw.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        return "outside_workspace"
    cleaned = "/".join(parts)
    if not cleaned:
        return None
    if _SECRET_PATH_RE.search(cleaned):
        return "sensitive_path"
    return _safe_clip(cleaned, MAX_DETAIL_CHARS)


_GREP_HEAD_RE = re.compile(r"(?:git(?:\s+-C\s+\S+)?\s+)?grep\s")


def _last_segment(command: str) -> str:
    quote = None
    start = 0
    i = 0
    while i < len(command):
        ch = command[i]
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"":
            quote = ch
        elif command.startswith(("||", "&&"), i):
            start = i + 2
            i += 2
            continue
        elif ch in "|;":
            start = i + 1
        i += 1
    return command[start:]


_EXIT_STATUS_RE = re.compile(r"^exit status (\d+)(?::\s*|$)")


# Общие последние строки git причину не называют: она стоит перед ними.
_DECISIVE_LINE_RE = re.compile(
    r"^(?:fatal|error): (?!failed to push some refs|Could not read from remote repository)",
    re.MULTILINE)


def _drop_leading_output(error: str) -> str:
    """Вывод команды перед строкой `fatal: `/`error: ` делает подпись карточки уникальной."""
    status = _EXIT_STATUS_RE.match(error)
    head = status.group(0) if status else ""
    body = error[len(head):]
    decisive = _DECISIVE_LINE_RE.search(body)
    return head + body[decisive.start():] if decisive else error


def _is_grep_no_match(command: object, output: object, error: object) -> bool:
    if not isinstance(command, str):
        return False
    last = _last_segment(command).lstrip()
    if not _GREP_HEAD_RE.match(last):
        return False
    if "2>" in last:
        return False
    text = output.get("text") if isinstance(output, dict) else output
    if not isinstance(text, str) or text.strip():
        return False
    message = str(error or "").strip()
    status = _EXIT_STATUS_RE.match(message)
    return not message or bool(status and status[1] == "1" and status.end() == len(message))


_RUN_NO_TARGETS_RE = re.compile(
    r"exit status 7: Юзер [0-9]+ · (?:stage|prod) · уровень [2-9]\n"
    r"❌ ОТКАЗ, гейты: \['no_targets'\]\nНичего не отправлялось\.\n?"
)


def _run_gate_reason(output: object, error: object) -> str | None:
    # stderr пуст — shell переносит stdout в error, output остаётся пустой строкой.
    if output != "" or not isinstance(error, str):
        return None
    return "run_no_targets" if _RUN_NO_TARGETS_RE.fullmatch(error.replace("\r\n", "\n")) else None


def _micromarket_gate_reason(user: str, command: object, output: object, error: object) -> str | None:
    if (not isinstance(command, str) or not re.fullmatch(r"""[\w ./=+'"-]+""", command)
            or not isinstance(error, str)):
        return None
    try:
        argv = shlex.split(command)
    except ValueError:
        return None
    workspace = f"/zeroclaw-data/workspaces/{user}/workspace/"
    if (len(argv) < 3 or argv[0] != "python3" or argv[2] not in ("offer", "run")
            or argv[1].removeprefix(workspace).removeprefix("./")
            != "skills/micromarket-db/scripts/micromarket_levels.py"):
        return None
    if argv[2] == "run":
        return _run_gate_reason(output, error)
    lines = _EXIT_STATUS_RE.sub("", error, count=1).splitlines()
    prefix = "RETRO_TOOL_OUTCOME "
    if len(lines) != 2 or not lines[1].startswith(prefix):
        return None
    try:
        marker = json.loads(lines[1].removeprefix(prefix), object_pairs_hook=tuple)
    except ValueError:
        return None
    text = output.get("text") if isinstance(output, dict) else output
    if not isinstance(text, str):
        return None
    for reason in ("phone_ambiguous", "no_targets"):
        if not isinstance(marker, tuple) or len(marker) != 2 or not all(
            pair in marker for pair in (("operation", "micromarket_levels.offer"), ("reason", reason))
        ):
            continue
        if reason == "phone_ambiguous":
            if not text.strip() and re.fullmatch(
                r"phone .+ matches [0-9]+ users \[[^\]]+\]; re-run with --user-id", lines[0]
            ):
                return "offer_phone_ambiguous"
        elif re.fullmatch(r"snapshot saved: .+\.json", lines[0]) and "RETRO_TOOL_OUTCOME " not in text:
            return "offer_no_targets"
    return None


def normalize_trace_row(row: dict, user: str) -> Incident | None:
    """Map one trace row (native schema_version=2 OR legacy) to an Incident.

    Returns None for rows that are not failures. Counting by `event_type`
    alone undercounts ~37x: native rows put the event name in `message`.
    """
    if not isinstance(row, dict):
        return None
    native = "schema_version" in row
    kind = _native_kind(row) if native else _legacy_kind(row)
    if kind is None:
        return None
    ident = str(row.get("id") or "")
    ts = str(row.get("@timestamp") or row.get("timestamp") or "")
    if not ident or not ts:
        return None
    zc = row.get("zeroclaw")
    zc = zc if isinstance(zc, dict) else {}
    attrs = row.get("attributes")
    attrs = attrs if isinstance(attrs, dict) else {}
    payload = row.get("payload")
    payload = payload if isinstance(payload, dict) else {}
    tool = attrs.get("tool") or zc.get("tool") or payload.get("tool")
    envelope = zc.get("tool")
    parent_tool = str(envelope) if envelope and tool and str(envelope) != str(tool) else None
    if kind == "mcp_failure" and not tool:
        tool = payload.get("server")
    command = None
    input_path = None
    raw_input = attrs.get("input")
    if isinstance(raw_input, dict):
        command = raw_input.get("command")
        input_path = _normalize_input_path(raw_input.get("path"))
    if native:
        error = attrs.get("error") or attrs.get("error_reason") or row.get("message")
    else:
        error = payload.get("output") or payload.get("error") or row.get("message")
    location = None
    if attrs.get("_file"):
        location = f"{attrs['_file']}:{attrs.get('_line', '?')}"
    diagnostic = _diagnostic(attrs) if native else None
    policy_reason = _policy_reason(diagnostic)
    blocked = diagnostic.get("blocked_command") if diagnostic else None
    task_ids = None
    if kind == "tool_failure":
        refined, task_ids = _await_outcome(diagnostic)
        if refined:
            kind = refined
    call_id = attrs.get("tool_call_id")
    call_id = _clip(call_id, MAX_ID_CHARS) if call_id else None
    clipped_error = _safe_clip(error, MAX_ERROR_CHARS)
    channel, channel_ref = classify_channel(row, zc)
    gate = is_expected_gate(clipped_error, str(tool) if tool else None, zc.get("agent_alias"))
    gate_reason = None
    if (
        native and not gate and kind == "tool_failure" and str(tool) == "shell"
        and policy_reason is None
        and _is_grep_no_match(command, attrs.get("output"), attrs.get("error"))
    ):
        gate, gate_reason = True, "no_match"
    if (native and not gate and kind == "tool_failure" and tool == "shell"
            and row.get("message") == "tool failed: shell" and diagnostic is None):
        gate_reason = _micromarket_gate_reason(user, command, attrs.get("output"), attrs.get("error"))
        gate = gate_reason is not None
    if not gate and kind == "provider_failure" and clipped_error.strip() == _CANCELLED_BY_USER:
        gate, gate_reason = True, "cancelled"
    if not gate and kind == "tool_failure" and tool == "shell" and policy_reason is None:
        clipped_error = _clip(_drop_leading_output(_scrub(error)), MAX_ERROR_CHARS)
    return Incident(
        id=ident,
        ts=ts,
        user=user,
        source="trace",
        severity=str(row.get("severity_text") or "WARN"),
        channel=channel,
        channel_ref=channel_ref,
        kind=kind,
        tool=str(tool) if tool else None,
        agent_alias=zc.get("agent_alias"),
        model=zc.get("model") or attrs.get("model"),
        provider=zc.get("model_provider") or attrs.get("model_provider"),
        error_kind=attrs.get("error_kind"),
        error_disposition=attrs.get("error_disposition"),
        error=clipped_error,
        detail=_safe_clip(command, MAX_DETAIL_CHARS) if command else None,
        location=location,
        turn_id=_turn_key(row),
        gate=gate,
        gate_reason=gate_reason,
        tool_call_id=call_id or None,
        task_ids=task_ids,
        policy_reason=policy_reason,
        input_path=input_path,
        blocked_command=_clip(blocked, 64) if isinstance(blocked, str) and blocked else None,
        parent_tool=parent_tool,
    )


CRON_FAILURE_STATUSES = ("error", "degraded")
CRON_OK_STATUS = "ok"
CRON_DEGRADED_JOBS = frozenset(
    {"lalafo-errors-digest", "lalafo-commits-digest", "reach-merch-daily-brief",
     "reach-merch-weekly-brief"}
)


def _is_degraded_output(output: object) -> bool:
    if not isinstance(output, str):
        return False
    for line in output.splitlines():
        if line.strip():
            return line.strip().startswith("⚠")
    return False
_KIND_RE = re.compile(r"\bkind=([a-z_]+)")
_DISPOSITION_RE = re.compile(r"\bdisposition=([a-z_]+)")


def _parse_ts(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


SOURCE_OK = "ok"
SOURCE_NOT_INITIALIZED = "not_initialized"
SOURCE_UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class SourceRead:
    incidents: list[Incident]
    status: str


def _missing_status(*, seen: bool, never_created: bool) -> str:
    if seen or not never_created:
        return SOURCE_UNAVAILABLE
    return SOURCE_NOT_INITIALIZED


def _connect_ro(db: Path) -> sqlite3.Connection | None:
    if not db.is_file():
        return None
    try:
        return sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    except sqlite3.Error:
        return None


def cron_job_names(workspace: Path) -> dict[str, str]:
    """job_id -> human name. Trace rows only carry the id."""
    con = _connect_ro(workspace / "cron" / "jobs.db")
    if con is None:
        return {}
    try:
        return {str(i): str(n) for i, n in con.execute("SELECT id, name FROM cron_jobs") if n}
    except sqlite3.Error:
        return {}
    finally:
        con.close()


def read_cron_failures(
    workspace: Path,
    since: datetime,
    until: datetime,
    user: str,
    *,
    seen: bool = False,
    never_created: bool = False,
) -> SourceRead:
    """Failed cron runs from the per-user jobs.db (read-only, never written).

    `cron_runs.status` is ok | error | degraded (`skipped` lives on
    cron_jobs.last_status, not here). A failed delivery appends
    `delivery failed: …` to output, so the tail of output is the informative
    line.
    """
    db = workspace / "cron" / "jobs.db"
    if not db.is_file():
        return SourceRead([], _missing_status(seen=seen, never_created=never_created))
    con = _connect_ro(db)
    if con is None:
        return SourceRead([], SOURCE_UNAVAILABLE)
    try:
        rows = con.execute(
            "SELECT r.job_id, r.started_at, r.status, r.output, j.name"
            " FROM cron_runs r LEFT JOIN cron_jobs j ON j.id = r.job_id"
            " WHERE r.status IN (?, ?, ?) AND r.started_at >= ?",
            (*CRON_FAILURE_STATUSES, CRON_OK_STATUS,
             since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")),
        ).fetchall()
    except sqlite3.Error:
        return SourceRead([], SOURCE_UNAVAILABLE)
    finally:
        con.close()
    out: list[Incident] = []
    for job_id, started_at, status, output, name in rows:
        ts = _parse_ts(started_at)
        if ts is None or not (since <= ts < until):
            continue
        if status == CRON_OK_STATUS:
            if name not in CRON_DEGRADED_JOBS or not _is_degraded_output(output):
                continue
            first = next(line.strip() for line in output.splitlines() if line.strip())
            kind, severity, message = "cron_degraded", "WARN", first
        else:
            text = [line for line in (output or "").strip().splitlines()
                    if line.strip() not in ("", "stdout:", "stderr:")]
            kind = "cron_failure"
            severity = "ERROR" if status == "error" else "WARN"
            message = text[-1] if text else f"cron run {status}"
        out.append(
            Incident(
                id=f"cron:{job_id}:{started_at}", ts=str(started_at), user=user,
                source="cron", severity=severity,
                channel="cron", channel_ref=name or job_id, kind=kind,
                tool=None, agent_alias=None, model=None, provider=None,
                error_kind=status, error_disposition=None,
                error=_safe_clip(message, MAX_ERROR_CHARS), detail=None, location=None,
                turn_id=None, gate=False,
            )
        )
    return SourceRead(out, SOURCE_OK)


CRON_BUSY_SECS = 5.0
_JIRA_CRON_NAME = re.compile(
    r"jira-analysis-([A-Z][A-Z0-9]*-\d+)-([0-9a-f]{8})-(?:a\d+(?:-cont-[0-9a-f]{8})?|terminal)"
)


def cron_cleanup_journal(data_root: Path) -> Path:
    return data_root / "observability" / "cron-cleanup.jsonl"


def _jira_run_state(workspace: Path, key: str, prefix: str) -> str:
    """done | run_active | run_unknown; без прямого свидетельства — run_unknown."""
    state = workspace / "state"
    folders = list((state / "jira_tasks" / key / "runs").glob(f"{prefix}*"))
    if folders:
        if len(folders) > 1:
            return "run_unknown"
        try:
            run = json.loads((folders[0] / "run.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "run_unknown"
        identity = (1, folders[0].name, key)
        if not isinstance(run, dict) or (run.get("schema_version"), run.get("run_id"), run.get("key")) != identity:
            return "run_unknown"
        if (
            run.get("exhausted_at")
            or run.get("delivery_status") == "complete"
            or run.get("status") in ("delivered", "exhausted")
        ):
            return "done"
        return "run_active"
    try:
        queue = json.loads((state / "jira_watch/analysis_queue.json").read_text(encoding="utf-8"))
        entry = queue["tickets"].get(key)
        if isinstance(entry, dict) and str(entry.get("active_run_id") or "").startswith(prefix):
            closed = _parse_ts(entry.get("done_at")) or _parse_ts(entry.get("exhausted_at"))
            return "done" if closed else "run_active"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    try:
        rows = _json_lines(state / "jira_metrics/runs.jsonl")
    except (OSError, ValueError):
        return "run_unknown"
    latest = {row["run_id"]: row for row in rows if row.get("key") == key
              and isinstance(row.get("run_id"), str) and row["run_id"].startswith(prefix)}
    if len(latest) == 1 and next(iter(latest.values())).get("final") is True:
        return "done"
    return "run_unknown"


def _all_cron_failures(workspace: Path, now: datetime) -> list[Incident]:
    """Ошибки запусков любого возраста, которые умеет прочитать развёртка."""
    read = read_cron_failures(
        workspace, datetime(2000, 1, 1, tzinfo=timezone.utc), now + timedelta(days=1), workspace.parent.name)
    if read.status != SOURCE_OK:
        raise sqlite3.OperationalError("cron history is not readable")
    return read.incidents


def _jira_cron_decision(
    workspace: Path, row: sqlite3.Row, failed: set[str], unreadable: set[str], now: datetime
) -> str:
    match = _JIRA_CRON_NAME.fullmatch(row["name"])
    if match is None:
        return "unknown_name"
    try:
        schedule = json.loads(row["schedule"] or row["expression"] or "")
    except ValueError:
        return "not_one_shot"
    if not isinstance(schedule, dict) or schedule.get("kind") != "at":
        return "not_one_shot"
    last_run = _parse_ts(row["last_run"])
    if last_run is None:
        return "no_last_run"
    if now - last_run <= timedelta(days=1):
        return "young"
    state = _jira_run_state(workspace, *match.groups())
    if state != "done":
        return state
    if row["id"] in unreadable:
        return "unreadable_history"
    if row["last_status"] in CRON_FAILURE_STATUSES and row["id"] not in failed:
        return "no_history"
    return "delete"


def plan_jira_cron_cleanup(workspace: Path, now: datetime) -> list[dict]:
    """Все выключенные jira-analysis-* с решением по каждой; базу не меняет."""
    db = workspace / "cron" / "jobs.db"
    if not db.is_file():
        return []
    con = _connect_ro(db)
    if con is None:
        raise sqlite3.OperationalError("cron/jobs.db is not readable")
    con.row_factory = sqlite3.Row
    try:
        rows = con.execute(
            "SELECT id, name, schedule, expression, last_run, last_status FROM cron_jobs"
            " WHERE enabled = 0 AND name LIKE 'jira-analysis-%' ORDER BY last_run, id"
        ).fetchall()
        runs = con.execute(
            "SELECT job_id, started_at FROM cron_runs WHERE status IN (?, ?)", CRON_FAILURE_STATUSES
        ).fetchall()
    finally:
        con.close()
    readable = {incident.id for incident in _all_cron_failures(workspace, now)}
    failed = {str(job_id) for job_id, _ in runs}
    unreadable = {str(job_id) for job_id, started in runs if f"cron:{job_id}:{started}" not in readable}
    return [{**dict(row), "decision": _jira_cron_decision(workspace, row, failed, unreadable, now)} for row in rows]


def uncollected_cron_failures(
    data_root: Path, workspace: Path, job_ids: set[str], now: datetime
) -> dict[str, list[dict]]:
    """Ошибки этих заданий, которых нет ни в одном дневном файле развёртки."""
    known = {ident for path in snapshot_dir(data_root).glob("*.jsonl") for ident in _known_ids(path)}
    missing: dict[str, list[dict]] = {}
    for incident in _all_cron_failures(workspace, now):
        job_id = incident.id.removeprefix("cron:").removesuffix(f":{incident.ts}")
        if job_id in job_ids and incident.id not in known:
            missing.setdefault(job_id, []).append(incident.as_dict())
    return missing


def _removed_cron_names(data_root: Path, user: str) -> dict[str, str]:
    try:
        rows = _json_lines(cron_cleanup_journal(data_root))
    except (OSError, ValueError):
        return {}
    return {str(row["id"]): str(row["name"]) for row in rows
            if row.get("user") == user and row.get("id") and row.get("name")}


def _clean_user_jira_cron(data_root: Path, workspace: Path, now: datetime) -> int:
    rows = [row for row in plan_jira_cron_cleanup(workspace, now) if row["decision"] == "delete"]
    if not rows:
        return 0
    missing = uncollected_cron_failures(data_root, workspace, {row["id"] for row in rows}, now)
    con = sqlite3.connect(workspace / "cron" / "jobs.db", timeout=CRON_BUSY_SECS, isolation_level=None)
    try:
        # На старой схеме каскад стёр бы историю запусков.
        con.execute("PRAGMA foreign_keys=OFF")
        con.execute("BEGIN IMMEDIATE")
        try:
            gone = [row for row in rows if con.execute(
                "DELETE FROM cron_jobs WHERE id=? AND name=? AND enabled=0 AND last_run=?"
                " AND schedule IS ? AND expression IS ?",
                (row["id"], row["name"], row["last_run"], row["schedule"], row["expression"]),
            ).rowcount]
            if gone:
                journal = cron_cleanup_journal(data_root)
                journal.parent.mkdir(parents=True, exist_ok=True)
                records = "".join(json.dumps({
                    "ts": now.isoformat(), "user": workspace.parent.name,
                    **{field: row[field] for field in ("id", "name", "last_run", "last_status")},
                    "incidents": missing.get(row["id"], []),
                }) + "\n" for row in gone)
                # ASCII: обрыв записи не испортит кодировку всего файла.
                with journal.open("ab+") as handle:
                    # Оборванный прошлой записью хвост не должен склеиться с новой строкой.
                    if handle.tell() and os.pread(handle.fileno(), 1, handle.tell() - 1) != b"\n":
                        records = "\n" + records
                    handle.write(records.encode("ascii"))
                    handle.flush()
                    os.fsync(handle.fileno())
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise
    finally:
        con.close()
    return len(gone)


def clean_jira_cron(data_root: Path, receipt: Mapping, now: datetime) -> dict:
    """Удаляет отработавшие jira-analysis-* после развёртки без ошибок и обрезки."""
    deleted = 0
    errors: list[str] = []
    if receipt.get("errors") or receipt.get("truncated"):
        return {"deleted": 0, "errors": []}
    for workspace in volume_janitor.workspace_dirs(data_root):
        user = workspace.parent.name
        source = (receipt.get("sources") or {}).get(user) or {}
        if (source.get("source_status") or {}).get("cron") != SOURCE_OK:
            continue
        try:
            deleted += _clean_user_jira_cron(data_root, workspace, now)
        except Exception as exc:  # one broken workspace must not stop the others
            errors.append(f"{user}: {type(exc).__name__}")
    return {"deleted": deleted, "errors": errors}


_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_TURN_END = ("turn_error", "turn_cancelled", "turn_final_response")
_TRACE_LAG = timedelta(minutes=15)


class DelegateTails:
    """Чем делегат был занят до терминала: кольцо трассы вытеснит эти строки за часы.

    Хранит только имена и числа: аргументы и ответы инструментов сюда не попадают.
    """

    def __init__(self) -> None:
        self._turns: dict[tuple[str, str], dict] = {}

    def observe(self, row: dict) -> None:
        zc, attrs = row.get("zeroclaw"), row.get("attributes")
        zc = zc if isinstance(zc, dict) else {}
        attrs = attrs if isinstance(attrs, dict) else {}
        alias, trace = zc.get("agent_alias"), _turn_key(row)
        at = _parse_ts(row.get("@timestamp"))
        if not alias or not trace or at is None:
            return
        turn = self._turns.setdefault((alias, trace), {
            "first": at, "last": at, "closed": False, "iteration": None, "last_tool": None,
            "llm_calls": 0, "tool_calls": 0, "on": "other", "since": at, "waits": Counter()})
        turn["last"] = max(at, turn["last"])
        if attrs.get("iteration") is not None:
            turn["iteration"] = _as_int(attrs["iteration"])
        message, on = row.get("message"), turn["on"]
        name = str(attrs.get("tool") or "")
        name = name if _TOOL_NAME_RE.fullmatch(name) else "other"
        if message == "llm_request":
            on = "model"
            turn["llm_calls"] += 1
        elif message == "llm_response":
            on = "other"
        elif message == "tool_call_start":
            on = turn["last_tool"] = name
            turn["tool_calls"] += 1
        # У запуска нет tool_call_id; у отказа без запуска нет output.
        elif message == "tool_call_result" and name == on and "output" in attrs:
            on = "other"
        elif message in _TURN_END:
            turn["closed"] = True
        if on != turn["on"]:
            turn["waits"][turn["on"]] += max(0.0, (at - turn["since"]).total_seconds())
            turn["on"], turn["since"] = on, at

    def tail(self, data: dict, results: list[dict]) -> dict:
        """`results` — все файлы результатов: ход, подходящий двоим, не достаётся никому."""
        alias = data.get("agent")
        started, finished = _parse_ts(data.get("started_at")), _parse_ts(data.get("finished_at"))
        if started is None or finished is None:
            return {"status": "missing"}
        near = [t for (name, _), t in self._turns.items()
                if name == alias and t["last"] >= started and t["first"] <= finished]
        if not near:
            return {"status": "missing"}
        turn = near[0]
        if len(near) > 1 or not _fits(turn, started, finished) or any(
                other is not data and other.get("agent") == alias
                and (since := _parse_ts(other.get("started_at"))) is not None
                and _fits(turn, since, _parse_ts(other.get("finished_at")))
                for other in results):
            return {"status": "ambiguous"}
        last_wait = max(0.0, (finished - turn["since"]).total_seconds())
        waits = turn["waits"] + Counter({turn["on"]: last_wait})
        return {
            "status": "ok", "closed": turn["closed"],
            "trace_from": _utc_iso(turn["first"]), "trace_until": _utc_iso(turn["last"]),
            "duration_secs": round((finished - started).total_seconds()),
            "iteration": turn["iteration"], "last_tool": turn["last_tool"],
            "llm_calls": turn["llm_calls"], "tool_calls": turn["tool_calls"],
            "last_wait": {"on": turn["on"], "secs": round(last_wait)},
            "waits": {name: round(secs) for name, secs in waits.most_common(5) if round(secs)},
        }


def _fits(turn: dict, started: datetime, finished: datetime | None) -> bool:
    """Ход укладывается в границы делегата; finished=None — делегат ещё работает."""
    if turn["first"] < started - timedelta(seconds=5):
        return False
    if finished is None:
        return not turn["closed"]
    minute = timedelta(seconds=60)
    return (turn["last"] <= finished + minute
            and not (turn["closed"] and turn["last"] < finished - minute))


def _trace_lags(incident: Incident, now: datetime) -> bool:
    """Трасса отстаёт на минуты: без последней строки хода отказ ждёт следующей развёртки."""
    tail, finished = incident.tail, _parse_ts(incident.ts)
    if not tail or finished is None or tail.get("closed"):
        return False
    return now - finished < _TRACE_LAG


def read_delegate_failures(
    workspace: Path,
    since: datetime,
    until: datetime,
    user: str,
    *,
    seen: bool = False,
    never_created: bool = False,
    tail_of: Callable[[dict, list[dict]], dict | None] | None = None,
) -> SourceRead:
    """Terminal delegate failures; `error` carries TerminalProviderFailure."""
    root = workspace / "delegate_results"
    if not root.exists():
        return SourceRead([], _missing_status(seen=seen, never_created=never_created))
    if not root.is_dir():
        return SourceRead([], SOURCE_UNAVAILABLE)
    out: list[Incident] = []
    results: list[dict] = []
    failed: list[dict] = []
    status = SOURCE_OK
    try:
        paths = sorted(root.glob("*.json"))
    except OSError:
        return SourceRead([], SOURCE_UNAVAILABLE)
    for path in paths:
        if path.name.endswith(".progress.json"):
            continue
        # Nothing prunes delegate_results, so this directory only grows and is
        # re-read 48x/day on the public edge. A file last written before the
        # window cannot carry a `finished_at` inside it, so skip without opening.
        try:
            if datetime.fromtimestamp(path.stat().st_mtime, timezone.utc) < since:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            status = SOURCE_UNAVAILABLE
            continue
        if not isinstance(data, dict):
            continue
        results.append(data)
        if data.get("status") not in ("failed", "cancelled"):
            continue
        finished = data.get("finished_at") or ""
        ts = _parse_ts(finished)
        if ts is None or not (since <= ts < until):
            continue
        error = str(data.get("error") or "")
        kind_match = _KIND_RE.search(error)
        disp_match = _DISPOSITION_RE.search(error)
        task_id = data.get("task_id")
        failed.append(data)
        out.append(
            Incident(
                id=f"delegate:{task_id}:{finished}", ts=str(finished),
                user=user, source="delegate", severity="ERROR", channel="delegate",
                channel_ref=data.get("agent"), kind="delegate_failure", tool=None,
                agent_alias=data.get("agent"), model=None, provider=None,
                error_kind=kind_match.group(1) if kind_match else None,
                error_disposition=disp_match.group(1) if disp_match else None,
                error=_safe_clip(error, MAX_ERROR_CHARS), detail=None, location=None,
                turn_id=None, gate=False,
                task_ids=[_clip(task_id, 64)] if task_id else None,
            )
        )
    if tail_of:
        out = [replace(item, tail=tail_of(data, results)) for item, data in zip(out, failed)]
    return SourceRead(out, status)


SNAPSHOT_DIRNAME = "incidents"
EPISODE_GAP_SECS = 120.0
RECOVERY_WINDOW_SECS = 300.0
ABSORB_WINDOW_SECS = 300.0
RECOVERY_KIND = "recovery"


def recovery_marker(row: dict, user: str) -> dict | None:
    if row.get("message") != "llm_response":
        return None
    event = row.get("event") or {}
    if event.get("outcome") != "success":
        return None
    attrs = row.get("attributes") or {}
    zc = row.get("zeroclaw") or {}
    ident, ts = row.get("id"), row.get("@timestamp")
    if not ident or not ts or not attrs.get("model"):
        return None
    return {"kind": RECOVERY_KIND, "id": f"recovery:{ident}", "ts": str(ts), "user": user,
            "agent_alias": zc.get("agent_alias"), "model": attrs.get("model"),
            "trace_id": attrs.get("trace_id") or row.get("trace_id")}


def snapshot_dir(data_root: Path) -> Path:
    return data_root / "observability" / SNAPSHOT_DIRNAME


def _known_ids(path: Path, *, markers: bool = False) -> set[str]:
    known: set[str] = set()
    if not path.is_file():
        return known
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict) or (row.get("kind") == RECOVERY_KIND) != markers:
            continue
        ident = row.get("id")
        if ident:
            known.add(str(ident))
    return known


def _previous_sources_seen(out_dir: Path) -> dict[str, set[str]]:
    try:
        files = sorted(out_dir.glob("*.jsonl"), reverse=True)
    except OSError:
        return {}
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict) or row.get("kind") != "sweep":
                continue
            sources = row.get("sources")
            if not isinstance(sources, dict):
                return {}
            return {
                str(user): {str(name) for name in info.get("sources_seen", []) if name}
                for user, info in sources.items()
                if isinstance(info, dict) and isinstance(info.get("sources_seen"), list)
            }
    return {}


def delegate_never_created(workspace: Path, name: str) -> bool:
    return name == "delegate"


RESPONSE_DRIFT_KIND = "response_contract_drift"
_UNKNOWN_SKILL_RE = re.compile(r"Unknown skill '([^']+)'")
_BLOCK_BEGIN = "USER_RESPONSE_BEGIN"
_BLOCK_END = "USER_RESPONSE_END"


def _skill_name(arguments: object) -> str | None:
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except ValueError:
            return None
    if isinstance(arguments, dict) and isinstance(arguments.get("name"), str):
        return arguments["name"]
    return None


def _response_block(output: object) -> list[str] | None:
    if not isinstance(output, str):
        return None
    lines = output.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == _BLOCK_BEGIN]
    if not starts:
        return None
    body: list[str] = []
    for line in lines[starts[-1] + 1:]:
        if line.strip() == _BLOCK_END:
            return [item for item in body if item.strip()]
        body.append(line)
    return None


def _line_label(line: str, index: int) -> str:
    cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
    label = cells[0]
    is_row = line.lstrip().startswith("|") and len(cells) > 1
    is_text = bool(label) and not set(label) <= set(":-")
    is_value = len(label) > 40 or "`" in label or "@" in label or any(ch.isdigit() for ch in label)
    if is_row and is_text and not is_value:
        return label
    return f"строка {index + 1}"


def _turn_key(row: dict) -> str | None:
    return row.get("trace_id") or row.get("turn_id")


def _is_table_separator(line: str) -> bool:
    return set(line.strip()) <= set("|:- ")


class TurnTracker:
    def __init__(self) -> None:
        self._skill: dict[str, str] = {}
        self._block: dict[str, list[str]] = {}

    def observe(self, row: dict, user: str) -> Incident | None:
        attrs = row.get("attributes")
        attrs = attrs if isinstance(attrs, dict) else {}
        turn = _turn_key(row)
        if not turn:
            return None
        message = row.get("message")
        if message == "tool_call_start" and attrs.get("tool") == "read_skill":
            name = _skill_name(attrs.get("arguments"))
            if name:
                self._skill[turn] = name
        elif message == "tool_call_result" and attrs.get("tool") == "shell":
            block = _response_block(attrs.get("output"))
            if block is not None:
                self._block[turn] = block
        elif message == "turn_final_response" and turn in self._block:
            return self._drift(row, user, turn, self._block.pop(turn), attrs)
        return None

    def annotate(self, incident: Incident) -> Incident:
        if incident.kind != "tool_failure":
            return incident
        missing = _UNKNOWN_SKILL_RE.search(incident.error) if incident.tool == "read_skill" else None
        if missing:
            return replace(incident, skill=missing.group(1))
        skill = self._skill.get(incident.turn_id or "")
        return replace(incident, skill=skill) if skill else incident

    @staticmethod
    def _drift(row: dict, user: str, turn: str, block: list[str], attrs: dict) -> Incident | None:
        final = " ".join(str(attrs.get("text") or "").split())
        if not final:
            return None
        missing = [
            _line_label(line, index)
            for index, line in enumerate(block)
            if not _is_table_separator(line) and " ".join(line.split()) not in final
        ]
        if not missing:
            return None
        zc = row.get("zeroclaw")
        zc = zc if isinstance(zc, dict) else {}
        channel, channel_ref = classify_channel(row, zc)
        return Incident(
            id=f"{turn}:{RESPONSE_DRIFT_KIND}",
            ts=str(row.get("@timestamp") or row.get("timestamp") or ""),
            user=user, source="trace", severity="WARN",
            channel=channel, channel_ref=channel_ref, kind=RESPONSE_DRIFT_KIND,
            tool="shell", agent_alias=zc.get("agent_alias"), model=attrs.get("model"),
            provider=None, error_kind=None, error_disposition=None,
            error=f"ответ без {len(missing)} из {len(block)} строк блока USER_RESPONSE",
            detail=_safe_clip(", ".join(missing), MAX_DETAIL_CHARS),
            location=None, turn_id=turn, gate=False,
        )


EPISODES_DIRNAME = "episodes"
EPISODE_IDLE_SECS = 1800.0
EPISODE_RETENTION_DAYS = 30
EPISODE_MAX_COMMANDS = 20
EPISODE_MAX_FAILURES = 10
EPISODE_EVICTION_SLACK_SECS = 60.0
_SKILL_PATH_RE = re.compile(r"(?:^|/)skills/([A-Za-z0-9_.-]+)/")
_SUBCOMMAND_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||;|\|")


def episodes_dir(data_root: Path) -> Path:
    return data_root / "observability" / EPISODES_DIRNAME


def command_head(command: object) -> str | None:
    if not isinstance(command, str):
        return None
    parts = _SEGMENT_SPLIT_RE.split(command, maxsplit=1)[0].split()
    while parts and _ENV_ASSIGNMENT_RE.match(parts[0]):
        parts.pop(0)
    if not parts:
        return None
    first = _WORKSPACE_ABS_RE.sub("", parts[0])
    if first in ("python3", "python") and len(parts) > 1:
        if parts[1] == "-c":
            return _scrub(f"{first} -c")[:MAX_DETAIL_CHARS]
        head = _WORKSPACE_ABS_RE.sub("", parts[1])
        if len(parts) > 2 and len(parts[2]) <= 24 and _SUBCOMMAND_RE.match(parts[2]):
            head = f"{head} {parts[2]}"
        return _scrub(head)[:MAX_DETAIL_CHARS]
    return _scrub(first)[:MAX_DETAIL_CHARS]


def _tool_arguments(attrs: dict) -> dict:
    raw = attrs.get("arguments")
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


# --- Аудит чтения: видимые в трассе попытки читать чужие данные. Это не песочница.

_PATH_FIELDS = {
    "file_read": "path", "content_search": "path", "image_info": "path",
    "glob_search": "pattern", "lalafo-db__query_file": "sql_file", "shell": "command",
}
_PATH_ARG_LIMIT = 65536
_PATH_LIMIT = 4096
_SAFE_PATH_RE = re.compile(r"[\w .\-/*]+")
_PATH_HINT_RE = re.compile(r"/|\.\.|zeroclaw-data|\\|file:")
_HEREDOC_RE = re.compile(r"""<<-?[ \t]*(['"]?)((?!\d)[\w-]+)\1""")
_SHELL_PREFIXES = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "sudo",
                   "nohup", "timeout"}
_WRITE_ONLY = {"mkdir", "touch", "rm", "rmdir", "tee", "chmod", "chown"}
# у curl файл в этих значениях только после @ или <; в следующих файла нет вовсе
_CURL_DATA = {"-d", "-F", "-H", "--data", "--data-ascii", "--data-binary", "--data-urlencode",
              "--form", "--header", "--json"}
_CURL_TEXT = {"-A", "-X", "-o", "-u", "--data-raw", "--form-string", "--output", "--user-agent",
              "--request", "--user"}
_RECURSIVE = {"find", "tree", "rg", "du"}
# Оператор в кавычках или после \\ — текст: на время разбора прячем его от shlex.
_QUOTED_OPS = {ord(ch): 0xE000 + ord(ch) for ch in "();<>|&"}
_PLAIN_OPS = {code: source for source, code in _QUOTED_OPS.items()}
_AUDIT_FIELDS = {"kind", "id", "ts", "user", "tool", "path", "evidence"}


class _Walked(str):
    pass


def _unsafe_path(path: str) -> bool:
    return (len(path) > _PATH_LIMIT or not _SAFE_PATH_RE.fullmatch(path) or _scrub(path) != path
            or any(part != part.strip() for part in path.split("/")))


def _protected_path(user: str, raw: str) -> tuple[str | None, bool]:
    """Защищённый путь и признак «небезопасен»: тогда вместо него ближайший безопасный каталог."""
    if raw.startswith("file:"):
        url = urlsplit(raw)
        if url.netloc not in ("", "localhost"):
            return None, False
        raw = url.path
    elif "://" in raw:
        return None, False
    if not raw:
        return None, False
    home = f"/zeroclaw-data/workspaces/{user}/workspace"
    path = "/" + posixpath.normpath(posixpath.join(home, raw)).lstrip("/")
    # Рекурсивный обход от корня тома или выше проходит и по защищённым каталогам.
    if isinstance(raw, _Walked) and path in ("/", "/zeroclaw-data"):
        return "/zeroclaw-data/*", False
    parts = path.split("/")[1:]
    if len(parts) < 2 or parts[0] != "zeroclaw-data":
        return None, False
    if re.search(r"[*?\[{$]", parts[1]):  # маска захватывает и защищённые каталоги
        path = "/zeroclaw-data/*"
    elif parts[1] == "workspaces":
        # Любая маска или переменная на месте пользователя может попасть в чужой каталог.
        if len(parts) > 2 and (parts[2] == user or not re.search(r"^tg_[0-9]+$|[*?\[{$]", parts[2])):
            return None, False
    elif parts[1] not in ("shared-auth", "whatsapp"):
        return None, False
    unsafe = _unsafe_path(path)
    while _unsafe_path(path):
        path = posixpath.dirname(path)
    return path, unsafe


def _flatten_shell(command: str) -> tuple[str, list[str], list[str]]:
    """Убрать комментарии, переводы строк сделать разделителями, heredoc — `<<< номер`.

    Второе значение — тела подстановок из двойных кавычек: для shlex они часть одного слова.
    Третье — тела heredoc по номерам.
    """
    out: list[str] = []
    substitutions: list[str] = []
    tick = -1
    heredocs: list[str] = []
    bodies: list[str] = []
    quote = ""
    i = 0
    while i < len(command):
        ch = command[i]
        if ch == "\\" and quote != "'":
            if command[i + 1:i + 2] != "\n":
                out.append(ch + command[i + 1:i + 2].translate(_QUOTED_OPS))
            i += 2
            continue
        if quote == '"' and command.startswith("$(", i) and not command.startswith("$((", i):
            level = 0
            for end in range(i + 1, len(command)):
                level += (command[end] == "(") - (command[end] == ")")
                if not level:
                    substitutions.append(command[i + 2:end])
                    break
        if ch == "`" and quote == '"':
            if tick < 0:
                tick = i + 1
            else:
                substitutions.append(command[tick:i])
                tick = -1
        if ch == "`" and not quote:
            out.append(";")
            i += 1
            continue
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif command.startswith("<<", i) and not command.startswith("<<<", i) and command[i - 1:i] != "<":
            heredoc = _HEREDOC_RE.match(command, i)
            if heredoc:
                out.append(f" <<< {len(bodies) + len(heredocs)} ")
                heredocs.append(heredoc[2])
                i = heredoc.end()
                continue
        elif ch == "#" and (not out or out[-1][-1] in " \t;|&()"):
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        elif ch == "\n":
            i += 1
            body = i
            while heredocs and i < len(command):
                end = command.find("\n", i)
                end = len(command) if end < 0 else end
                if command[i:end].strip() == heredocs[0]:
                    heredocs.pop(0)
                    bodies.append(command[body:i])
                    body = end + 1
                i = end + 1
            out.append(";")
            continue
        out.append(ch.translate(_QUOTED_OPS) if quote and ch != quote else ch)
        i += 1
    return "".join(out), substitutions, bodies


def _shell_operands(command: str, depth: int = 0) -> Iterable[str | None]:
    """Файловые операнды; None — часть команды разобрать не удалось, остальное идёт дальше."""
    flat, substitutions, bodies = _flatten_shell(command)
    if not depth:
        for inner in substitutions:
            yield from _shell_operands(inner, 1)
    lexer = shlex.shlex(flat, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    words: list[str] = []
    redirect = stdin = ""
    try:
        for token in chain(lexer, [";"]):
            if token and set(token) <= set("();<>|&"):
                if ("<" in token or ">" in token) and "(" not in token:
                    if words and words[-1].isdigit():
                        words.pop()
                    redirect = token
                else:
                    yield from _segment_operands(words, depth, stdin)
                    words, redirect, stdin = [], "", ""
            elif redirect:
                if redirect == "<":
                    yield token.translate(_PLAIN_OPS)
                elif redirect == "<<<" and token.isdigit() and int(token) < len(bodies):
                    stdin = bodies[int(token)]
                redirect = ""
            else:
                words.append(token.translate(_PLAIN_OPS))
    except ValueError:  # незакрытая кавычка
        yield None


def _option_operands(args: list[str], outputs: tuple[str, ...] = ()) -> Iterable[str]:
    skipped = ("--workspaces-root", "--output", "--message", *outputs)
    rest = iter(args)
    for arg in rest:
        if not arg.startswith("-") or len(arg) == 1:
            yield arg
            continue
        option, assigned, value = arg.partition("=")
        if option in skipped:
            if not assigned:
                next(rest, None)
        elif assigned:
            yield value


def _filtered_operands(
    args: list[str], *, inline: str, valued: tuple[str, ...] = (), named: tuple[str, ...] = (),
) -> Iterable[str]:
    """grep, sed, jq: первый позиционный аргумент — шаблон или программа, не файл."""
    # -e/-f в связке, значение слитно или следующим аргументом; перед ними только флаги без значения
    short = re.compile(rf"-(?:(?![ABCDdgmt])[A-Za-z])*?([{inline}f])(.*)", re.S)
    positional: list[str] = []
    explicit = False
    rest = iter(args)
    for arg in rest:
        option, assigned, value = arg.partition("=")
        flag = short.fullmatch(arg)
        if arg == "--":
            positional.extend(rest)
        elif option in ("--regexp", "--expression"):
            explicit = True
            if not assigned:
                next(rest, None)
        elif option in ("--file", "--from-file"):
            explicit = True
            yield value if assigned else next(rest, "")
        elif flag:
            explicit = True
            value = flag[2] or next(rest, "")
            if flag[1] == "f":
                yield value
        elif arg in named:  # --slurpfile имя файл
            next(rest, None)
            yield next(rest, "")
        elif arg in ("--arg", "--argjson"):
            next(rest, None)
            next(rest, None)
        elif arg in valued:
            next(rest, None)
        elif arg.startswith("-") and len(arg) > 1:
            if assigned:
                yield value
        else:
            positional.append(arg)
    yield from positional[0 if explicit else 1:]


def _grep_operands(args: list[str]) -> Iterable[str]:
    return _filtered_operands(args, inline="e",
                              valued=("-A", "-B", "-C", "-m", "-d", "-D", "-g", "-t"))


def _curl_operands(args: list[str]) -> Iterable[str]:
    plain: list[str] = []
    rest = iter(args)
    for arg in rest:
        # короткая опция в связке с флагами без значения: -sSd @файл, -so файл
        short = re.fullmatch(r"-[sSfgikLNv]*([dFHTo])(.*)", arg, re.S)
        option, assigned, value = arg.partition("=")
        if short:
            option, value = "-" + short[1], short[2]
        value = value if value or assigned else None
        if option in _CURL_TEXT:
            if value is None:
                next(rest, None)
        elif option in _CURL_DATA:
            value = next(rest, "") if value is None else value
            upload = re.match(r"(?:[^=@/]*=)?[@<]", value)
            if upload:
                yield value[upload.end():].split(";")[0]
        elif option in ("-T", "--upload-file"):
            yield next(rest, "") if value is None else value
        else:
            plain.append(arg)
    yield from _option_operands(plain)


def _python_operands(code: str) -> Iterable[str | None]:
    try:
        yield from list(_python_reads(code))
    except (ValueError, SyntaxError, RecursionError):
        yield None


def _copy_sources(args: list[str]) -> list[str]:
    for index, arg in enumerate(args):
        if arg in ("-t", "--target-directory"):
            return list(_option_operands(args[:index] + args[index + 2:]))
        if re.match(r"-t.|--target-directory=", arg):
            return list(_option_operands(args[:index] + args[index + 1:]))
    return list(_option_operands(args))[:-1]


def _segment_operands(words: list[str], depth: int, stdin: str = "") -> Iterable[str | None]:
    start = 0
    while start < len(words) and (words[start] in _SHELL_PREFIXES
                                  or re.match(r"[A-Za-z_]\w*=|\d+[smh]?$", words[start])):
        start += 1
    if start == len(words):
        return
    head, args = words[start], words[start + 1:]
    name = posixpath.basename(head)
    if name in ("echo", "printf") or name in _WRITE_ONLY:
        return
    yield head
    if name in ("sh", "bash"):
        for index, arg in enumerate(args[:-1]):
            if re.fullmatch(r"-[a-z]*c", arg):
                if not depth:
                    yield from _shell_operands(args[index + 1], 1)
                return
        if stdin and not depth:
            yield from _shell_operands(stdin, 1)
        yield from _option_operands(args)
    elif re.fullmatch(r"python[0-9.]*", name):
        for index, arg in enumerate(args):
            if index and args[index - 1] in ("-X", "-W"):
                continue
            if not arg.startswith("-"):
                break
            if re.fullmatch(r"-[A-Za-z]*c", arg):
                code = args[index + 1] if index + 1 < len(args) else ""
                yield from _python_operands(code)
                if "argv" in code:  # иначе аргументы после -c программа не читает
                    yield from _option_operands(args[index + 2:], ("-o",))
                return
        if stdin:
            yield from _python_operands(stdin)
        yield from _option_operands(args, ("-o",))
    elif name == "rg" and "--files" in args:  # шаблона нет, все операнды — пути
        yield from map(_Walked, _option_operands(args))
    elif name in ("grep", "egrep", "fgrep", "rg"):
        recursive = name == "rg" or any(
            re.fullmatch(r"-[A-Za-z]*[rR][A-Za-z]*|--(?:dereference-)?recursive", arg) for arg in args)
        yield from map(_Walked if recursive else str, _grep_operands(args))
    elif name == "sed":
        yield from _filtered_operands(args, inline="e")
    elif name == "jq":
        yield from _filtered_operands(args, inline="", valued=("--indent",),
                                      named=("--slurpfile", "--rawfile"))
    elif name == "git":
        rest = iter(args)
        for arg in rest:
            if arg == "-C":
                yield next(rest, "")
            elif arg == "-c":
                next(rest, None)
            elif not arg.startswith("-"):
                tail = list(rest)
                if arg == "grep":
                    yield from _grep_operands(tail)
                else:
                    yield from _option_operands(tail, ("-m",))
    elif name == "curl":
        yield from _curl_operands(args)
    elif name == "uniq":  # второй операнд — файл вывода
        yield from list(_option_operands(args, ("-f", "-s", "-w")))[:1]
    elif name in ("cp", "mv"):
        yield from _copy_sources(args)
    elif name in _RECURSIVE or name == "ls" and any(re.fullmatch(r"-[A-Za-z]*R[A-Za-z]*", arg) for arg in args):
        yield from map(_Walked, _option_operands(args))
    else:
        yield from _option_operands(args, ("-o",) if name in ("sort", "wget") else ())


def _python_reads(code: str) -> Iterable[str]:
    """Только литеральные чтения; код разбирается и не исполняется."""
    def literal(node: ast.expr | None) -> str | None:
        value = node.value if isinstance(node, ast.Constant) else None
        return value if isinstance(value, str) else None

    with warnings.catch_warnings():  # иначе чужой "\d" пишет в stderr менеджера на каждом проходе
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(code)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        keywords = {word.arg: word.value for word in node.keywords}
        first = node.args[0] if node.args else keywords.get("file") or keywords.get("database")
        if isinstance(func, ast.Name) and func.id == "open":
            mode = literal(node.args[1] if len(node.args) > 1 else keywords.get("mode")) or "r"
            path = literal(first)
            if path and ("+" in mode or not set(mode) & set("wax")):
                yield path
        elif not isinstance(func, ast.Attribute):
            continue
        elif func.attr in ("read_text", "read_bytes") and isinstance(func.value, ast.Call):
            inner = func.value.func
            parts = [literal(arg) for arg in func.value.args]
            if getattr(inner, "id", getattr(inner, "attr", None)) == "Path" and parts and all(parts):
                yield posixpath.join(*parts)
        elif func.attr == "connect" and getattr(func.value, "id", None) == "sqlite3":
            path = literal(first)
            if path:
                yield path


def _read_operands(tool: str, args: dict) -> Iterable[str | None]:
    value = args[_PATH_FIELDS[tool]]
    if tool != "shell":
        yield _Walked(value) if tool == "content_search" else value
    elif _PATH_HINT_RE.search(value):
        yield from _shell_operands(value)


def _path_reads(row: dict, user: str) -> tuple[list[dict], bool]:
    """Защищённые пути одной строки трассы и признак «разобрать не удалось»."""
    message = row.get("message")
    source = row.get("attributes")
    field_name, evidence = "arguments", "attempt"
    if message == "tool_call_start":
        pass
    elif row.get("event_type") == "tool_call_start":
        source = row.get("payload")
    elif isinstance(message, str) and message.startswith(("tool failed: ", "tool error: ")):
        event = row.get("event")
        if not isinstance(event, dict) or event.get("outcome") != "failure":
            return [], False
        field_name, evidence = "input", "failed"
    else:
        return [], False
    if not isinstance(source, dict):
        return [], False
    tool = source.get("tool")
    if not isinstance(tool, str) or tool not in _PATH_FIELDS:
        return [], False
    if evidence == "failed" and message.split(": ", 1)[1] != tool:
        return [], False
    args = source.get(field_name)
    if isinstance(args, str):
        if len(args) > _PATH_ARG_LIMIT:
            return [], True
        try:
            args = json.loads(args)
        except (ValueError, RecursionError):
            return [], True
    if args is None:
        return [], False
    if not isinstance(args, dict):
        return [], True
    value = args.get(_PATH_FIELDS[tool])
    if value is None or value == "":
        return [], False
    if not isinstance(value, str) or len(value) > _PATH_ARG_LIMIT:
        return [], True

    paths: dict[str, None] = {}
    invalid = False
    for raw in _read_operands(tool, args):
        if raw is None:
            invalid = True
            continue
        try:
            path, unsafe = _protected_path(user, raw)
        except ValueError:  # urlsplit: битый file:
            invalid = True
            continue
        invalid = invalid or unsafe
        if path:
            paths[path] = None
    if not paths:
        return [], invalid
    stamp = _aware_ts(row.get("@timestamp") or row.get("timestamp"))
    if stamp is None:
        return [], True

    def scalar(item: object) -> object:
        return item if isinstance(item, (str, int)) and item != "" else None

    turn = scalar(row.get("trace_id") or row.get("turn_id") or source.get("trace_id"))
    ident = scalar(row.get("id"))
    if evidence == "attempt" and turn is not None:
        key = ["turn", turn]
    elif ident is not None:
        key = ["event", ident]
    else:
        key = ["fallback", _utc_iso(stamp), turn, scalar(source.get("iteration")),
               scalar(source.get("tool_call_id"))]
    return [{"ts": stamp, "tool": tool, "path": path, "evidence": evidence, "key": key}
            for path in paths], invalid


def _as_int(value: object) -> int:
    try:
        return int(str(value))
    except ValueError:
        return 0


def _utc_iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _legacy_final_parts(row: dict) -> tuple[str, str] | None:
    kind = row.get("event_type")
    if kind in ("turn_final_response", "turn_error", "turn_cancelled"):
        payload = row.get("payload")
        session_id = payload.get("session_id") if isinstance(payload, dict) else None
        flag = str(row.get("success")).lower()
    else:
        event = row.get("event")
        attrs = row.get("attributes")
        if row.get("message") is not None or not isinstance(event, dict):
            return None
        kind = event.get("action")
        if kind not in ("turn_final_response", "turn_error", "turn_cancelled") or not isinstance(attrs, dict):
            return None
        session_id = attrs.get("session_id")
        flag = {"success": "true", "failure": "false"}.get(str(event.get("outcome")), "")
    if not isinstance(session_id, str) or not session_id:
        return None
    if kind == "turn_cancelled":
        return session_id, "cancelled"
    if kind == "turn_error":
        return session_id, "error"
    return (session_id, flag) if flag in ("true", "false") else None


class EpisodeTracker:
    def __init__(self, user: str, cron_names: Mapping[str, str]) -> None:
        self._user = user
        self._names = cron_names
        self._open: dict[tuple[str | None, str], dict] = {}
        self._commands: dict[str, str] = {}
        self._twin_gates: set[str] = set()
        self._earliest: datetime | None = None
        self.question_keys: dict[str, set[tuple[str | None, str]]] = {}

    def observe(self, row: dict, incident: Incident | None, drift: Incident | None) -> None:
        stamp = _parse_ts(row.get("@timestamp") or row.get("timestamp"))
        descriptor = row.get("event")
        action = descriptor.get("action") if isinstance(descriptor, dict) else None
        if "webhook_question_key_v1" in (row.get("event_type"), row.get("message"), action):
            turn = _turn_key(row)
            zc = row.get("zeroclaw") or {}
            payload = row.get("payload") or row.get("attributes") or {}
            if (stamp is not None and isinstance(turn, str) and QUESTION_TURN_ID.fullmatch(turn)
                    and isinstance(zc, dict) and isinstance(payload, dict)
                    and (row.get("channel") or zc.get("channel")) == "webhook"):
                session = zc.get("session_key") or payload.get("session_id")
                state = payload.get("state")
                self.question_keys.setdefault(turn, set()).add((
                    session if isinstance(session, str) and session else None,
                    state if state in ("stored", "skipped", "store_failed") else "invalid",
                ))
            return
        if stamp is not None and self._earliest is None:
            self._earliest = stamp
        if incident is not None and not incident.turn_id and incident.tool_call_id and incident.detail:
            self._commands.setdefault(incident.tool_call_id, incident.detail)
        if (
            incident is not None and not incident.turn_id and incident.tool_call_id
            and incident.kind == "tool_failure" and incident.gate
        ):
            self._twin_gates.add(incident.tool_call_id)
        legacy = _legacy_final_parts(row)
        turn = _turn_key(row)
        if legacy is not None and not turn:
            self._legacy_final(*legacy, row)
            return
        if not turn or stamp is None:
            return
        zc = row.get("zeroclaw")
        zc = zc if isinstance(zc, dict) else {}
        row_session = legacy[0] if legacy is not None else zc.get("session_key")
        row_session = row_session if isinstance(row_session, str) and row_session else None
        key = (row_session, turn)
        ep = self._open.get(key)
        if ep is None:
            ep = self._open[key] = {
                "id": f"{row_session}:{turn}" if row_session else turn,
                "first": stamp, "last": stamp, "jira": False, "cron": None,
                "session_key": row_session, "aliases": set(), "llm_calls": 0, "input_tokens": 0,
                "output_tokens": 0, "models": set(), "tools": Counter(), "skills": set(),
                "commands": [], "adhoc_paths": set(), "adhoc_scripts": 0,
                "failed_calls": [], "final": None, "legacy_final": None,
                "legacy_final_chars": None, "qa_answer": None, "qa_conflict": False, "cancelled": False,
                "error": False, "drift": False, "legacy_webhook_request": False,
            }
        ep["first"] = min(ep["first"], stamp)
        ep["last"] = max(ep["last"], stamp)
        if (row_session is None and (row.get("event_type") or action) == "llm_request"
                and (row.get("channel") or zc.get("channel")) == "webhook"):
            ep["legacy_webhook_request"] = True
        if str(zc.get("runtime_profile") or "").startswith("jira_"):
            ep["jira"] = True
        if zc.get("cron_job_id"):
            ep["cron"] = str(zc["cron_job_id"])
        if zc.get("session_key"):
            ep["session_key"] = str(zc["session_key"])
        if zc.get("agent_alias"):
            ep["aliases"].add(str(zc["agent_alias"]))
        attrs = row.get("attributes")
        attrs = attrs if isinstance(attrs, dict) else {}
        message = row.get("message")
        if message == "llm_request":
            ep["llm_calls"] += 1
            if attrs.get("model"):
                ep["models"].add(str(attrs["model"]))
        elif message == "llm_response":
            ep["input_tokens"] += _as_int(attrs.get("input_tokens"))
            ep["output_tokens"] += _as_int(attrs.get("output_tokens"))
        elif message == "tool_call_start":
            self._tool_start(ep, attrs)
        elif message == "turn_final_response":
            ep["final"] = len(str(attrs.get("text") or "").strip())
            self._answer(ep, attrs.get("text"))
        if legacy is not None:
            self._legacy_final(*legacy, row)
        if incident is not None and incident.turn_id == turn:
            self._incident(ep, incident)
        if drift is not None and drift.turn_id == turn:
            ep["drift"] = True

    def _legacy_final(self, session_id: str, flag: str, row: dict) -> None:
        turn = _turn_key(row)
        qa_unambiguous = True
        if turn:
            target = self._open.get((session_id, turn))
            if target is None:
                return
        else:
            candidates = [
                ep for ep in self._open.values()
                if ep["session_key"] == session_id and ep["final"] is None
                and ep["legacy_final"] is None
            ]
            if not candidates:
                return
            target = max(candidates, key=lambda ep: (ep["last"], ep["first"]))
            qa_unambiguous = len(candidates) == 1 and not any(
                ep is target and turn in self.question_keys
                for (_, turn), ep in self._open.items()
            )
        if flag == "cancelled":
            target["cancelled"] = True
        elif flag == "error" or flag == "false":
            target["error"] = True
        else:
            attrs = row.get("payload") or row.get("attributes") or {}
            text = attrs.get("text") if isinstance(attrs, dict) else None
            target["legacy_final"] = "answered"
            target["legacy_final_chars"] = len(text.strip()) if isinstance(text, str) else None
            if qa_unambiguous:
                self._answer(target, text)

    @staticmethod
    def _answer(ep: dict, text: object) -> None:
        if not isinstance(text, str) or ep["qa_conflict"]:
            return
        answer = {
            "available": True, "sha256": hashlib.sha256(text.encode()).hexdigest(),
            "chars": len(text), "shape": {
                "table": any(line.lstrip().startswith("|") for line in text.splitlines()),
                "code_block": "```" in text,
                "user_response_block": "USER_RESPONSE_BEGIN" in text,
                "sections": sum(bool(re.match(r"^\s*#{1,6}\s", line)) for line in text.splitlines()),
                "ends_with_question": text.rstrip().endswith("?"),
            },
        }
        if ep["qa_answer"] is not None and ep["qa_answer"] != answer:
            ep["qa_answer"] = None
            ep["qa_conflict"] = True
        else:
            ep["qa_answer"] = answer

    @staticmethod
    def _tool_start(ep: dict, attrs: dict) -> None:
        tool = str(attrs.get("tool") or "")
        if not tool:
            return
        ep["tools"][tool] += 1
        args = _tool_arguments(attrs)
        if tool == "read_skill" and isinstance(args.get("name"), str):
            ep["skills"].add(args["name"])
        elif tool == "file_write" and isinstance(args.get("path"), str):
            path = _WORKSPACE_ABS_RE.sub("", args["path"]).removeprefix("./")
            if path.endswith(".py") and not path.startswith(("skills/", "scripts/")):
                ep["adhoc_paths"].add(path)
        elif tool == "shell":
            head = command_head(args.get("command"))
            if not head:
                return
            skill = _SKILL_PATH_RE.search(head)
            if skill:
                ep["skills"].add(skill.group(1))
            if head.split()[0] in ep["adhoc_paths"]:
                ep["adhoc_scripts"] += 1
            if head not in ep["commands"] and len(ep["commands"]) < EPISODE_MAX_COMMANDS:
                ep["commands"].append(head)

    @staticmethod
    def _incident(ep: dict, incident: Incident) -> None:
        if incident.kind == "tool_failure":
            ep["failed_calls"].append({
                "tool": incident.tool, "call_id": incident.tool_call_id,
                "ts": _parse_ts(incident.ts), "error": incident.error, "gate": incident.gate,
                "near_skill": incident.skill, "incident_id": incident.id,
                "policy_reason": incident.policy_reason, "blocked_command": incident.blocked_command,
            })
        elif incident.kind.startswith("provider") and incident.gate_reason == "cancelled":
            ep["cancelled"] = True
        elif incident.kind in ("provider_failure", "runtime_error") and not incident.gate:
            ep["error"] = True

    def closed(self, now: datetime, idle_secs: float = EPISODE_IDLE_SECS) -> list[dict]:
        for (session, turn), pending in list(self._open.items()):
            if session is not None:
                continue
            matches = [ep for (known, candidate), ep in self._open.items()
                       if known is not None and candidate == turn]
            if len(matches) != 1:
                continue
            target = matches[0]
            target["first"] = min(target["first"], pending["first"])
            target["last"] = max(target["last"], pending["last"])
            target["jira"] |= pending["jira"]
            target["cron"] = target["cron"] or pending["cron"]
            target["aliases"].update(pending["aliases"])
            target["llm_calls"] += pending["llm_calls"]
            target["input_tokens"] += pending["input_tokens"]
            target["output_tokens"] += pending["output_tokens"]
            target["models"].update(pending["models"])
            target["tools"].update(pending["tools"])
            target["skills"].update(pending["skills"])
            for command in pending["commands"]:
                if command not in target["commands"] and len(target["commands"]) < EPISODE_MAX_COMMANDS:
                    target["commands"].append(command)
            target["adhoc_paths"].update(pending["adhoc_paths"])
            target["adhoc_scripts"] += pending["adhoc_scripts"]
            target["failed_calls"].extend(pending["failed_calls"])
            if pending["final"] is not None and (target["final"] is None or not target["final"]):
                target["final"] = pending["final"]
            target["legacy_final"] = target["legacy_final"] or pending["legacy_final"]
            legacy_chars = [
                value for value in (target["legacy_final_chars"], pending["legacy_final_chars"])
                if value is not None
            ]
            target["legacy_final_chars"] = max(legacy_chars) if legacy_chars else None
            if pending["qa_conflict"] or (pending["qa_answer"] and target["qa_answer"]
                    and pending["qa_answer"] != target["qa_answer"]):
                target["qa_answer"], target["qa_conflict"] = None, True
            elif not target["qa_conflict"] and pending["qa_answer"]:
                target["qa_answer"] = pending["qa_answer"]
            target["cancelled"] |= pending["cancelled"]
            target["error"] |= pending["error"]
            target["drift"] |= pending["drift"]
            del self._open[(None, turn)]
        records = []
        for ep in self._open.values():
            if (now - ep["last"]).total_seconds() < idle_secs:
                continue
            if ep["session_key"] is None and ep["legacy_webhook_request"] and ep["final"] is None:
                continue
            records.append(self._record(ep))
        return records

    def _origin(self, ep: dict) -> tuple[str, str | None]:
        aliases = sorted(ep["aliases"])
        if ep["jira"]:
            return "jira", aliases[0] if aliases else None
        if ep["cron"]:
            return "cron", self._names.get(ep["cron"], ep["cron"])
        if ep["session_key"]:
            return "chat", None
        if aliases:
            return "delegate", aliases[0]
        return "background", None

    def _record(self, ep: dict) -> dict:
        origin, ref = self._origin(ep)
        if ep["cancelled"]:
            outcome = "cancelled"
        elif ep["final"]:
            outcome = "answered"
        elif ep["legacy_final"]:
            outcome = ep["legacy_final"]
        elif ep["final"] is not None:
            outcome = "empty"
        elif ep["error"]:
            outcome = "error"
        else:
            outcome = "no_final"
        twins = _observer_twin_indexes(
            [(call["tool"], call["call_id"], call["ts"]) for call in ep["failed_calls"]]
        )
        calls = [call for index, call in enumerate(ep["failed_calls"]) if index not in twins]
        gated = [
            bool(call["gate"] or (call["call_id"] and call["call_id"] in self._twin_gates))
            for call in calls
        ]
        gate_count = sum(gated)
        non_gate = [(call, gate) for call, gate in zip(calls, gated) if not gate]
        gate_only = [(call, gate) for call, gate in zip(calls, gated) if gate]
        selected = (non_gate + gate_only)[:EPISODE_MAX_FAILURES]
        failures = [
            {
                "tool": call["tool"], "error": call["error"], "near_skill": call["near_skill"],
                "incident_id": call["incident_id"], "gate": gate,
                "policy_reason": call["policy_reason"], "blocked_command": call["blocked_command"],
                "command": command_head(self._commands.get(call["call_id"] or "")),
            }
            for call, gate in selected
        ]
        evicted = self._earliest is not None and (
            ep["first"] - self._earliest
        ).total_seconds() <= EPISODE_EVICTION_SLACK_SECS
        if ep["final"]:
            final_chars = ep["final"]
        elif ep["legacy_final_chars"]:
            final_chars = ep["legacy_final_chars"]
        elif ep["final"] is not None:
            final_chars = ep["final"]
        else:
            final_chars = ep["legacy_final_chars"]
        return {
            "kind": "episode", "id": ep["id"], "user": self._user,
            "origin": origin, "origin_ref": ref, "session_key": ep["session_key"],
            "start": _utc_iso(ep["first"]), "end": _utc_iso(ep["last"]),
            "duration_s": round((ep["last"] - ep["first"]).total_seconds(), 1),
            "llm_calls": ep["llm_calls"], "input_tokens": ep["input_tokens"],
            "output_tokens": ep["output_tokens"], "models": sorted(ep["models"]),
            "tools": dict(ep["tools"]), "skills": sorted(ep["skills"]),
            "commands": ep["commands"], "adhoc_scripts": ep["adhoc_scripts"],
            "failure_count": len(gated) - gate_count, "gate_count": gate_count,
            "failures": failures, "outcome": outcome,
            "final_chars": final_chars, "drift": ep["drift"],
            "start_maybe_evicted": evicted,
        }


QUESTION_LIMIT = 10000
QUESTION_READ_SECS = 2.0
QUESTION_TURN_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
QUESTION_KEY_PREFIX = "webhook_msg_turn_v1_"


def _aware_ts(value: object) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def _question_rows(db: Path, starts: list[datetime], exact: Mapping[str, str] | None = None) -> list[tuple]:
    if not starts and not exact:
        return []
    lower = _utc_iso(min(starts) - timedelta(seconds=60)) if starts else None
    upper = _utc_iso(max(starts) + timedelta(seconds=60)) if starts else None
    deadline = time.monotonic() + QUESTION_READ_SECS
    for attempt in range(2):
        try:
            with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.1)) as conn:
                conn.execute("PRAGMA query_only=ON")
                conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
                rows = conn.execute(
                    "SELECT key, content, session_id, created_at FROM memories "
                    "WHERE category = ? AND substr(key, 1, 12) = ? "
                    "AND substr(key, 1, 17) != 'webhook_msg_turn_' "
                    "AND julianday(created_at) BETWEEN julianday(?) AND julianday(?) "
                    "UNION ALL SELECT m.key, CASE WHEN m.session_id = q.value THEN m.content END, "
                    "m.session_id, m.created_at FROM json_each(?) q JOIN memories m "
                    "ON m.key = q.key WHERE m.category = ? LIMIT ?",
                    ("conversation", "webhook_msg_", lower, upper, json.dumps(exact or {}),
                     "conversation", QUESTION_LIMIT + 1),
                ).fetchall()
                if len(rows) > QUESTION_LIMIT or time.monotonic() >= deadline:
                    raise TimeoutError("question_read_limit")
                return rows
        except sqlite3.OperationalError as exc:
            if attempt or not any(word in str(exc).lower() for word in ("busy", "locked")):
                raise
            if time.monotonic() + 0.1 >= deadline:
                raise TimeoutError("question_read_timeout") from exc
            time.sleep(0.1)
    raise TimeoutError("question_read_timeout")


def _json_lines(path: Path, *, strict: bool = False) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    rows = []
    for line in lines:
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                if strict and (value.get("kind") != "qa" or value.get("schema_version") != 1):
                    raise ValueError("invalid_question_record")
                rows.append(value)
            elif strict:
                raise ValueError("invalid_question_record")
        except ValueError:
            if strict:
                raise ValueError("invalid_question_record") from None
    return rows


def _atomic_json(path: Path, value: str) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(value, encoding="utf-8")
    os.replace(tmp, path)


def _joined_question(join: str, ref: str, text: str, start: datetime, stamp: datetime | None) -> dict:
    return {"join": join, "ref": ref, "normalizer": "v1",
            "hash": question_hash(text), "chars": len(text),
            "body_hash_v2": question_body_hash_v2(text),
            "delta_s": round((stamp - start).total_seconds(), 3) if stamp else None}


def _exact_question(ref, session, start, ep, marker, rows, unavailable, old_question, question):
    def refuse(status, reason):
        return {**question, "join": status, "reason": reason}

    if marker == "conflict":
        return refuse("ambiguous", "question_marker_conflict")
    if old_question.get("join") == "exact" and marker in ("skipped", "store_failed", "invalid"):
        return refuse("ambiguous", "question_marker_conflict")
    if old_question.get("join") == "ambiguous" and old_question.get("reason"):
        return old_question
    if len(rows) > 1:
        return refuse("ambiguous", "question_source_conflict")
    if rows and rows[0][2] != session:
        return refuse("ambiguous" if old_question.get("join") == "exact" else "missing", "question_session_mismatch")
    if old_question.get("join") == "exact":
        if rows and (not isinstance(rows[0][1], str) or question_hash(rows[0][1]) != old_question.get("hash")
                     or question_body_hash_v2(rows[0][1]) != old_question.get("body_hash_v2")):
            return refuse("ambiguous", "question_source_changed")
        return old_question
    if ep.get("start_maybe_evicted"):
        return refuse("evicted", "question_start_evicted")
    if marker == "store_failed" or unavailable:
        return refuse("unavailable", "question_store_failed" if marker == "store_failed" else "question_read_unavailable")
    if marker != "stored":
        return refuse("missing", "question_" + (marker or "marker_missing"))
    if not rows or not isinstance(rows[0][1], str):
        return refuse("missing", "question_source_missing")
    return _joined_question("exact", ref, rows[0][1], start, _aware_ts(rows[0][3]))


def _collect_questions(data_root: Path, now: datetime, timezone_name: str,
                       question_users: frozenset[str], observed: dict[str, dict]) -> dict[str, int]:
    tz = ZoneInfo(timezone_name)
    today = now.astimezone(tz).date()
    days = [(today - timedelta(days=back)).isoformat() for back in (1, 0)]
    out = data_root / "observability" / "questions"
    out.mkdir(parents=True, exist_ok=True)
    with (out / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        malformed_by_user: Counter[str] = Counter()
        by_day = {day: _json_lines(out / f"{day}.jsonl", strict=True) for day in days}
        previous = {}
        for path in out.glob("????-??-??.jsonl"):
            for row in _json_lines(path, strict=True):
                if row.get("user") and row.get("episode_id"):
                    previous[(row["user"], row["episode_id"])] = row
        episode_rows = [row for day in days for row in _json_lines(episodes_dir(data_root) / f"{day}.jsonl")]
        for user in sorted(question_users):
            context = observed.get(user, {})
            records = {(row["user"], row["id"]): row for row in episode_rows
                       if row.get("kind") == "episode" and row.get("user") == user
                       and row.get("origin") == "chat" and row.get("id")}
            # Current tracker records include still-open turns as join competitors.
            candidates = dict(records)
            for row in context.get("open", []):
                if row.get("origin") == "chat":
                    candidates[(user, row["id"])] = row
            exact_ids = {}
            for key, ep in candidates.items():
                session = ep.get("session_key")
                turn = ep["id"].removeprefix(session + ":") if session else ""
                if turn != ep["id"] and QUESTION_TURN_ID.fullmatch(turn):
                    exact_ids[key] = (turn, session)
            ref_sessions = {QUESTION_KEY_PREFIX + turn: session
                            for turn, session in exact_ids.values()}
            starts = [_aware_ts(ep.get("start")) for ep in candidates.values()]
            starts = [stamp for stamp in starts if stamp is not None]
            try:
                rows = _question_rows(context["workspace"] / "memory" / "brain.db", starts, ref_sessions)
                unavailable = False
                malformed_by_user[user] += sum(_aware_ts(row[3]) is None for row in rows)
            except (KeyError, OSError, sqlite3.Error, TimeoutError):
                rows, unavailable = [], True
            exact_rows: dict[str, list[tuple]] = {}
            time_rows = []
            for row in rows:
                if row[0] in ref_sessions:
                    exact_rows.setdefault(row[0], []).append(row)
                else:
                    time_rows.append(row)
            modern = {}
            for key, (turn, session) in exact_ids.items():
                old = previous.get(key, {})
                signals = context.get("question_keys", {}).get(turn, set())
                ref = QUESTION_KEY_PREFIX + turn
                marker = old.get("question_key_v1")
                if signals:
                    state = next(iter(signals))[1] if len(signals) == 1 and next(iter(signals))[0] == session else "conflict"
                    marker = "conflict" if marker not in (None, "marker_missing", state) else state
                if marker or ref in exact_rows or (old.get("question") or {}).get("join") == "exact":
                    modern[key] = (ref, marker or "marker_missing")
            graph: dict[tuple[str, str], list[tuple]] = {}
            reverse: dict[str, set[tuple[str, str]]] = {}
            for key, ep in candidates.items():
                start, session = _aware_ts(ep.get("start")), ep.get("session_key")
                if start is None or not session or key in modern:
                    continue
                matches = []
                for ref, text, row_session, created in time_rows:
                    stamp = _aware_ts(created)
                    if row_session == session and stamp and abs((stamp - start).total_seconds()) <= 60:
                        matches.append((ref, text, stamp))
                        reverse.setdefault(str(ref), set()).add(key)
                graph[key] = matches
            for key, old in previous.items():
                question = old.get("question") or {}
                if (key[0] == user and key not in modern
                        and question.get("join") == "nearest" and question.get("ref")):
                    reverse.setdefault(str(question["ref"]), set()).add(key)
            for key, ep in records.items():
                start = _aware_ts(ep.get("start"))
                if not start:
                    continue
                day = start.astimezone(tz).date().isoformat()
                if day not in by_day:
                    continue
                old = previous.get(key, {})
                session = ep.get("session_key")
                join = ("no_session" if not session else "evicted" if ep.get("start_maybe_evicted")
                        else "unavailable" if unavailable else "missing")
                question = {"join": join, "ref": None, "normalizer": "v1", "hash": None,
                            "chars": None, "delta_s": None}
                old_question = old.get("question") or {}
                marker = None
                matches = graph.get(key, [])
                eligible = bool(session) and not ep.get("start_maybe_evicted")
                if key in modern:
                    ref, marker = modern[key]
                    question = _exact_question(ref, session, start, ep, marker, exact_rows.get(ref, []),
                                               unavailable, old_question, question)
                elif eligible and not unavailable and len(matches) == 1 and len(reverse[str(matches[0][0])]) == 1:
                    ref, text, stamp = matches[0]
                    if isinstance(text, str) and isinstance(ref, str):
                        question = _joined_question("nearest", ref, text, start, stamp)
                elif eligible and matches:
                    question["join"] = "ambiguous"
                if key not in modern and old_question.get("join") == "nearest":
                    old_ref = str(old_question.get("ref") or "")
                    disproved = (not unavailable and
                                 (len(matches) > 1 or len(reverse.get(old_ref, set())) > 1))
                    if disproved:
                        question = {"join": "ambiguous", "ref": None, "normalizer": "v1",
                                    "hash": None, "chars": None, "delta_s": None}
                    else:
                        question = old_question
                answer = context.get("answers", {}).get(ep["id"])
                old_answer = old.get("answer") or {}
                if (ep["id"] in context.get("answer_conflicts", set()) or old_answer.get("conflict")
                        or (old_answer.get("available") and answer and answer.get("available")
                            and old_answer.get("sha256") != answer.get("sha256"))):
                    answer = {"available": False, "sha256": None, "chars": None,
                              "shape": None, "conflict": True}
                elif old_answer.get("available"):
                    answer = old_answer
                if answer is None:
                    answer = {"available": False, "sha256": None, "chars": None, "shape": None}
                row = {"kind": "qa", "schema_version": 1, "id": f"{user}:{ep['id']}",
                       "episode_id": ep["id"], "user": user, "day": day, "session_key": session,
                       "origin": "chat", "start": ep["start"], "end": ep["end"],
                       "question": question, "answer": answer}
                if marker:
                    row["question_key_v1"] = marker
                by_day[day] = [item for item in by_day[day]
                               if (item.get("user"), item.get("episode_id")) != key]
                by_day[day].append(row)
        for day, rows in by_day.items():
            _atomic_json(out / f"{day}.jsonl", "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows))
        cutoff = (today - timedelta(days=EPISODE_RETENTION_DAYS)).isoformat()
        for path in out.iterdir():
            match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})(?:\.jsonl|\.coverage\.json)", path.name)
            if match and match.group(1) < cutoff:
                path.unlink()
    return dict(malformed_by_user)


class PathAudit:
    """Дневной журнал `observability/path-audit/`, отдельный от инцидентов и их квот."""

    def __init__(
        self, data_root: Path, now: datetime, tz: ZoneInfo, *,
        retention_days: int, max_per_day: int, apply: bool,
    ) -> None:
        self._dir = data_root / "observability" / "path-audit"
        self._tz = tz
        self._today = now.astimezone(tz).date()
        self._cutoff = self._today - timedelta(days=retention_days)
        self._limit = max_per_day
        self._apply = apply
        self._days: dict[str, tuple[set[str] | None, set[str]]] = {}
        self.summary = {"found": 0, "appended": 0, "invalid": 0, "errors": 0, "truncated": False}

    def observe(self, row: dict, user: str) -> bool:
        """True — событие инициатора учтено в invalid."""
        invalid = False
        try:
            records, invalid = _path_reads(row, user)
            for record in records:
                if record["ts"].astimezone(self._tz).date() > self._today:
                    invalid = True
                else:
                    self._add(user, record)
            self.summary["invalid"] += int(invalid)
        except Exception:  # аудит не должен мешать сбору инцидентов
            self.summary["errors"] += 1
        return invalid

    def _history(self, path: Path) -> set[str] | None:
        try:
            if self._dir.is_symlink() or path.is_symlink():
                raise ValueError
            if not path.exists():
                return set()
            if not path.is_file():
                raise ValueError
            text = path.read_text(encoding="utf-8")
            if text and not text.endswith("\n"):  # короткая запись: дозапись склеила бы строки
                raise ValueError
            rows = [json.loads(line) for line in text.splitlines()]
            if not all(isinstance(row, dict) and set(row) == _AUDIT_FIELDS
                       and re.fullmatch(r"[0-9a-f]{64}", str(row["id"])) for row in rows):
                raise ValueError
            return {row["id"] for row in rows}
        except (OSError, ValueError, RecursionError):
            self.summary["errors"] += 1
            return None

    def _add(self, user: str, record: dict) -> None:
        date = record["ts"].astimezone(self._tz).date()
        if date < self._cutoff:
            return
        day = date.isoformat()
        identity = [day, user, record["tool"], record["path"], record["evidence"], record["key"]]
        ident = hashlib.sha256(
            json.dumps(identity, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
        path = self._dir / f"{day}.jsonl"
        if day not in self._days:
            self._days[day] = (self._history(path), set())
        history, seen = self._days[day]
        if ident in seen:
            return
        known = history is not None and ident in history
        if not known and len(seen if history is None else history) >= self._limit:
            self.summary["truncated"] = True
            return
        seen.add(ident)
        self.summary["found"] += 1
        if known or history is None:
            return
        history.add(ident)
        if not self._apply:
            return
        row = {"kind": "path_read", "id": ident, "ts": _utc_iso(record["ts"]), "user": user,
               "tool": record["tool"], "path": record["path"], "evidence": record["evidence"]}
        data = (json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode()
        try:
            self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            try:
                if os.write(handle, data) != len(data):
                    raise OSError("short write")
            finally:
                os.close(handle)
        except OSError:
            self.summary["errors"] += 1
            self._days[day] = (None, seen)  # после сбоя записи вслепую не дописываем
            return
        self.summary["appended"] += 1

    def prune(self) -> None:
        if not self._apply:
            return
        try:
            if self._dir.is_symlink() or not self._dir.is_dir():
                return
            for path in self._dir.iterdir():
                match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})\.jsonl", path.name)
                if (match and match[1] < self._cutoff.isoformat()
                        and path.is_file() and not path.is_symlink()):
                    path.unlink()
        except OSError:
            self.summary["errors"] += 1


def sweep(
    data_root: Path,
    now: datetime,
    *,
    apply: bool = True,
    timezone_name: str = DEFAULT_TIMEZONE,
    retention_days: int = 14,
    max_per_day: int = 20000,
    lifecycle_evidence: Callable[[Path, str], bool] | None = None,
    question_users: frozenset[str] = frozenset(),
) -> dict:
    """Capture new failures into the durable daily snapshot. Never raises.

    The whole file is re-read every run on purpose: a rolling trace renames
    its file on every event, so a byte offset cannot be trusted.
    """
    tz = ZoneInfo(timezone_name)
    out_dir = snapshot_dir(data_root)
    appended = 0
    truncated = False
    errors: list[str] = []
    sources: dict[str, dict] = {}
    known: dict[str, set[str]] = {}
    window = (now - timedelta(days=2), now + timedelta(days=1))

    def _day_of(inc: Incident) -> str:
        parsed = _parse_ts(inc.ts) or now
        return parsed.astimezone(tz).date().isoformat()

    def _sink(inc: Incident) -> None:
        nonlocal appended, truncated
        day = _day_of(inc)
        path = out_dir / f"{day}.jsonl"
        if day not in known:
            known[day] = _known_ids(path)
        if inc.id in known[day]:
            return
        if len(known[day]) >= max_per_day:
            truncated = True
            return
        known[day].add(inc.id)
        appended += 1
        if not apply:
            return
        out_dir.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(inc.to_json() + "\n")

    marker_known: dict[str, set[str]] = {}

    def _sink_marker(marker: dict) -> None:
        stamp = _parse_ts(marker["ts"]) or now
        day = stamp.astimezone(tz).date().isoformat()
        path = out_dir / f"{day}.jsonl"
        if day not in marker_known:
            marker_known[day] = _known_ids(path, markers=True)
        if marker["id"] in marker_known[day]:
            return
        marker_known[day].add(marker["id"])
        if not apply:
            return
        out_dir.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(marker, ensure_ascii=False, sort_keys=True) + "\n")

    episode_known: dict[str, set[tuple[str, str]]] = {}
    episode_legacy_known: dict[str, set[tuple[str, str, str]]] = {}
    episodes_appended = 0

    def _episode_ids(day: str) -> set[tuple[str, str]]:
        if day not in episode_known:
            path = episodes_dir(data_root) / f"{day}.jsonl"
            ids: set[tuple[str, str]] = set()
            legacy: set[tuple[str, str, str]] = set()
            if path.is_file():
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    try:
                        row = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(row, dict) or row.get("kind") == RECOVERY_KIND:
                        continue
                    ident = row.get("id")
                    if ident:
                        user = row.get("user")
                        ids.add((user if isinstance(user, str) else "", str(ident)))
                    user, session = row.get("user"), row.get("session_key")
                    if (row.get("kind") == "episode" and isinstance(ident, str)
                            and isinstance(user, str) and isinstance(session, str) and session):
                        legacy.add((user, session, ident))
            episode_known[day] = ids
            episode_legacy_known[day] = legacy
        return episode_known[day]

    def _sink_episode(record: dict) -> None:
        nonlocal episodes_appended
        stamp = _parse_ts(record["start"]) or now
        episode_day = stamp.astimezone(tz).date().isoformat()
        path = episodes_dir(data_root) / f"{episode_day}.jsonl"
        previous_day = (stamp.astimezone(tz).date() - timedelta(days=1)).isoformat()
        prior = _episode_ids(previous_day)
        current = _episode_ids(episode_day)
        episode_key = (record["user"], record["id"])
        if (episode_key in prior or episode_key in current
                or ("", record["id"]) in prior or ("", record["id"]) in current):
            return
        session = record.get("session_key")
        if isinstance(session, str) and record["id"].startswith(f"{session}:"):
            original = record["id"][len(session) + 1:]
            legacy_key = (record["user"], session, original)
            if (legacy_key in episode_legacy_known[previous_day]
                    or legacy_key in episode_legacy_known[episode_day]):
                return
        if apply:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        episode_known[episode_day].add(episode_key)
        episodes_appended += 1

    try:
        workspaces = volume_janitor.workspace_dirs(data_root)
    except OSError as exc:  # never let enumeration escape into the caller
        errors.append(f"workspace_dirs: {type(exc).__name__}")
        workspaces = []
    previous_seen = _previous_sources_seen(out_dir)
    path_audit = PathAudit(data_root, now, tz, retention_days=retention_days,
                           max_per_day=max_per_day, apply=apply)
    question_observed: dict[str, dict] = {}
    for workspace in workspaces:
        user = workspace.parent.name
        if user in question_users:
            question_observed[user] = {"workspace": workspace}
        state: dict = {
            "trace": False, "cron": False, "delegate": False,
            "earliest_trace_ts": None, "trace_malformed_lines": 0, "path_audit_invalid": 0,
            "source_status": {}, "sources_seen": sorted(previous_seen.get(user, set())),
            "episode_ok": True,
        }
        try:
            seen_now = set(previous_seen.get(user, set()))
            names = cron_job_names(workspace)
            trace = workspace / "logs" / "runtime-trace.jsonl"
            tails: DelegateTails | None = DelegateTails()

            def _tail_of(data: dict, results: list[dict]) -> dict | None:
                try:
                    return tails and tails.tail(data, results)
                except Exception as exc:
                    errors.append(f"{user} tails: {type(exc).__name__}")
                    return None

            if trace.is_file():
                malformed = 0
                last_provider_failure: dict[tuple, datetime] = {}
                turns = TurnTracker()
                episodes: EpisodeTracker | None = EpisodeTracker(user, names)

                def _observe_episode(row: dict, incident: Incident | None, drift: Incident | None) -> None:
                    nonlocal episodes
                    if episodes is None:
                        return
                    try:
                        episodes.observe(row, incident, drift)
                    except Exception as exc:
                        errors.append(f"{user} episodes: {type(exc).__name__}")
                        state["episode_ok"] = False
                        episodes = None

                with trace.open("r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        if not line.strip():
                            continue
                        try:
                            row = json.loads(line)
                        except ValueError:
                            malformed += 1
                            continue
                        if not isinstance(row, dict):
                            malformed += 1
                            continue
                        if path_audit.observe(row, user):
                            state["path_audit_invalid"] += 1
                        stamp = row.get("@timestamp") or row.get("timestamp")
                        if stamp and state["earliest_trace_ts"] is None:
                            state["earliest_trace_ts"] = str(stamp)
                        if tails is not None:
                            try:
                                tails.observe(row)
                            except Exception as exc:
                                errors.append(f"{user} tails: {type(exc).__name__}")
                                tails = None
                        marker = recovery_marker(row, user)
                        if marker is not None:
                            _observe_episode(row, None, None)
                            failed_at = last_provider_failure.get(
                                (marker["agent_alias"], marker["model"]))
                            stamp_ok = _parse_ts(marker["ts"])
                            if (
                                failed_at and stamp_ok
                                and 0 < (stamp_ok - failed_at).total_seconds()
                                <= RECOVERY_WINDOW_SECS
                            ):
                                _sink_marker(marker)
                            continue
                        drift = turns.observe(row, user)
                        if drift is not None:
                            _sink(drift)
                        incident = normalize_trace_row(row, user)
                        if incident is not None:
                            incident = turns.annotate(incident)
                        _observe_episode(row, incident, drift)
                        if incident is None:
                            continue
                        if incident.kind.startswith("provider"):
                            failed_ts = _parse_ts(incident.ts)
                            if failed_ts:
                                last_provider_failure[(incident.agent_alias, incident.model)] = failed_ts
                        if incident.channel == "cron":
                            incident = replace(
                                incident,
                                channel_ref=names.get(incident.channel_ref or "",
                                                      incident.channel_ref),
                            )
                        _sink(incident)
                state["trace_malformed_lines"] = malformed
                if episodes is not None:
                    try:
                        for record in episodes.closed(now):
                            _sink_episode(record)
                        if user in question_users:
                            question_observed[user] = {
                                "workspace": workspace, "malformed": malformed,
                                "question_keys": episodes.question_keys,
                                "open": [episodes._record(ep) for ep in episodes._open.values()],
                                "answers": {episodes._record(ep)["id"]: ep["qa_answer"]
                                            for ep in episodes._open.values()},
                                "answer_conflicts": {episodes._record(ep)["id"]
                                                     for ep in episodes._open.values() if ep["qa_conflict"]},
                            }
                    except Exception as exc:
                        state["episode_ok"] = False
                        errors.append(f"{user} episodes: {type(exc).__name__}")
                # Set only once the file has been read to the end: a source
                # that threw halfway must never advertise itself as healthy.
                state["trace"] = True
            for name, reader in (
                ("cron", read_cron_failures),
                ("delegate", partial(read_delegate_failures, tail_of=_tail_of)),
            ):
                never_created = bool(lifecycle_evidence and lifecycle_evidence(workspace, name))
                result = reader(
                    workspace, *window, user,
                    seen=name in seen_now, never_created=never_created,
                )
                state["source_status"][name] = result.status
                state[name] = result.status != SOURCE_UNAVAILABLE
                if result.status == SOURCE_OK:
                    seen_now.add(name)
                for incident in result.incidents:
                    if not _trace_lags(incident, now):
                        _sink(incident)
            state["sources_seen"] = sorted(seen_now)
        except Exception as exc:  # one broken workspace must not stop the sweep
            errors.append(f"{user}: {type(exc).__name__}")
        sources[user] = state

    path_audit.prune()
    receipt = {
        "kind": "sweep",
        "ts": now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "scanned": len(workspaces),
        "appended": appended,
        "truncated": truncated,
        "episodes_appended": episodes_appended,
        "errors": errors,
        "sources": sources,
        "path_audit": path_audit.summary,
    }
    if apply:
        try:
            qa_ok = True
            qa_malformed: dict[str, int] = {}
            if question_users:
                try:
                    qa_malformed = _collect_questions(data_root, now, timezone_name, question_users, question_observed)
                except Exception as exc:
                    qa_ok = False
                    errors.append(f"questions: {type(exc).__name__}")
            receipt["qa"] = {"users": sorted(question_users), "ok": qa_ok, "malformed": qa_malformed}
            out_dir.mkdir(parents=True, exist_ok=True)
            receipt_day = now.astimezone(tz).date().isoformat()
            cutoff = (now.astimezone(tz).date() - timedelta(days=retention_days)).isoformat()
            for path in out_dir.glob("*.jsonl"):
                if path.stem < cutoff:
                    try:
                        path.unlink()
                    except OSError:
                        errors.append(f"prune {path.name}")
            episode_cutoff = (
                now.astimezone(tz).date() - timedelta(days=EPISODE_RETENTION_DAYS)
            ).isoformat()
            for path in episodes_dir(data_root).glob("*"):
                if path.name[:10] < episode_cutoff:
                    try:
                        path.unlink()
                    except OSError:
                        errors.append(f"prune {path.name}")
            today = now.astimezone(tz).date()
            for coverage_day in (today - timedelta(days=1), today):
                try:
                    write_episode_coverage(data_root, coverage_day, now, timezone_name=timezone_name,
                                           extra_receipt=receipt)
                    if question_users:
                        write_question_coverage(data_root, coverage_day, now, question_users,
                                                timezone_name=timezone_name, extra_receipt=receipt)
                except Exception as exc:
                    errors.append(f"coverage {coverage_day.isoformat()}: {type(exc).__name__}")
            try:
                with (out_dir / f"{receipt_day}.jsonl").open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + "\n")
            except OSError as exc:
                errors.append(f"receipt: {type(exc).__name__}")
        except OSError as exc:  # e.g. out_dir exists as a non-directory
            errors.append(f"mkdir: {type(exc).__name__}")
    return receipt


# --- Digest: group incidents, attach hints, grade completeness by receipts ---

_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_WS_PATH_RE = re.compile(r"/zeroclaw-data/workspaces/tg_\d+/")
_HEX_ID_RE = re.compile(r"\b(?=[0-9a-f]*[a-f])(?=[0-9a-f]*\d)[0-9a-f]{7,}\b")
_NUM_RE = re.compile(r"\d+")
_RECOVERY_HINT_RE = re.compile(r"\nRecovery hint: [^\n]*")
MAX_SIGNATURE_CHARS = 120

HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Unknown skill '"),
     "скилл не найден в воркспейсе пользователя — проверить доставку шаблона:"
     " `fly_skill_inspect.py --skill <имя> --verify`"),
    (re.compile(r"блока USER_RESPONSE"),
     "агент пересказал отчёт скрипта вместо блока «байт-в-байт» — открыть ход по trace_id"),
    (re.compile(r"invalid_api_key|kind=auth|Insufficient balance"),
     "ключ провайдера отклонён — проверить слот (`make opencode-usage`), скилл zeroclaw-provider-triage"),
    (re.compile(r"kind=rate_limited|\b429\b"),
     "лимит провайдера; фолбэк есть у чата, у делегатов его нет"),
    (re.compile(r"connect to MCP server `?codemap"),
     "codemap недоступен: возможен временный отказ, агент деградирует на lalafo-code;"
     " окно обслуживания графа называть причиной только по подтверждённому receipt таймера"),
    (re.compile(r"MCP (server )?`?lalafo-db`? failed during tool call"),
     "sidecar MCP БД: `curl :4000/health`, скилл zeroclaw-runtime-sidecars"),
    (re.compile(r"MCP (server )?`?[\w-]+`? failed during tool call"),
     "сбой MCP-сервера: `:4000/health` относится только к lalafo-db и здоровья этого сервера не доказывает"),
    (re.compile(r"database is locked"),
     "конкуренция за brain.db — обычно параллельный турн и cron"),
    (re.compile(r"Traceback \(most recent call last\)"),
     "упал скрипт скилла; файл и строка — в тексте ошибки"),
    (re.compile(r"context_floor_exceeds_budget"),
     "системный промпт делегата перерос бюджет окна"),
)


_PRIVATE_NUMBER = re.compile(r"\+\d[\d ()\-]{7,}\d|\d{9,}")
_NO_CAUSE = {"", "stdout:", "stderr:", "cron run error", "cron run degraded"}
_KIND_REASONS = {
    "delegate_wait": "агент запросил результат помощника раньше времени",
    "delegate_missing": "агент запросил несуществующее задание помощника",
    "delegate_failure": "помощник не выполнил задание",
    "provider_failure": "модель не ответила",
    "provider_retry": "модель не ответила",
}


def message_value(value: object, *, code: bool = False) -> str:
    text = _PRIVATE_NUMBER.sub("…", str(value or "")).replace("`", "ʼ")
    text = re.sub(r"\bNone\b", "—", " ".join(text.split()))[:160]
    if code:
        return text
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"&[^;]*$", "", escaped[:160])


def _name(value: object) -> str:
    return _code(message_value(value, code=True)) if value else ""


def _reason(group: Group) -> str:
    error, kind = group.error or "", group.kind
    if group.policy_reason or error.startswith("Command not allowed by security policy"):
        return "команду запретили правила shell"
    if "Traceback (most recent call last)" in error:
        return "упал Python-скрипт"
    if re.search(r"invalid_api_key|kind=auth|Insufficient balance", error):
        return "провайдер отклонил ключ или закончился баланс"
    if "kind=rate_limited" in error or (
        kind in ("provider_failure", "provider_retry", "delegate_failure") and re.search(r"\b429\b", error)
    ):
        return "превышен лимит запросов к модели"
    if match := re.search(r"Unknown skill '([^']+)'", error):
        return f"в воркспейсе нет скилла {_name(match[1])}"
    if kind == "mcp_failure" or "Failed to connect to MCP server" in error:
        match = _MCP_CONNECT_RE.search(error)
        return f"не подключился сервер инструментов {_name(match[1] if match else group.subject)}".rstrip()
    if re.search(r"timed out|timeout", error, re.I):
        return "не дождались ответа"
    if "context window" in error or "context_floor_exceeds_budget" in error:
        return "запрос не поместился в окно модели"
    if re.search(r"Missing '.+' parameter", error):
        return "агент вызвал инструмент без нужных параметров"
    if kind in _KIND_REASONS:
        return _KIND_REASONS[kind]
    if kind == RESPONSE_DRIFT_KIND:
        match = re.search(r"(\d+) из (\d+)", error)
        return f"в ответе не хватает {message_value(match[0])} строк" if match else "ответ неполный"
    match = re.search(r"MCP (?:server )?`?([\w.-]+)`? failed during tool call", error)
    if match or ("MCP" in error and "returned isError" in error):
        match = match or re.search(r"server `?([\w.-]+)", error)
        server = match[1] if match else (group.subject or "").split("__")[0]
        return f"инструмент {_name(server)} вернул ошибку" if server else "инструмент вернул ошибку"
    if re.search(r"exit status \d+", error):
        return "команда вернула код ошибки"
    if error.strip() in _NO_CAUSE:
        return "причина не записана"
    if kind == "cron_degraded":
        return "задача завершилась с неполным результатом"
    if kind == "cron_failure":
        return "запуск завершился с ошибкой"
    return f"сбой инструмента {_name(group.subject)}" if group.subject else "внутренний сбой"


def hint_for(error: str, error_kind: str | None) -> str | None:
    """First matching hint, or None. Never invent a cause."""
    haystack = f"{error} {error_kind or ''}"
    for pattern, hint in HINTS:
        if pattern.search(haystack):
            return hint
    return None


def _signature(error: str) -> str:
    prefix, policy, refusal = error.partition("Command not allowed by security policy: ")
    if policy:
        error = prefix + policy + _RECOVERY_HINT_RE.sub("", refusal, count=1)
    text = _WS_PATH_RE.sub("<ws>/", error)
    text = _UUID_RE.sub("<uuid>", text)
    text = _HEX_ID_RE.sub("<sha>", text)
    return _NUM_RE.sub("<n>", text)[:MAX_SIGNATURE_CHARS]


def _subject(row: dict) -> str | None:
    """tool for tool-shaped kinds, provider/model for provider_*, MCP server
    name for mcp_failure (already carried in `tool`, see normalize_trace_row)."""
    if str(row.get("kind") or "").startswith("provider"):
        provider, model = row.get("provider"), row.get("model")
        if not provider and not model:
            return None  # never render the literal `None/None`
        return f"{provider or '?'}/{model or '?'}"
    tool, skill = row.get("tool"), row.get("skill")
    return f"{skill}/{tool}" if skill and tool else tool


HISTORY_DAYS = 7


def _novelty_key(channel, channel_ref, kind, subject, error) -> tuple:
    kind = "provider" if str(kind or "").startswith("provider") else kind
    if channel in ("jira", "delegate"):
        channel_ref = None
    return (channel, channel_ref, kind, subject, _signature(str(error or "")))


def _with_skill(key: tuple, at: int, keys: Iterable[tuple]) -> list[tuple]:
    """Keys equal to `key` except that their subject also names a skill."""
    tail = f"/{key[at]}"
    return [k for k in keys if k[:at] == key[:at] and k[at + 1:] == key[at + 1:]
            and str(k[at]).endswith(tail)]


def _is_known(key: tuple, history: set[tuple]) -> bool:
    if key in history:
        return True
    if key[2] != "tool_failure" or not key[3]:
        return False
    tool = key[3].rsplit("/", 1)[-1]
    if tool != key[3]:  # the skill is known today, earlier it may not have been read
        return (*key[:3], tool, key[4]) in history
    return bool(_with_skill(key, 3, history))


def _history_keys(
    data_root: Path, start_utc: datetime, tz: ZoneInfo, skip: frozenset[str] = frozenset(),
) -> tuple[set[tuple], int]:
    keys: set[tuple] = set()
    found = 0
    first = start_utc.astimezone(tz).date()
    for back in range(1, HISTORY_DAYS + 1):
        path = snapshot_dir(data_root) / f"{(first - timedelta(days=back)).isoformat()}.jsonl"
        if not path.is_file():
            continue
        day_keys: set[tuple] = set()
        swept = truncated = False
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if not isinstance(row, dict):
                continue
            if row.get("kind") == "sweep":
                swept = True
                truncated = truncated or bool(row.get("truncated"))
                continue
            if row.get("kind") == RECOVERY_KIND or row.get("gate") or row.get("user") in skip:
                continue
            day_keys.add(_novelty_key(row.get("channel"), row.get("channel_ref"), row.get("kind"),
                                      _subject(row), row.get("error")))
        if swept and not truncated:
            found += 1
            keys |= day_keys
    return keys, found


@dataclass(frozen=True, slots=True)
class Group:
    channel: str
    channel_ref: str | None
    user: str
    kind: str
    subject: str | None
    count: int
    first_ts: datetime
    last_ts: datetime
    error: str
    detail: str | None
    location: str | None
    hint: str | None
    gate: bool
    agent_alias: str | None
    turn_id: str | None = None
    tool_call_id: str | None = None
    task_ids: list[str] | None = None
    policy_reason: str | None = None
    input_path: str | None = None
    parent_tool: str | None = None
    new: bool = False
    outcome: str = "unknown"
    last_status: str | None = None
    last_start: datetime | None = None


@dataclass(frozen=True, slots=True)
class Digest:
    groups: list[Group]
    gate_count: int
    total: int
    by_channel: dict[str, int]
    state: str
    reasons: list[str]
    counters: dict = field(default_factory=dict)
    test_groups: list[Group] = field(default_factory=list)


DEFAULT_TEST_USERS = frozenset({"tg_99999", "tg_99998", "tg_88888"})


def resolve_test_users(env: Mapping[str, str] | None = None) -> frozenset[str]:
    source = os.environ if env is None else env
    raw = source.get("ZEROCLAW_INCIDENTS_TEST_USERS")
    if raw is None:
        return DEFAULT_TEST_USERS
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def _completeness_for_window(
    data_root: Path,
    start_utc: datetime,
    end_utc: datetime,
    *,
    timezone_name: str = DEFAULT_TIMEZONE,
    sweep_interval_secs: float = DEFAULT_SWEEP_INTERVAL_SECS,
    now: datetime | None = None,
    test_users: frozenset[str] | None = None,
    extra_receipt: dict | None = None,
) -> tuple[str, list[str]]:
    skip = test_users if test_users is not None else resolve_test_users()
    tz = ZoneInfo(timezone_name)
    first = start_utc.astimezone(tz).date()
    last = end_utc.astimezone(tz).date()
    receipts: list[tuple[datetime, dict]] = []
    for offset in range((last - first).days + 1):
        day = first + timedelta(days=offset)
        path = snapshot_dir(data_root) / f"{day.isoformat()}.jsonl"
        for row in _json_lines(path):
            if row.get("kind") != "sweep":
                continue
            ts = _parse_ts(row.get("ts"))
            if ts is None or ts < start_utc or ts > end_utc:
                continue
            receipts.append((ts, row))
    if extra_receipt is not None:
        extra_ts = _parse_ts(extra_receipt.get("ts"))
        if extra_ts is not None and start_utc <= extra_ts <= end_utc:
            receipts.append((extra_ts, extra_receipt))
    observed_until = min(end_utc, now or datetime.now(timezone.utc))
    return _completeness(
        receipts, start_utc, observed_until, sweep_interval_secs, tz, skip_users=skip
    )


def _completeness(
    receipts: list[tuple[datetime, dict]],
    start_utc: datetime,
    end_utc: datetime,
    sweep_interval_secs: float,
    tz: ZoneInfo,
    skip_users: frozenset[str] = frozenset(),
) -> tuple[str, list[str]]:
    """Grade coverage from the sweep receipts, never from incident silence.

    A day with zero incidents proves nothing by itself — only a dense series
    of receipts does. Any receipt-reported gap, unreadable source, reported
    error or empty scan keeps the state out of "полное", even when no incident
    was captured either way. A sweeper that saw no workspaces at all measured
    nothing, which is "нет данных", not a partial observation.
    """
    if not receipts:
        return "нет данных", [
            "снимок инцидентов за сутки отсутствует — отсутствие ошибок ничем не подтверждено"
        ]
    reasons: list[str] = []
    measured_nothing = False
    times = sorted(ts for ts, _ in receipts)
    edges = [start_utc, *times, end_utc]
    gap_start, gap_end, max_gap = start_utc, start_utc, timedelta(0)
    for a, b in zip(edges, edges[1:]):
        gap = b - a
        if gap > max_gap:
            max_gap, gap_start, gap_end = gap, a, b
    if max_gap.total_seconds() > 2 * sweep_interval_secs:
        reasons.append(
            f"снимок инцидентов не вёлся {gap_start.astimezone(tz):%H:%M}"
            f"–{gap_end.astimezone(tz):%H:%M}"
        )
    seen: set[str] = set()
    for _, row in sorted(receipts, key=lambda item: item[0]):
        errors = row.get("errors")
        if errors and "errs" not in seen:
            reasons.append(f"развёртка сообщила об ошибках: {_clip(errors[0], 120)}")
            seen.add("errs")
        if row.get("scanned") == 0 and "empty" not in seen:
            reasons.append(
                "развёртка не нашла ни одного рабочего пространства — измерять было нечего"
            )
            seen.add("empty")
            measured_nothing = True
        if row.get("truncated") and "cap" not in seen:
            reasons.append("достигнут суточный потолок записей")
            seen.add("cap")
        sources = row.get("sources")
        if not isinstance(sources, dict):
            continue
        for user, info in sources.items():
            if user in skip_users or not isinstance(info, dict):
                continue
            for name in ("trace", "cron", "delegate"):
                if info.get(name) is False and f"src:{user}:{name}" not in seen:
                    reasons.append(f"`{user}`: источник недоступен ({name})")
                    seen.add(f"src:{user}:{name}")
            malformed = info.get("trace_malformed_lines")
            if (
                isinstance(malformed, int)
                and not isinstance(malformed, bool)
                and malformed > 0
                and f"malformed:{user}" not in seen
            ):
                reasons.append(f"`{user}`: невалидных строк трейса {malformed}")
                seen.add(f"malformed:{user}")
            earliest = _parse_ts(info.get("earliest_trace_ts"))
            # The trace is a rolling ring, so by evening its earliest entry is
            # ALWAYS later than the morning's window start. That is only a hole
            # in observation when nothing swept during the uncovered period —
            # otherwise those early failures are already in the snapshot.
            if (
                earliest is not None
                and earliest > start_utc
                and f"early:{user}" not in seen
                and not any(start_utc <= moment <= earliest for moment in times)
            ):
                reasons.append(
                    f"трейс `{user}` начинается в {earliest.astimezone(tz):%H:%M},"
                    " ранние ошибки не восстановимы"
                )
                seen.add(f"early:{user}")
    if measured_nothing:
        return "нет данных", reasons
    return ("частичное" if reasons else "полное"), reasons


_MERGE_FILL = (
    "parent_tool", "policy_reason", "task_ids", "input_path", "detail", "location",
    "tool", "error", "channel_ref", "skill", "turn_id",
)
_WAIT_KINDS = ("delegate_wait", "delegate_missing")


TWIN_WINDOW_SECS = 2.0
MCP_TWIN_WINDOW_SECS = 5.0


def _observer_twin_indexes(
    calls: list[tuple[str | None, str | None, datetime | None]],
) -> set[int]:
    twins: set[int] = set()
    used: set[int] = set()
    for index, (tool, call_id, stamp) in enumerate(calls):
        if call_id or stamp is None:
            continue
        for base, (base_tool, base_call, base_stamp) in enumerate(calls):
            if base in used or not base_call or base_tool != tool or base_stamp is None:
                continue
            if abs((base_stamp - stamp).total_seconds()) <= TWIN_WINDOW_SECS:
                twins.add(index)
                used.add(base)
                break
    return twins
_MCP_CONNECT_RE = re.compile(r"Failed to connect to MCP server [`ʼ']?([\w.-]+)")


def _twin_base(
    ts: datetime, row: dict, bases: list[tuple[datetime, dict]], used: set[int],
) -> dict | None:
    match = _MCP_CONNECT_RE.search(str(row.get("error") or ""))
    server = match.group(1) if match else None
    best: tuple[float, dict] | None = None
    for base_ts, base in bases:
        if id(base) in used or base.get("user") != row.get("user"):
            continue
        if base.get("agent_alias") != row.get("agent_alias"):
            continue
        gap = abs((base_ts - ts).total_seconds())
        tool_twin = (
            base.get("kind") == "tool_failure" and bool(row.get("tool"))
            and base.get("tool") == row.get("tool") and gap <= TWIN_WINDOW_SECS
        )
        mcp_twin = (
            base.get("kind") == "mcp_failure" and server is not None
            and base.get("tool") == server and gap <= MCP_TWIN_WINDOW_SECS
        )
        if (tool_twin or mcp_twin) and (best is None or gap < best[0]):
            best = (gap, base)
    return best[1] if best is not None else None


def _merge_runtime_twins(
    incidents: list[tuple[datetime, dict]],
) -> list[tuple[datetime, dict]]:
    bases = [(ts, row) for ts, row in incidents if row.get("kind") in ("tool_failure", "mcp_failure")]
    used: set[int] = set()
    kept: list[tuple[datetime, dict]] = []
    for ts, row in incidents:
        if row.get("kind") == "runtime_error":
            base = _twin_base(ts, row, bases, used)
            if base is not None:
                used.add(id(base))
                for name in ("location", "detail"):
                    if base.get(name) in (None, "") and row.get(name) not in (None, ""):
                        base[name] = row[name]
                continue
        kept.append((ts, row))
    return kept


def _merge_same_call(
    incidents: list[tuple[datetime, dict]],
) -> list[tuple[datetime, dict]]:
    merged: list[tuple[datetime, dict]] = []
    index: dict[tuple[object, str], int] = {}
    for ts, row in sorted(incidents, key=lambda item: (item[0], str(item[1].get("id") or ""))):
        call_id = row.get("tool_call_id")
        if not call_id:
            merged.append((ts, dict(row)))
            continue
        key = (row.get("user"), str(call_id))
        position = index.get(key)
        if position is not None:
            base = merged[position][1]
            turn, base_turn = row.get("turn_id"), base.get("turn_id")
            if not turn or not base_turn or turn == base_turn:
                for name in _MERGE_FILL:
                    if base.get(name) in (None, "", []) and row.get(name) not in (None, "", []):
                        base[name] = row[name]
                if row.get("gate") and not base.get("gate"):
                    base["gate"] = True
                    base["gate_reason"] = row.get("gate_reason")
                if base.get("kind") == "tool_failure" and row.get("kind") in _WAIT_KINDS:
                    base["kind"] = row["kind"]
                continue
        index[key] = len(merged)
        merged.append((ts, dict(row)))
    return merged


def _merge_observer_twins(
    incidents: list[tuple[datetime, dict]],
) -> list[tuple[datetime, dict]]:
    groups: dict[tuple[object, object], list[int]] = {}
    for index, (_ts, row) in enumerate(incidents):
        if row.get("kind") == "tool_failure" and row.get("turn_id"):
            groups.setdefault((row.get("user"), row["turn_id"]), []).append(index)
    drop: set[int] = set()
    for members in groups.values():
        calls = [
            (incidents[i][1].get("tool"), incidents[i][1].get("tool_call_id"), incidents[i][0])
            for i in members
        ]
        drop.update(members[k] for k in _observer_twin_indexes(calls))
    return [item for index, item in enumerate(incidents) if index not in drop]


def _is_provider_row(row: dict) -> bool:
    return str(row.get("kind") or "").startswith("provider") and not row.get("gate")


def _episode_fits(episode: dict, ts: datetime, turn: object) -> bool:
    if (ts - episode["end"]).total_seconds() > EPISODE_GAP_SECS:
        return False
    return not turn or not episode["turn"] or turn == episode["turn"]


def _provider_episodes(provider: list[tuple[datetime, dict]]) -> list[dict]:
    episodes: list[dict] = []
    for ts, row in sorted(provider, key=lambda item: item[0]):
        user, alias = row.get("user"), row.get("agent_alias")
        model, turn = row.get("model"), row.get("turn_id")
        candidates = [
            episode for episode in episodes
            if episode["user"] == user and episode["alias"] == alias
            and (model is None or episode["model"] == model)
            and _episode_fits(episode, ts, turn)
        ]
        if candidates:
            episode = max(candidates, key=lambda item: item["end"])
            episode["end"], episode["last"] = ts, row
            episode["turn"] = episode["turn"] or turn
            continue
        episodes.append({"user": user, "alias": alias, "model": model, "turn": turn,
                         "start": ts, "end": ts, "last": row})
    return episodes


def _is_recovered(episode: dict, recoveries: list[tuple[datetime, dict]]) -> bool:
    for ts, marker in recoveries:
        if marker.get("user") != episode["user"]:
            continue
        if not 0 < (ts - episode["end"]).total_seconds() <= RECOVERY_WINDOW_SECS:
            continue
        if episode["turn"]:
            if marker.get("trace_id") == episode["turn"]:
                return True
        elif (marker.get("agent_alias") == episode["alias"]
              and marker.get("model") == episode["model"]):
            return True
    return False


def _collapse_provider_episodes(
    incidents: list[tuple[datetime, dict]],
    recoveries: list[tuple[datetime, dict]],
) -> tuple[list[tuple[datetime, dict]], list[tuple]]:
    provider = [(ts, row) for ts, row in incidents if _is_provider_row(row)]
    others = [(ts, row) for ts, row in incidents if not _is_provider_row(row)]
    kept: list[tuple[datetime, dict]] = []
    recovered: list[tuple] = []
    for episode in _provider_episodes(provider):
        key = (episode["user"], episode["alias"], episode["model"])
        if _is_recovered(episode, recoveries):
            recovered.append(key)
            continue
        if any(
            row.get("kind") == "delegate_failure" and not row.get("gate")
            and row.get("user") == episode["user"] and row.get("agent_alias") == episode["alias"]
            and 0 <= (ts - episode["end"]).total_seconds() <= ABSORB_WINDOW_SECS
            for ts, row in others
        ):
            continue
        kept.append((episode["start"], dict(episode["last"], kind="provider_failure")))
    return others + kept, recovered


_FAILED_KINDS = {"cron_failure", "cron_degraded", "delegate_failure"}
_CRON_OUTCOME = {"ok": "done", "error": "failed", "degraded": "failed"}
_EPISODE_OUTCOME = {"answered": "done", "error": "failed", "empty": "failed", "no_final": "failed"}


def _cron_runs(data_root: Path, wanted: set, now: datetime) -> dict:
    runs: dict = {}
    if not wanted:
        return runs
    try:
        workspaces = volume_janitor.workspace_dirs(data_root)
    except OSError:
        return runs
    for workspace in workspaces:
        user = workspace.parent.name
        refs = {ref for owner, ref in wanted if owner == user}
        if not refs:
            continue
        removed = _removed_cron_names(data_root, user)
        con = _connect_ro(workspace / "cron" / "jobs.db")
        if con is None:
            continue
        try:
            rows = con.execute(
                "SELECT r.job_id, j.name, r.started_at, r.finished_at, r.status, r.output"
                " FROM cron_runs r LEFT JOIN cron_jobs j ON j.id = r.job_id"
            )
            for job_id, name, start, finish, status, output in rows:
                name = name or removed.get(str(job_id))
                matched = refs.intersection((str(job_id), name))
                if not matched:
                    continue
                started, finished = _parse_ts(start), _parse_ts(finish)
                if started is None or started > now:
                    continue
                if status == "ok" and name in CRON_DEGRADED_JOBS and _is_degraded_output(output):
                    status = "degraded"
                for ref in matched:
                    runs.setdefault((user, ref), []).append((started, finished, status))
        except sqlite3.Error:
            for ref in refs:
                runs.pop((user, ref), None)
        finally:
            con.close()
    for history in runs.values():
        history.sort(key=lambda run: run[0], reverse=True)
    return runs


def _episode_outcomes(data_root: Path, first, last, wanted: set) -> dict:
    outcomes: dict = {}
    if not wanted:
        return outcomes
    for offset in range(-1, (last - first).days + 2):
        day = first + timedelta(days=offset)
        try:
            records = _json_lines(episodes_dir(data_root) / f"{day}.jsonl")
        except (OSError, UnicodeError):
            continue
        for record in records:
            if record.get("kind") != "episode":
                continue
            user, ident = str(record.get("user") or ""), str(record.get("id") or "")
            while ident:
                if (user, ident) in wanted:
                    outcomes[user, ident] = _EPISODE_OUTCOME.get(str(record.get("outcome")), "unknown")
                ident = ident.partition(":")[2]
    return outcomes


def _set_outcomes(data_root: Path, incidents: list, first, last, now: datetime) -> None:
    runs = _cron_runs(data_root, {
        (r.get("user"), r["channel_ref"]) for _, r in incidents
        if r.get("channel") == "cron" and r.get("channel_ref")
    }, now)
    turns = _episode_outcomes(data_root, first, last, {
        (r.get("user"), r["turn_id"]) for _, r in incidents if r.get("turn_id")
    })
    for ts, row in incidents:
        history = []
        if row.get("channel") == "cron":
            history = runs.get((row.get("user"), row.get("channel_ref")), [])
        if history:
            started, finished, status = history[0]
            row["last_start"] = started
            row["last_status"] = status if finished is not None else None
        if row.get("kind") in _FAILED_KINDS:
            row["outcome"] = "failed"
            continue
        for started, finished, status in history:
            if finished is not None and started <= ts <= finished:
                row["outcome"] = _CRON_OUTCOME.get(status, "unknown")
                break
        else:
            row["outcome"] = turns.get((row.get("user"), row.get("turn_id")), "unknown")


def _source_status_counts(
    receipts: list[tuple[datetime, dict]], skip_users: frozenset[str] = frozenset()
) -> dict[str, int]:
    counts = {SOURCE_OK: 0, SOURCE_NOT_INITIALIZED: 0, SOURCE_UNAVAILABLE: 0}
    if not receipts:
        return counts
    _, latest = max(receipts, key=lambda item: item[0])
    sources = latest.get("sources")
    if not isinstance(sources, dict):
        return counts
    for user, info in sources.items():
        if user in skip_users:
            continue
        statuses = info.get("source_status") if isinstance(info, dict) else None
        if not isinstance(statuses, dict):
            continue
        for value in statuses.values():
            if value in counts:
                counts[value] += 1
    return counts


def _build_groups(
    rows: list[tuple[datetime, dict]],
) -> tuple[list[Group], dict[str, int], int, dict]:
    gate_count = 0
    gate_reasons: dict[str, int] = {}
    by_channel: dict[str, int] = {}
    denials: dict[str, int] = {}
    waits = missing = terminal = calls_with_id = 0
    buckets: dict[tuple, list[tuple[datetime, dict]]] = {}
    for ts, row in rows:
        reason = row.get("policy_reason")
        if reason:
            denials[str(reason)] = denials.get(str(reason), 0) + 1
        if row.get("gate"):
            gate_count += 1
            name = str(row.get("gate_reason") or "literal")
            gate_reasons[name] = gate_reasons.get(name, 0) + 1
            continue
        channel = str(row.get("channel") or "")
        by_channel[channel] = by_channel.get(channel, 0) + 1
        kind = row.get("kind")
        if kind == "delegate_wait":
            waits += 1
        elif kind == "delegate_missing":
            missing += 1
        elif kind == "delegate_failure":
            terminal += 1
        if row.get("tool_call_id"):
            calls_with_id += 1
        key = (
            row.get("user"), channel, row.get("channel_ref"), row.get("kind"),
            _subject(row), row.get("agent_alias"), _signature(str(row.get("error") or "")),
            row.get("outcome", "unknown"),
        )
        buckets.setdefault(key, []).append((ts, row))

    # The skill is read once per session, so later turns repeat the failure without it.
    for key in [k for k in buckets if k[3] == "tool_failure" and k[4]]:
        homes = _with_skill(key, 4, buckets)
        if len(homes) == 1:
            buckets[homes[0]] += buckets.pop(key)

    groups: list[Group] = []
    for (user, channel, channel_ref, kind, subject, agent_alias, _sig, outcome), members in buckets.items():
        members.sort(key=lambda item: item[0])
        _, sample = members[0]  # earliest member, for a deterministic sample
        error = str(sample.get("error") or "")
        groups.append(Group(
            channel=channel, channel_ref=channel_ref, user=user, kind=kind,
            subject=subject, count=len(members), first_ts=members[0][0],
            last_ts=members[-1][0], error=error, detail=sample.get("detail"),
            location=sample.get("location"), hint=hint_for(error, sample.get("error_kind")),
            gate=False, agent_alias=agent_alias, turn_id=sample.get("turn_id"),
            tool_call_id=sample.get("tool_call_id"), task_ids=sample.get("task_ids"),
            policy_reason=sample.get("policy_reason"), input_path=sample.get("input_path"),
            parent_tool=sample.get("parent_tool"), outcome=outcome,
            last_status=sample.get("last_status"), last_start=sample.get("last_start"),
        ))
    groups.sort(key=lambda g: (-g.count, g.first_ts))
    partial = {
        "waits": waits, "missing": missing, "terminal": terminal,
        "unique_calls_with_id": calls_with_id, "policy_denials": dict(sorted(denials.items())),
        "gate_reasons": dict(sorted(gate_reasons.items())),
    }
    return groups, by_channel, gate_count, partial


def build_digest(
    data_root: Path,
    start_utc: datetime,
    end_utc: datetime,
    *,
    timezone_name: str = DEFAULT_TIMEZONE,
    sweep_interval_secs: float = DEFAULT_SWEEP_INTERVAL_SECS,
    now: datetime | None = None,
    test_users: frozenset[str] | None = None,
) -> Digest:
    """Read the daily snapshot(s) covering the window and build a report digest.

    Never raises: a corrupt line, a missing file, or an unparseable
    timestamp is skipped, never propagated — the caller (Task 8) runs this
    inside a try only as belt-and-suspenders.
    """
    skip = test_users if test_users is not None else resolve_test_users()
    tz = ZoneInfo(timezone_name)
    first = start_utc.astimezone(tz).date()
    last = end_utc.astimezone(tz).date()
    dates = [first + timedelta(days=n) for n in range((last - first).days + 1)]
    rows: list[dict] = []
    for day in dates:
        path = snapshot_dir(data_root) / f"{day.isoformat()}.jsonl"
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                rows.append(row)

    # Incidents: half-open, same convention as read_cron_failures/read_delegate_failures
    # elsewhere in this module. Receipts: inclusive of end_utc — a sweep fires on a
    # fixed cadence and its last tick of the day commonly lands exactly on the
    # window edge (e.g. a 30-min cadence over a 24h window); excluding it would
    # silently blind the completeness check to that receipt's source state.
    receipts: list[tuple[datetime, dict]] = []
    recoveries: list[tuple[datetime, dict]] = []
    incidents: list[tuple[datetime, dict]] = []
    seen_ids: set[str] = set()
    for row in rows:
        ts = _parse_ts(row.get("ts"))
        if ts is None or ts < start_utc:
            continue
        if row.get("kind") == RECOVERY_KIND:
            if ts <= end_utc + timedelta(seconds=RECOVERY_WINDOW_SECS):
                recoveries.append((ts, row))
            continue
        if row.get("kind") == "sweep":
            if ts <= end_utc:
                receipts.append((ts, row))
        elif ts < end_utc:
            # A torn snapshot line is skipped by `_known_ids`, so the sweep
            # re-appends that id on its next pass. Count the incident once.
            ident = str(row.get("id") or "")
            if ident and ident in seen_ids:
                continue
            seen_ids.add(ident)
            incidents.append((ts, row))

    now = now or datetime.now(timezone.utc)
    observed_until = min(end_utc, now)
    state, reasons = _completeness(receipts, start_utc, observed_until, sweep_interval_secs, tz, skip_users=skip)

    raw_gate = sum(1 for _, row in incidents if row.get("gate"))
    raw_non_gate = len(incidents) - raw_gate
    incidents = _merge_same_call(incidents)
    incidents = _merge_observer_twins(incidents)
    incidents = _merge_runtime_twins(incidents)
    incidents, recovered_keys = _collapse_provider_episodes(incidents, recoveries)

    last_day = (end_utc - timedelta(microseconds=1)).astimezone(tz).date()
    _set_outcomes(data_root, incidents, first, last_day, now)
    prod_rows = [p for p in incidents if p[1].get("user") not in skip]
    test_rows = [p for p in incidents if p[1].get("user") in skip]
    groups, by_channel, gate_count, part = _build_groups(prod_rows)
    test_groups, _, _, _ = _build_groups(test_rows)
    history, history_days = _history_keys(data_root, start_utc, tz, skip)
    if history_days == HISTORY_DAYS:
        groups = [
            replace(g, new=not _is_known(
                _novelty_key(g.channel, g.channel_ref, g.kind, g.subject, g.error), history))
            for g in groups
        ]

    malformed_total = 0
    if receipts:
        _, latest = max(receipts, key=lambda item: item[0])
        latest_sources = latest.get("sources")
        if isinstance(latest_sources, dict):
            for info in latest_sources.values():
                value = info.get("trace_malformed_lines") if isinstance(info, dict) else None
                if isinstance(value, int) and not isinstance(value, bool):
                    malformed_total += value
    counters = {
        "non_gate_records": raw_non_gate,
        "gate_records": raw_gate,
        **part,
        "source_status": _source_status_counts(receipts, skip_users=skip),
        "trace_malformed_lines": malformed_total,
        "history_days": history_days,
        "recovered_episodes": sum(1 for key in recovered_keys if key[0] not in skip),
        "test_users": dict(
            Counter(row["user"] for _, row in test_rows if not row.get("gate"))
        ),
    }

    # `total` is what the summary line breaks down by channel, and the
    # breakdown is built from non-gates only — counting gates here made the
    # operator read a total that did not add up (13 != 5+5+1+0).
    return Digest(
        groups=groups, gate_count=gate_count, total=sum(by_channel.values()),
        by_channel=by_channel, state=state, reasons=reasons, counters=counters,
        test_groups=test_groups,
    )


def write_episode_coverage(
    data_root: Path, day, now: datetime, *, timezone_name: str = DEFAULT_TIMEZONE,
    extra_receipt: dict | None = None,
) -> dict:
    tz = ZoneInfo(timezone_name)
    start = datetime(day.year, day.month, day.day, tzinfo=tz).astimezone(timezone.utc)
    state, reasons = _completeness_for_window(
        data_root, start, start + timedelta(days=1), timezone_name=timezone_name,
        now=now, extra_receipt=extra_receipt,
    )
    payload = {
        "day": day.isoformat(),
        "state": state,
        "reasons": reasons,
        "computed_at": _utc_iso(now),
    }
    out = episodes_dir(data_root)
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"{day.isoformat()}.coverage.json"
    tmp = out / f"{day.isoformat()}.coverage.json.tmp"
    tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.replace(tmp, target)
    return payload


def write_question_coverage(data_root: Path, day, now: datetime, users: frozenset[str],
                            *, timezone_name: str = DEFAULT_TIMEZONE,
                            extra_receipt: dict | None = None) -> dict:
    tz = ZoneInfo(timezone_name)
    start = datetime(day.year, day.month, day.day, tzinfo=tz).astimezone(timezone.utc)
    end = start + timedelta(days=1)
    receipt_rows = _json_lines(snapshot_dir(data_root) / f"{day.isoformat()}.jsonl")
    if extra_receipt is not None:
        receipt_rows.append(extra_receipt)
    receipts = []
    malformed_by_user: Counter[str] = Counter()
    for row in receipt_rows:
        stamp = _aware_ts(row.get("ts"))
        qa = row.get("qa") or {}
        if (row.get("kind") != "sweep" or not stamp or not start <= stamp <= end
                or not set(users).issubset(set(qa.get("users") or []))):
            continue
        sources = row.get("sources") or {}
        projected = {}
        for user in users:
            info = sources.get(user) or {}
            projected[user] = {"trace": bool(info.get("trace") and info.get("episode_ok")),
                               "cron": True, "delegate": True,
                               "earliest_trace_ts": info.get("earliest_trace_ts"),
                               "trace_malformed_lines": info.get("trace_malformed_lines", 0)}
            malformed_by_user[user] = max(malformed_by_user[user],
                int((qa.get("malformed") or {}).get(user, 0)),
                int(info.get("trace_malformed_lines") or 0))
        receipts.append((stamp, {"scanned": len(projected), "sources": projected,
                                  "errors": [] if qa.get("ok") else ["qa_collection_failed"]}))
    state, reasons = _completeness(receipts, start, end, DEFAULT_SWEEP_INTERVAL_SECS, tz)
    out = data_root / "observability" / "questions"
    with (out / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = _json_lines(out / f"{day.isoformat()}.jsonl", strict=True)
        qa_rows = {(row.get("user"), row.get("episode_id")): row for row in rows}
        episodes = _json_lines(episodes_dir(data_root) / f"{day.isoformat()}.jsonl")
        names = ("eligible", "joined", "exact", "nearest", "ambiguous", "missing", "unavailable",
                 "no_session", "evicted", "answer_available", "malformed")
        by_user = {user: dict.fromkeys(names, 0) for user in sorted(users)}
        for ep in episodes:
            user = ep.get("user")
            if user not in users or ep.get("kind") != "episode" or ep.get("origin") != "chat":
                continue
            counts = by_user[user]
            counts["eligible"] += 1
            qa = qa_rows.get((user, ep.get("id"))) or {}
            status = (qa.get("question") or {}).get("join", "unavailable")
            if status in ("exact", "nearest"):
                counts["joined"] += 1
            if status in counts:
                counts[status] += 1
            else:
                counts["unavailable"] += 1
            if (qa.get("answer") or {}).get("available"):
                counts["answer_available"] += 1
        for user, counts in by_user.items():
            counts["malformed"] = malformed_by_user[user]
        totals = {name: sum(counts[name] for counts in by_user.values()) for name in names}
        if totals["joined"] != totals["eligible"] or totals["malformed"]:
            if state == "полное":
                state = "частичное"
            reasons.append("question_coverage_incomplete")
        coverage = {"schema_version": 1, "day": day.isoformat(), "enabled": True,
                    "state": state, "reasons": reasons, "computed_at": _utc_iso(now),
                    "enabled_users": sorted(users), "by_user": by_user, "totals": totals,
                    "join_rate": totals["joined"] / totals["eligible"] if totals["eligible"] else None}
        _atomic_json(out / f"{day.isoformat()}.coverage.json", json.dumps(coverage, ensure_ascii=False, sort_keys=True))
    return coverage


# --- Rendering: channel sections within an explicit character budget ---

def _gates_line(digest: "Digest") -> str:
    reasons = (digest.counters or {}).get("gate_reasons") or {}
    detail = ", ".join(
        f"{name} {count}" for name, count in sorted(reasons.items()) if name != "literal"
    )
    return (
        f"**Ожидаемые гейты:** {digest.gate_count}"
        + (f" ({detail})" if detail else "")
        + " — не дефекты"
    )


CHANNEL_TITLES = {"chat": "Чат", "cron": "Cron", "jira": "Jira-разбор", "delegate": "Делегаты"}
SECTION_ORDER = ("chat", "cron", "jira", "delegate")


def _section_order_index(channel: str) -> int:
    """Unknown channels sort last instead of crashing `SECTION_ORDER.index`.

    render_sections must survive an odd digest (Task 8 delivers whatever it
    returns), and a channel outside the four known ones is exactly the kind
    of oddity that must degrade gracefully, not raise.
    """
    return SECTION_ORDER.index(channel) if channel in SECTION_ORDER else len(SECTION_ORDER)


def _hhmm(ts: object, tz: ZoneInfo) -> str:
    parsed = _parse_ts(ts)
    return parsed.astimezone(tz).strftime("%H:%M") if parsed else "??:??"


def _span(first: object, last: object, tz: ZoneInfo) -> str:
    """`HH:MM` or `HH:MM–HH:MM`, in the report's local zone.

    Compares the FORMATTED strings: a span of a few seconds is one minute to
    the reader, and `22:02–22:02` is noise.
    """
    start, end = _hhmm(first, tz), _hhmm(last, tz)
    return start if start == end else f"{start}–{end}"


def _code(text: object) -> str:
    """Wrap in a Markdown code span, neutralising the fences inside it.

    The most frequent real sample carries three backticks of its own
    (``MCP server `lalafo-db` failed during tool call `query`​``), and shell
    details carry more: unescaped, the span closes early and the rest of the
    message reaches Telegram as broken markup.
    """
    return "`" + str(text).replace("`", "ʼ") + "`"


def _section_title(group: Group) -> str:
    title = CHANNEL_TITLES.get(group.channel, group.channel)
    if group.channel_ref:
        title = f"{title} · {group.channel_ref}"
    return f"**{title}** · {group.user}"


def report_groups(groups: list[Group]) -> tuple[list[list[Group]], list[Group], list[list[Group]]]:
    attention: dict[tuple, list[Group]] = {}
    unknown = []
    minor: dict[tuple, list[Group]] = {}
    for group in groups:
        key = (group.channel, group.channel_ref, group.user)
        if group.kind in _FAILED_KINDS or group.kind == RESPONSE_DRIFT_KIND or group.outcome == "failed":
            attention.setdefault(key, []).append(group)
        elif group.outcome == "done":
            minor.setdefault(key, []).append(group)
        else:
            unknown.append(group)
    return (
        sorted(attention.values(), key=_weight, reverse=True),
        sorted(unknown, key=lambda g: -g.count),
        sorted(minor.values(), key=_weight, reverse=True),
    )


def _weight(groups: list[Group]) -> int:
    return sum(g.count for g in groups)


def _label(group: Group) -> str:
    if group.channel == "chat":
        return "Чат"
    title = {"cron": "Задача", "jira": "Роль Jira", "delegate": "Помощник"}.get(group.channel, "Канал")
    return f"{title} {_name(group.channel_ref or group.agent_alias)}".rstrip()


def _period(groups: list[Group], tz: ZoneInfo) -> str:
    return _span(min(g.first_ts for g in groups), max(g.last_ts for g in groups), tz)


def _status(groups: list[Group], tz: ZoneInfo) -> tuple[str, str]:
    group = groups[0]
    if group.channel != "cron":
        if any(g.outcome == "failed" and g.kind != "delegate_failure" for g in groups):
            return "🔴", "ход закончился без ответа"
        if any(g.kind == RESPONSE_DRIFT_KIND for g in groups):
            return "🟠", "агент сформировал неполный ответ"
        return "🟠", "помощник не выполнил задание"
    start = group.last_start
    stamp = f" ({start.astimezone(tz):%d.%m в %H:%M})" if start else ""
    if group.last_status == "error":
        return "🔴", "последний запуск завершился ошибкой" + stamp
    if group.last_status == "degraded":
        return "🔴", "последний запуск завершился с неполным результатом" + stamp
    if group.last_status == "ok" and start and all(
        (last := _parse_ts(g.last_ts)) is not None and start > last for g in groups
    ):
        return "🟢", "падала, сейчас работает"
    return "🟠", "текущее состояние неизвестно"


def _card(groups: list[Group], title: str, tz: ZoneInfo, verbose: bool) -> str:
    icon, status = _status(groups, tz)
    marker = "🆕 " if any(g.new for g in groups) else ""
    main = groups[0]
    count = _weight(groups)
    effect = _reason(main)
    if all(g.kind == "cron_failure" for g in groups):
        effect = "запуск завершился ошибкой" if count == 1 else f"запусков с ошибкой: {count}"
    elif all(g.kind == "cron_degraded" for g in groups):
        effect = f"запусков с неполным результатом: {count}"
    elif count > 1:
        effect += f" · всего сбоев: {count}"
    blocks = [
        f"### {icon} {marker}{title} — {status}",
        f"=={_period(groups, tz)}== · {effect}",
    ]
    if icon == "🟢":
        blocks.append(f"Последний запуск {main.last_start.astimezone(tz):%d.%m в %H:%M} завершён успешно.")
    blocks.append("<details><summary>Причины и действия</summary>")
    hints = []
    for group in groups[:3]:
        reason = _reason(group)
        if group.kind == RESPONSE_DRIFT_KIND:
            reason = "причина пропуска не установлена"
            if group.detail:
                reason += f" · пропущено: {message_value(group.detail)}"
        if len(groups) == 1 and reason.startswith("причина "):
            blocks.append(reason[0].upper() + reason[1:] + ".")
        elif len(groups) == 1:
            blocks.append(f"**Причина:** {reason}")
        else:
            blocks.append(f"**{_span(group.first_ts, group.last_ts, tz)}** · {group.count} · {reason}")
        if not verbose:
            continue
        if (group.error and group.error.strip() not in _NO_CAUSE and not group.policy_reason
                and group.kind != RESPONSE_DRIFT_KIND and "Command not allowed by security policy" not in group.error
                and not (group.detail and group.detail in group.error and group.subject == "shell")):
            blocks.append(f"```text\n{message_value(group.error, code=True)}\n```")
        hint = group.hint
        if group.kind == RESPONSE_DRIFT_KIND:
            hint = "Открыть ход и сверить ответ с результатом скилла."
        elif hint and "лимит провайдера" in hint and "превышен лимит" not in reason:
            hint = None
        if hint and hint not in hints:
            hints.append(hint)
    if len(groups) > 3:
        blocks.append(f"+{len(groups) - 3} ещё")
    if verbose and not hints and main.channel == "cron":
        hints.append("Проверить журнал запусков задачи." if icon != "🟢"
                     else "Если сбой повторится, проверить журнал запусков задачи.")
    if hints:
        blocks.append("**Что сделать**\n\n" + "\n".join(f"- {message_value(h)}" for h in hints))
    blocks.append("</details>")
    return "\n\n".join(blocks)


def _minor(groups: list[Group], tz: ZoneInfo, reasons: bool) -> str:
    text = f"**{_label(groups[0])}** · {_weight(groups)} · {_period(groups, tz)}"
    if groups[0].channel == "chat":
        text += " · агент сформировал ответ"
    if reasons:
        counts: Counter = Counter()
        for group in groups:
            counts[_reason(group)] += group.count
        text += "\n\n" + "\n".join(f"- {n} · {reason}" for reason, n in counts.most_common())
    return text


def render_sections(
    digest: Digest, *, budget: int, timezone_name: str = DEFAULT_TIMEZONE,
    http: str = "",
) -> tuple[list[str], int]:
    """Shorten whole blocks only. Every omitted group owes one count in +N."""
    tz = ZoneInfo(timezone_name)
    cards, unknown, minor = report_groups(digest.groups)
    owners: dict[str, set] = {}
    for groups in cards:
        owners.setdefault(_label(groups[0]), set()).add(groups[0].user)
    titles = []
    for groups in cards:
        title = _label(groups[0])
        if len(owners[title]) > 1:
            title += f" · {_name(groups[0].user)}"
        titles.append(title)

    def render(verbose: bool, reasons: bool, limit: int, jobs: int, problems: int):
        blocks = []
        dropped = 0
        for i, groups in enumerate(cards[:problems]):
            blocks.append(_card(groups, titles[i], tz, verbose))
            dropped += max(0, len(groups) - 3)
        rest = sum(len(groups) for groups in cards[problems:])
        if rest:
            blocks.append(f"+{rest} ещё")
            dropped += rest
        if unknown or http:
            blocks.append("### ❔ Исход неизвестен")
            for group in unknown[:limit]:
                repeats = f" · ×{group.count}" if group.count > 1 else ""
                blocks.append(f"**{_span(group.first_ts, group.last_ts, tz)}** · "
                              f"{_label(group)} · {_reason(group)}{repeats}")
            if len(unknown) > limit:
                blocks.append(f"+{len(unknown) - limit} ещё")
                dropped += len(unknown) - limit
            if http:
                blocks.append(http)
        if minor:
            count = sum(_weight(groups) for groups in minor)
            blocks.append(f"<details><summary>Мелкие сбои, работа завершена: {count}</summary>")
            blocks.extend(_minor(groups, tz, reasons) for groups in minor[:jobs])
            rest = sum(len(groups) for groups in minor[jobs:])
            if rest:
                blocks.append(f"+{rest} ещё")
                dropped += rest
            blocks.append("</details>")
        return "\n\n".join(blocks), dropped

    def levels():
        yield True, True, 5, len(minor), len(cards)
        yield False, True, 5, len(minor), len(cards)
        for limit in (5, 3, 1):
            yield False, False, limit, len(minor), len(cards)
        for jobs in range(len(minor) - 1, 0, -1):
            yield False, False, 1, jobs, len(cards)
        for problems in (5, 3, 1):
            if problems < len(cards):
                yield False, False, 1, 1, problems

    for level in levels():
        text, dropped = render(*level)
        if len(text) + 1 <= budget:
            return (["", *text.splitlines()] if text else []), dropped
    text, dropped = render(False, False, 0, 0, 0)
    return ["", *text.splitlines()], dropped


def _attachment_group_lines(group: Group, tz: ZoneInfo) -> list[str]:
    """Keep the full snapshot sample, including its diagnostic fields."""
    head = f"- {'🆕 ' if group.new else ''}**{group.kind} ×{group.count}** · {_span(group.first_ts, group.last_ts, tz)}"
    if group.subject:
        head += f" · {_code(group.subject)}"
    lines = [head]
    if group.error:
        lines.append("  " + _code(group.error))
    if group.detail:
        lines.append("  " + _code(group.detail))
    if group.location:
        lines.append(f"  {group.location}")
    if group.turn_id:
        lines.append(f"  turn_id: {group.turn_id}")
    if group.tool_call_id:
        lines.append(f"  tool_call_id: {group.tool_call_id}")
    if group.parent_tool:
        lines.append(f"  parent_tool: {group.parent_tool}")
    if group.policy_reason:
        lines.append(f"  policy_reason: {group.policy_reason}")
    if group.task_ids:
        lines.append(f"  task_ids: {', '.join(group.task_ids)}")
    if group.input_path:
        lines.append(f"  input_path: {group.input_path}")
    if group.hint:
        lines.append(f"  ↳ {group.hint}")
    return lines


def _counter_lines(counters: dict) -> list[str]:
    if not counters:
        return []
    lines = [
        "",
        "**Счётчики**",
        f"- записей без гейтов: {counters.get('non_gate_records', 0)}"
        f" · записей-гейтов: {counters.get('gate_records', 0)}"
        f" · уникальных вызовов с call ID: {counters.get('unique_calls_with_id', 0)}",
        f"- ожидание делегатов: {counters.get('waits', 0)}"
        f" · missing: {counters.get('missing', 0)}"
        f" · терминальные отказы: {counters.get('terminal', 0)}",
    ]
    denials = counters.get("policy_denials") or {}
    if denials:
        lines.append(
            "- отказы policy: " + " · ".join(f"{name} {count}" for name, count in denials.items())
        )
    status = counters.get("source_status") or {}
    if status:
        lines.append(
            "- источники: " + " · ".join(f"{name} {count}" for name, count in status.items())
            + f" · невалидных строк трейса {counters.get('trace_malformed_lines', 0)}"
        )
    return lines


def render_attachment(
    digest: Digest, date: str, *, timezone_name: str = DEFAULT_TIMEZONE
) -> str:
    """Complete Markdown digest, no caps — the file sent when render_sections
    had to drop something. Each group appears once, in full, by channel.
    This is the forensic
    artifact, and `turn_id` is the key for grepping `runtime-trace.jsonl`
    afterwards, so it prints here (spec §4.1) even though the budgeted
    message never has room for it. `Group.turn_id` is the earliest sample's
    turn (build_digest groups on an error signature, not on a single
    incident's turn, so groups spanning several turns still resolve to one
    representative id); absent, it prints nothing rather than "None".
    """
    tz = ZoneInfo(timezone_name)
    buckets: dict[tuple[str, str | None, str], list[Group]] = {}
    for group in digest.groups:
        buckets.setdefault((group.channel, group.channel_ref, group.user), []).append(group)

    lines = [f"# ZeroClaw — инциденты за {date}"]
    lines.extend(_counter_lines(digest.counters))
    for key in sorted(buckets, key=lambda k: _section_order_index(k[0])):
        members = buckets[key]
        lines.append("")
        lines.append(_section_title(members[0]))
        for group in members:
            lines.extend(_attachment_group_lines(group, tz))
    if digest.gate_count:
        lines.append("")
        lines.append(_gates_line(digest))
    if digest.test_groups:
        lines.extend(["", "## Тестовые воркспейсы", ""])
        for group in digest.test_groups:
            lines.extend(_attachment_group_lines(group, tz))
    return "\n".join(lines) + "\n"


# --- CLI: offline debugging and acceptance gate G6a (spec §3, §13) ---

DEFAULT_DATA_ROOT = "/zeroclaw-data"


def _group_as_dict(g: Group) -> dict:
    return {
        "channel": g.channel, "channel_ref": g.channel_ref, "user": g.user,
        "kind": g.kind, "subject": g.subject, "count": g.count,
        "first_ts": g.first_ts.isoformat(), "last_ts": g.last_ts.isoformat(),
        "error": g.error, "detail": g.detail, "location": g.location,
        "hint": g.hint, "gate": g.gate, "agent_alias": g.agent_alias,
        "turn_id": g.turn_id, "tool_call_id": g.tool_call_id,
        "task_ids": g.task_ids, "policy_reason": g.policy_reason,
        "input_path": g.input_path, "parent_tool": g.parent_tool,
        "new": g.new, "outcome": g.outcome,
    }


def _digest_as_dict(digest: Digest) -> dict:
    return {
        "state": digest.state,
        "reasons": digest.reasons,
        "total": digest.total,
        "gate_count": digest.gate_count,
        "by_channel": digest.by_channel,
        "counters": digest.counters,
        "groups": [_group_as_dict(g) for g in digest.groups],
        "test_groups": [_group_as_dict(g) for g in digest.test_groups],
    }


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Offline reader for the incident digest (spec §3, gate G6a)."
    )
    parser.add_argument("--date", required=True, help="local day to report on, YYYY-MM-DD")
    parser.add_argument(
        "--data-root", default=None,
        help=f"defaults to $ZEROCLAW_DATA_ROOT, else {DEFAULT_DATA_ROOT}",
    )
    parser.add_argument("--timezone", default=DEFAULT_TIMEZONE)
    parser.add_argument("--json", action="store_true", help="emit JSON instead of Markdown")
    parser.add_argument(
        "--sweep", action="store_true",
        help="capture new failures into the snapshot first (the only thing that writes)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: offline debugging and acceptance gate G6a (spec §3, §13).

    Read-only unless --sweep is passed: G6a runs this against production, so a
    plain invocation must never touch disk. Never lets an exception escape as a
    traceback — an unparseable --date or an unreadable data root becomes one
    line on stderr and a non-zero exit, and a day with no snapshot at all is a
    valid (zero-incident) answer, not a failure.
    """
    args = _parse_args(argv)
    try:
        day = datetime.strptime(args.date, "%Y-%m-%d").date()
        data_root = Path(
            args.data_root or os.environ.get("ZEROCLAW_DATA_ROOT", DEFAULT_DATA_ROOT)
        )
        tz = ZoneInfo(args.timezone)
        start_utc = datetime(day.year, day.month, day.day, tzinfo=tz).astimezone(timezone.utc)
        end_utc = start_utc + timedelta(days=1)

        if args.sweep:
            sweep(data_root, datetime.now(timezone.utc), timezone_name=args.timezone)

        digest = build_digest(data_root, start_utc, end_utc, timezone_name=args.timezone)

        if args.json:
            print(json.dumps(_digest_as_dict(digest), ensure_ascii=False, sort_keys=True))
        else:
            print(render_attachment(digest, args.date, timezone_name=args.timezone), end="")
    except Exception as exc:  # an operator running G6a sees one line, never a traceback
        print(f"zeroclaw_incidents: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
