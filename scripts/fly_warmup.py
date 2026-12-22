"""Warm up all per-user daemons on Fly without invoking the agent.

Hits the manager's `POST /warmup` endpoint on localhost so daemons spawn and
the scheduler discharges any overdue cron jobs (e.g. nightly retro) before a
user sends their first webhook. Without warmup the scheduler's catch-up runs
in parallel with the user's webhook turn — see
`docs/analysis/2026-05-21-deploy-cron-race-fix.md`.

Usage (from CI or local):

    cat scripts/fly_warmup.py | fly ssh console -a ai-forge-zeroclaw -C 'python3 -'

The script reads the bearer token from `/zeroclaw-data/manager/bearer_tokens.json`
and the webhook secret from `ZEROCLAW_WEBHOOK_SECRET`, both already present
inside the running container.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
from pathlib import Path
from urllib import error, request

_SAFE_ERROR_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def _extract_safe_error_code(body: bytes) -> str | None:
    try:
        data = json.loads(body)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    code = data.get("error_code")
    if not isinstance(code, str):
        return None
    if _SAFE_ERROR_CODE_RE.fullmatch(code) is None:
        return None
    return code


def _classify_failure(reason: object) -> str:
    try:
        text = str(reason).lower()
    except Exception:
        return "other"
    if "timeout" in text or "timed out" in text:
        return "timeout"
    if re.search(r"\b5\d\d\b", text):
        return "http_5xx"
    if re.search(r"\b4\d\d\b", text):
        return "http_4xx"
    if "health" in text:
        return "health_check"
    if "spawn" in text or "capacity" in text:
        return "spawn_error"
    return "other"


def main() -> int:
    tokens_path = Path("/zeroclaw-data/manager/bearer_tokens.json")
    if not tokens_path.exists():
        print("ERROR: bearer_tokens.json not found", flush=True)
        return 1
    tokens = json.loads(tokens_path.read_text(encoding="utf-8"))
    if not tokens:
        print("ERROR: no bearer tokens available", flush=True)
        return 1
    token = tokens[0]
    secret = os.environ.get("ZEROCLAW_WEBHOOK_SECRET", "")

    body = b"{}"  # Default exclude list (currently tg_99999) is applied server-side.
    req = request.Request(
        url="http://127.0.0.1:3000/warmup",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "X-Webhook-Secret": secret,
        },
    )

    try:
        with request.urlopen(req, timeout=180) as resp:
            data = json.loads(resp.read().decode())
    except error.HTTPError as exc:
        try:
            with contextlib.closing(exc):
                raw = exc.read(16384)
        except (OSError, ValueError):
            raw = b""
        code = _extract_safe_error_code(raw)
        suffix = f" (error_code={code})" if code is not None else ""
        print(f"HTTP {exc.code}{suffix}", flush=True)
        return 1
    except (error.URLError, TimeoutError, OSError, ValueError, TypeError) as exc:
        print(f"ERROR: {type(exc).__name__}", flush=True)
        return 1

    if not isinstance(data, dict):
        print("ERROR: invalid_response", flush=True)
        return 1
    warmed = data.get("warmed", [])
    failed = data.get("failed", {})
    skipped = data.get("skipped", [])
    elapsed_ms = data.get("elapsed_ms", 0)
    if not (
        isinstance(warmed, list)
        and isinstance(failed, dict)
        and isinstance(skipped, list)
        and isinstance(elapsed_ms, (int, float))
        and not isinstance(elapsed_ms, bool)
    ):
        print("ERROR: invalid_response", flush=True)
        return 1

    print(
        f"Warmup complete in {elapsed_ms} ms: "
        f"warmed={len(warmed)} failed={len(failed)} skipped={len(skipped)}",
        flush=True,
    )
    if failed:
        classes: dict[str, int] = {}
        for reason in failed.values():
            label = _classify_failure(reason)
            classes[label] = classes.get(label, 0) + 1
        rendered = ", ".join(
            f"{name}={classes[name]}" for name in sorted(classes)
        )
        print(f"  Failure classes: {rendered}", flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
