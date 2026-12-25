"""MCP DB Server — PostgreSQL access for ZeroClaw agent via MCP protocol."""

from __future__ import annotations

import functools
import json
import http.client
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import anyio
import psycopg2
from psycopg2 import errors as pg_errors

openvpn_log: object | None
try:
    import openvpn_log
except ModuleNotFoundError:
    try:
        from scripts import openvpn_log
    except ModuleNotFoundError:
        openvpn_log = None

DDL_BLOCKLIST_RE = re.compile(
    r"\b(DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|COPY|VACUUM|REINDEX|CLUSTER)\b",
    re.IGNORECASE,
)

LIMIT_RE = re.compile(r"\bLIMIT\s+\d+", re.IGNORECASE)


def _strip_sql_noise(sql: str) -> str:
    """Remove SQL comments and string literals for safe keyword matching."""
    # Remove block comments
    sql = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    # Remove line comments
    sql = re.sub(r"--[^\n]*", "", sql)
    # Remove single-quoted string literals (handles '' escapes)
    sql = re.sub(r"'(?:[^']|'')*'", "''", sql)
    # Remove dollar-quoted strings (PostgreSQL)
    sql = re.sub(r"\$\$.*?\$\$", "''", sql, flags=re.DOTALL)
    return sql


# The checks below read the text twice: stripped by the expressions above, and by one
# pass where whatever starts first swallows the rest. Either reading can refuse.
_PG_ESTRING = r"'(?:\\.|''|[^'\\])*'"
_PG_GAP = r"[ \t\f\v]*(?:--[^\n\r]*)?[\n\r](?:[ \t\n\r\f\v]|--[^\n\r]*[\n\r])*"
PG_LEXEME_RE = re.compile(
    rf"(?P<noise>--[^\n\r]*|[eE]{_PG_ESTRING}(?:{_PG_GAP}{_PG_ESTRING})*|'(?:''|[^'])*'"
    r"|\$(?P<tag>(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?)\$.*?\$(?P=tag)\$)"
    r"|(?P<block>/\*)"
    r'|"(?:""|[^"])*"'
    r"|(?P<open>[eE]?'|\"|\$(?:[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_\x80-\U0010ffff]*)?\$)"
    r"|[A-Za-z_\x80-\U0010ffff][A-Za-z0-9_$\x80-\U0010ffff]*",
    re.DOTALL,
)
CH_LEXEME_RE = re.compile(
    r"(?P<noise>(?:--|//|#[ !])[^\n]*|'(?:\\.|''|[^'\\])*'|\u2018[^\u2019]*\u2019"
    r"|\$(?P<tag>[A-Za-z0-9_]*)\$.*?\$(?P=tag)\$)"
    r"|(?P<block>/\*)"
    r'|"(?:\\.|""|[^"\\])*"|`(?:\\.|``|[^`\\])*`|\u201c[^\u201d]*\u201d'
    r"|(?P<open>['\"`\u2018\u201c]|\$[A-Za-z0-9_]*\$)"
    r"|[A-Za-z_][A-Za-z0-9_$]*",
    re.DOTALL,
)
_BLOCK_EDGE_RE = re.compile(r"/\*|\*/")


def _block_comment_end(sql: str, start: int) -> int | None:
    """End of a (nested) block comment, None when it never closes."""
    depth = 0
    for edge in _BLOCK_EDGE_RE.finditer(sql, start):
        depth += 1 if edge.group() == "/*" else -1
        if not depth:
            return edge.end()
    return None


def _lex_sql(sql: str, lexemes: re.Pattern[str] = PG_LEXEME_RE) -> str:
    """Replace comments and string literals with a space for keyword matching."""
    out: list[str] = []
    kept = at = 0
    while found := lexemes.search(sql, at):
        at = found.end()
        if found["open"]:
            break  # unterminated: the rest stays visible, fail closed and stay linear
        if found["block"]:
            end = _block_comment_end(sql, found.start())
            if end is None:
                break
            at = end
        elif not found["noise"]:
            continue  # identifiers stay, but nothing inside them opens a literal
        out += [sql[kept : found.start()], " "]
        kept = at
    return "".join(out) + sql[kept:]


# A DO body is code inside a literal, so its words are read raw.
DO_STATEMENT_RE = re.compile(r"(?:^|;)\s*DO\b", re.IGNORECASE)


def check_sql_safety(sql: str) -> None:
    """Raise ValueError if SQL contains blocked DDL keywords."""
    cleaned = _strip_sql_noise(sql)
    lexed = _lex_sql(sql)
    if DO_STATEMENT_RE.search(lexed):
        lexed = sql
    match = DDL_BLOCKLIST_RE.search(cleaned) or DDL_BLOCKLIST_RE.search(lexed)
    if match:
        raise ValueError(
            f"DDL statement blocked: '{match.group()}' is not allowed. "
            f"Only SELECT and DML (INSERT/UPDATE/DELETE) are permitted."
        )


SECRET_COLUMN_RE = re.compile(
    r"(?:\w+_)?(?:password|passwd|auth_key|api_key|private_key|secret|secret_code"
    r"|rectoken|token)(?:_hash|_value)?",
    re.IGNORECASE,
)
# Payment identifiers that support work searches by; they authorize nothing.
PAYMENT_ID_COLUMNS = frozenset({"payment_token", "purchase_token"})
SECRET_MASK = "[hidden: credential column]"


def secret_columns(columns: list[str]) -> list[int]:
    """Indexes of result columns named like prod credentials (aliases bypass it)."""
    names = [str(c).rsplit(".", 1)[-1].lower() for c in columns]
    return [
        i
        for i, name in enumerate(names)
        if name not in PAYMENT_ID_COLUMNS and SECRET_COLUMN_RE.fullmatch(name)
    ]


def refuse_secret_export(columns: list[str]) -> None:
    hidden = [columns[i] for i in secret_columns(columns)]
    if hidden:
        raise ValueError(
            f"Export refused: credential columns {', '.join(hidden)}. "
            "List the columns you need without them and run the export again."
        )


def apply_auto_limit(sql: str) -> str:
    """Add LIMIT 1000 to SELECT/WITH queries that lack an explicit LIMIT."""
    stripped = sql.strip().rstrip(";")
    upper = stripped.upper()
    if not (upper.startswith("SELECT") or upper.startswith("WITH")):
        return sql
    if LIMIT_RE.search(stripped):
        return sql
    return stripped + " LIMIT 1000"


DATABASES: dict[str, dict[str, str]] = {
    # Catalog (prod: separate host slave.catalog.db)
    "catalog_microservice": {"description": "Ads, categories, micromarkets"},
    "global_catalog_microservice": {"description": "Global catalog data"},
    # Users & auth
    "user_microservice": {"description": "Users, profiles, auth"},
    "business_profile_microservice": {"description": "Business profiles"},
    # Payments & monetization
    "payment_microservice": {"description": "Payments, subscriptions"},
    "wallet_microservice": {"description": "Wallet, balance"},
    "tax_microservice": {"description": "Tax calculations"},
    # Sales & CRM
    "crm_microservice": {"description": "CRM leads, deals"},
    "tds_microservice": {"description": "TDS traffic distribution"},
    "campaign_microservice": {"description": "Campaign management"},
    "promo_microservice": {"description": "Promo codes, promotions"},
    # Content & moderation
    "moderation_microservice": {"description": "Content moderation"},
    "fraud_microservice": {"description": "Fraud detection"},
    "upload_microservice": {"description": "File uploads"},
    # Messaging & notifications
    "sender_microservice": {"description": "Message/notification sender"},
    "trigger_microservice": {"description": "Event triggers, automations"},
    # Search & discovery
    "search_microservice": {"description": "Search engine"},
    "marketplace_microservice": {"description": "Marketplace operations"},
    "micromarket_microservice": {"description": "Micromarkets, geo zones"},
    "location_microservice": {"description": "Locations, addresses"},
    # Analytics & experiments
    "analytics_microservice": {"description": "Analytics tracking"},
    "user_csm_analytics_microservice": {"description": "User CSM analytics"},
    "experiment_microservice": {"description": "A/B experiments"},
    # SEO & content
    "seo_microservice": {"description": "SEO optimization"},
    "page_microservice": {"description": "Static pages"},
    "translations_microservice": {"description": "Translations, i18n"},
    "social_feed_microservice": {"description": "Social feed"},
    "branding_microservice": {"description": "Brand profiles"},
    # Infrastructure
    "app_versioning_microservice": {"description": "App version management"},
}

# Databases that live on a separate prod host (slave.catalog.db)
PROD_CATALOG_HOST_DBS = {
    "catalog_microservice",
    "global_catalog_microservice",
    "bot_microservice",
    "catalog_microservice_history",
    "analytics",
}


def resolve_connection_params(env: str, db: str) -> dict:
    """Build psycopg2 connection params for the given environment and database."""
    if env not in ("stage", "prod"):
        raise ValueError(f"Invalid environment: '{env}'. Must be 'stage' or 'prod'.")
    if db not in DATABASES:
        raise ValueError(
            f"Unknown database: '{db}'. Available: {', '.join(sorted(DATABASES.keys()))}"
        )

    if env == "stage":
        return {
            "host": os.environ.get("PG_STAGE_HOST", "stage.postgres.kube-two.yallasvc.net"),
            "port": int(os.environ.get("PG_STAGE_PORT", "6432")),
            "user": os.environ.get("PG_STAGE_USER", "postgres"),
            "password": os.environ.get("PG_STAGE_PASSWORD", ""),
            "dbname": db,
            "sslmode": "disable",
        }

    # prod
    if db in PROD_CATALOG_HOST_DBS:
        host = os.environ.get("PG_PROD_CATALOG_HOST", "slave.catalog.db.yallasvc.net")
    else:
        host = os.environ.get("PG_PROD_HOST", "slave.db.yallasvc.net")

    return {
        "host": host,
        "port": int(os.environ.get("PG_PROD_PORT", "5432")),
        "user": os.environ.get("PG_PROD_USER", ""),
        "password": os.environ.get("PG_PROD_PASSWORD", ""),
        "dbname": db,
        "sslmode": "require",
    }


MAX_RESULT_CHARS = 50_000
STATEMENT_TIMEOUT_MS = 30_000
CH_QUERY_TIMEOUT_SECS = 30
ALLOWED_PATH_ROOT = "/zeroclaw-data/workspaces/"
ALLOWED_PATH_SEGMENT = "/workspace/state/sql/"

_RETRYABLE_PG_PATTERNS = (
    "timeout expired",
    "could not connect",
    "connection refused",
    "server closed the connection",
    "server closed the connection unexpectedly",
    "the database system is starting up",
    "no route to host",
    "network is unreachable",
    # a pooled socket the server (or the VPN) dropped since last use
    "connection already closed",
    "ssl connection has been closed unexpectedly",
    "ssl syscall error",
    "eof detected",
    "broken pipe",
    "consuming input failed",
    "terminating connection",
)
RETRY_MAX_ATTEMPTS = 3
RETRY_BACKOFFS_SECS = (0.5, 1.5)
_NON_RETRYABLE_SQLSTATES = frozenset({"57014"})
_DML_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b",
    re.IGNORECASE,
)

PG_HOST_ROUTE_TARGETS = {
    "slave.db.yallasvc.net": "46.4.211.98",
    "slave.catalog.db.yallasvc.net": "195.201.82.13",
}
VPN_ROUTE_WAIT_SECS = int(os.environ.get("MCP_DB_VPN_ROUTE_WAIT_SECS", "25"))
VPN_ROUTE_POLL_SECS = float(os.environ.get("MCP_DB_VPN_ROUTE_POLL_SECS", "1"))


def _is_transient_pg_error(exc: BaseException) -> bool:
    """Return True for PG failures that are safe to retry for read-only SQL."""
    sqlstate = getattr(exc, "pgcode", None)
    if sqlstate in _NON_RETRYABLE_SQLSTATES:
        return False
    if isinstance(exc, pg_errors.QueryCanceled):
        return False
    msg = str(exc).lower()
    return any(pattern in msg for pattern in _RETRYABLE_PG_PATTERNS)


def _sql_is_retry_safe(sql: str) -> bool:
    """True iff SQL is a pure SELECT/WITH read query without nested DML."""
    cleaned = _strip_sql_noise(sql).strip().lstrip("(").lstrip()
    first_word = cleaned.split()[0].upper() if cleaned else ""
    if first_word not in ("SELECT", "WITH"):
        return False
    lexed = _lex_sql(sql)
    if DO_STATEMENT_RE.search(lexed):
        return False
    return _DML_RE.search(cleaned) is None and _DML_RE.search(lexed) is None


def _route_uses_tun0(ip: str) -> bool:
    """Check whether Linux routes an IP through tun0; skip where unavailable."""
    if sys.platform == "darwin" or shutil.which("ip") is None:
        return True
    try:
        proc = subprocess.run(
            ["ip", "route", "get", ip],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
    except FileNotFoundError:
        return True
    except subprocess.SubprocessError:
        return False
    except Exception:
        return False
    return proc.returncode == 0 and " dev tun0 " in f" {proc.stdout} "


def _wait_for_vpn_route(host: str) -> None:
    """Wait until a known prod host route goes through tun0."""
    ip = PG_HOST_ROUTE_TARGETS.get(host)
    if not ip:
        return
    deadline = time.monotonic() + VPN_ROUTE_WAIT_SECS
    while time.monotonic() < deadline:
        if _route_uses_tun0(ip):
            return
        time.sleep(VPN_ROUTE_POLL_SECS)
    raise RuntimeError(f"vpn_unavailable: route to {host} ({ip}) is not via tun0")


# ---------------------------------------------------------------------------
# PG connection reuse
# ---------------------------------------------------------------------------
# A trivial `SELECT 1` cost ~2.5-6s end to end while the query itself took
# 0.24s: every call paid a fresh TCP+TLS+auth handshake to the prod replica
# across the VPN (measured on Fly 2026-08-25). Reads are pooled per
# (host, db, user) so a skill doing N queries pays one handshake, not N.
# Writes (DML) keep the old open-and-hand-over path untouched.
PG_POOL_IDLE_SECS = 60
PG_POOL_MAX_PER_KEY = 2
_PG_POOL: dict[tuple, list] = {}
_PG_POOL_LOCK = threading.Lock()

# Without these a half-dead VPN tunnel leaves a socket that never errors and
# never answers -- the observed "MCP hangs and every DB tool times out". A dead
# peer is now detected in ~60s (idle 30 + 3x10).
#
# NO tcp_user_timeout here: measured against the prod replica over the VPN on
# 2026-08-25 it breaks healthy connects, because a retransmit during the
# handshake already exceeds the budget -- 15000ms failed 3 of 6 connects,
# 60000ms 1 of 6, and without it 6 of 6 succeeded (keepalives alone: 6 of 6).
PG_KEEPALIVE_KWARGS = {
    "keepalives": 1,
    "keepalives_idle": 30,
    "keepalives_interval": 10,
    "keepalives_count": 3,
}


def _pool_key(connect_kwargs: dict) -> tuple:
    return tuple(sorted(
        (k, v) for k, v in connect_kwargs.items() if k != "password"
    ))


def _pg_close_quietly(conn) -> None:
    try:
        conn.close()
    except Exception:
        pass


def _pg_acquire(connect_kwargs: dict):
    """Take a live pooled connection, or open one. Returns (conn, pooled).

    Nothing is ever closed while the lock is held: `close()` on a half-dead
    socket blocks until TCP gives up, and doing that under the shared lock
    wedges every other request in the process -- the whole MCP server went
    unresponsive that way on 2026-08-25 (`mcp:000` on a plain GET).
    """
    key = _pool_key(connect_kwargs)
    now = time.monotonic()
    reuse = None
    discard = []
    with _PG_POOL_LOCK:
        bucket = _PG_POOL.setdefault(key, [])
        while bucket:
            conn, last_used = bucket.pop()
            if conn.closed or now - last_used > PG_POOL_IDLE_SECS:
                discard.append(conn)
                continue
            reuse = conn
            break
    for conn in discard:
        _pg_close_quietly(conn)
    if reuse is not None:
        return reuse, True
    conn = psycopg2.connect(**connect_kwargs, **PG_KEEPALIVE_KWARGS,
                            connect_timeout=10)
    return conn, False


def _pg_drop_key(connect_kwargs: dict) -> None:
    """Close every pooled connection for this key.

    Called when a pooled socket turns out to be dead: the siblings idled in the
    same pool over the same network, so they are equally suspect. Without this,
    a replica restart left `PG_POOL_MAX_PER_KEY` dead sockets and the single
    free retry only covered the first one -- the query then failed (two
    timeouts in five prod runs, 2026-08-25).
    """
    key = _pool_key(connect_kwargs)
    with _PG_POOL_LOCK:
        bucket = _PG_POOL.pop(key, [])
    for conn, _ in bucket:
        _pg_close_quietly(conn)


def _pg_release(connect_kwargs: dict, conn) -> None:
    """Return a read connection to the pool, ending its transaction first."""
    try:
        conn.rollback()          # never leave it idle-in-transaction
    except Exception:
        _pg_close_quietly(conn)
        return
    key = _pool_key(connect_kwargs)
    with _PG_POOL_LOCK:
        bucket = _PG_POOL.setdefault(key, [])
        overflow = len(bucket) >= PG_POOL_MAX_PER_KEY
        if not overflow:
            bucket.append((conn, time.monotonic()))
    if overflow:                      # close outside the lock, see _pg_acquire
        _pg_close_quietly(conn)


def _execute_pg_with_retry(
    connect_kwargs: dict,
    sql: str,
    statement_timeout_ms: int,
) -> tuple[str, object, object]:
    """Run PG SQL, retrying transient connect/execute failures for reads only."""
    retry_safe = _sql_is_retry_safe(sql)
    last_exc: BaseException | None = None
    host = connect_kwargs.get("host")
    # A pooled connection the server closed in the meantime costs one free
    # retry: that failure is not evidence the database is unhealthy.
    pooled_grace = 1
    attempt = 0
    while attempt < RETRY_MAX_ATTEMPTS:
        conn = None
        is_dml = False
        pooled = False
        failed = False
        try:
            if host:
                _wait_for_vpn_route(host)
            if retry_safe:
                conn, pooled = _pg_acquire(connect_kwargs)
            else:
                conn = psycopg2.connect(**connect_kwargs,
                                        **PG_KEEPALIVE_KWARGS,
                                        connect_timeout=10)
            with conn.cursor() as cur:
                cur.execute(f"SET statement_timeout = {statement_timeout_ms}")
                cur.execute(sql)
                if cur.description is None:
                    is_dml = True
                    return ("dml", cur.rowcount, conn)
                columns = [desc[0] for desc in cur.description]
                rows = cur.fetchall()
                return ("rows", columns, rows)
        except psycopg2.Error as exc:
            last_exc = exc
            failed = True
            if pooled:
                _pg_drop_key(connect_kwargs)
            if pooled and pooled_grace:
                # A socket that was idle in the pool can die in ways a fresh
                # connect never shows (SSL EOF, broken pipe). That failure says
                # nothing about the database, so it is retried unconditionally
                # and without spending an attempt -- pooling only ever applies
                # to retry-safe reads.
                pooled_grace -= 1
                continue
            if (
                not retry_safe
                or not _is_transient_pg_error(exc)
                or attempt == RETRY_MAX_ATTEMPTS - 1
            ):
                raise
            print(
                f"[retry] pg execute attempt {attempt + 1} failed: {exc}",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(RETRY_BACKOFFS_SECS[attempt])
            attempt += 1
        else:
            attempt += 1
        finally:
            if conn is not None and not is_dml:
                # A connection that just failed goes in the bin, never back in
                # the pool -- otherwise the same dead socket is handed out again
                # and the free retry is burned on it.
                if retry_safe and not failed and not conn.closed:
                    _pg_release(connect_kwargs, conn)
                else:
                    _pg_close_quietly(conn)
    raise last_exc or RuntimeError("unreachable pg retry state")


_RETRYABLE_CH_EXC = (
    urllib.error.URLError,
    http.client.RemoteDisconnected,
)


def _ch_post_with_retry(req: urllib.request.Request, timeout: int) -> bytes:
    """POST ClickHouse query with retry for full-buffer idempotent reads."""
    last_exc: BaseException | None = None
    for attempt in range(RETRY_MAX_ATTEMPTS):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except urllib.error.HTTPError:
            raise
        except _RETRYABLE_CH_EXC as exc:
            last_exc = exc
            if attempt == RETRY_MAX_ATTEMPTS - 1:
                raise
            print(
                f"[retry] ch attempt {attempt + 1} failed: {exc}",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(RETRY_BACKOFFS_SECS[attempt])
    raise last_exc or RuntimeError("unreachable ch retry state")


def _ch_post_with_retry_initial(req: urllib.request.Request, timeout: int):
    """Open a ClickHouse stream with retry before the first byte only."""
    last_exc: BaseException | None = None
    for attempt in range(RETRY_MAX_ATTEMPTS):
        try:
            return urllib.request.urlopen(req, timeout=timeout)
        except urllib.error.HTTPError:
            raise
        except _RETRYABLE_CH_EXC as exc:
            last_exc = exc
            if attempt == RETRY_MAX_ATTEMPTS - 1:
                raise
            print(
                f"[retry] ch stream initial attempt {attempt + 1} failed: {exc}",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(RETRY_BACKOFFS_SECS[attempt])
    raise last_exc or RuntimeError("unreachable ch stream retry state")


def _count_openvpn_resets(log_path: str, window_secs: int = 300) -> int:
    if openvpn_log is not None:
        try:
            return openvpn_log.count_recent_resets(log_path, window_secs=window_secs)
        except OSError:
            return 0
    try:
        with open(log_path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 256_000))
            tail = f.read().decode("utf-8", errors="replace")
    except OSError:
        return 0
    return tail.count("SIGUSR1[soft,connection-reset]")


def validate_file_path(path: str) -> str:
    """Validate that a file path is absolute and under a per-workspace SQL directory."""
    if not os.path.isabs(path):
        raise ValueError(f"Path must be absolute, got: '{path}'")
    real = os.path.realpath(path)
    if not real.startswith(ALLOWED_PATH_ROOT):
        raise ValueError(
            f"Path '{path}' resolves to '{real}' which is outside "
            f"the allowed root '{ALLOWED_PATH_ROOT}'"
        )
    if ALLOWED_PATH_SEGMENT not in real or not real.endswith(".sql"):
        raise ValueError(
            "SQL file path must live under '<workspace>/state/sql/' and end with '.sql'"
        )
    return real


def truncate_result(data: str, max_chars: int = MAX_RESULT_CHARS) -> tuple[str, bool]:
    """Truncate result string if it exceeds max_chars. Returns (data, was_truncated)."""
    if len(data) <= max_chars:
        return data, False
    warning = f"\n\n[WARNING: Result truncated from {len(data)} to {max_chars} characters]"
    return data[:max_chars] + warning, True


def execute_query(env: str, db: str, sql: str) -> dict:
    """Execute SQL query and return structured result."""
    check_sql_safety(sql)
    sql = apply_auto_limit(sql)
    check_sql_safety(sql)  # the text the server gets
    params = resolve_connection_params(env, db)

    kind, payload_a, payload_b = _execute_pg_with_retry(
        params, sql, STATEMENT_TIMEOUT_MS
    )
    if kind == "dml":
        row_count = payload_a
        conn = payload_b
        try:
            conn.commit()
        finally:
            conn.close()
        return {
            "columns": [],
            "rows": [],
            "row_count": row_count,
            "message": f"{row_count} row(s) affected",
        }

    columns = payload_a
    rows = payload_b
    hidden = secret_columns(columns) if env == "prod" else []
    safe_rows = []
    for row in rows:
        safe_rows.append([
            str(v) if v is not None and not isinstance(v, (int, float, bool, str)) else v
            for v in row
        ])
        for i in hidden:
            if safe_rows[-1][i] not in (None, ""):
                safe_rows[-1][i] = SECRET_MASK
    return {
        "columns": columns,
        "rows": safe_rows,
        "row_count": len(safe_rows),
    }


# ---------------------------------------------------------------------------
# ClickHouse
# ---------------------------------------------------------------------------

CH_DML_BLOCKLIST_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|"
    r"OPTIMIZE|SYSTEM(?!\s*\.)|ATTACH|DETACH)\b",
    re.IGNORECASE,
)

CH_FORMAT_RE = re.compile(r"\bFORMAT\s+(?!ASC\b|DESC\b)\w+", re.IGNORECASE)
CH_NOISE_RE = re.compile(
    r"'(?:\\.|''|[^'\\])*'|\"[^\"]*\"|`[^`]*`|(?:--|#)[^\n]*|/\*.*?\*/",
    re.DOTALL,
)
# The two lookbehinds keep the search linear: it runs under the GIL for every user.
CH_TAIL_RE = re.compile(
    r"(?<![\s;])(?:[\s;]*\bFORMAT\s+(?!ASC\b|DESC\b)\w+)?"
    r"(?:[\s;]*\bSETTINGS\s+\w+\s*=[^()]*(?<![\s;]))?[\s;]*$",
    re.IGNORECASE,
)


def _ch_mask_noise(sql: str) -> str:
    """Same-length copy with comments blanked and quoted text neutralised."""

    def blank(match: re.Match[str]) -> str:
        text = match.group()
        if text[0] in "-/#":
            return " " * len(text)
        return text[0] + "x" * (len(text) - 2) + text[0]

    return CH_NOISE_RE.sub(blank, sql)


def _ch_without_semicolons(text: str, masked: str) -> str:
    """Drop statement ends: whatever is appended after them is a second statement."""
    return "".join(c for c, m in zip(text, masked) if m != ";")


CH_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")


CH_READ_STATEMENTS = frozenset(
    {"SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "EXISTS", "FROM"}
)
CH_FIRST_WORD_RE = re.compile(r"[\s(]*([A-Za-z_]*)")
# Statements joined this way all run, whatever the first word is. ClickHouse also
# reads zero-width characters as spaces, hence \W and not \s.
CH_PARALLEL_RE = re.compile(r"\bPARALLEL\W+WITH\b", re.IGNORECASE)


def _refuse_ch_statement(word: str) -> None:
    raise ValueError(
        f"Statement blocked for ClickHouse: '{word}'. "
        f"Only SELECT queries are allowed (read-only prod access)."
    )


def check_ch_sql_safety(sql: str) -> None:
    """Raise ValueError if ClickHouse SQL contains blocked statements."""
    lexed = _lex_sql(sql, CH_LEXEME_RE)
    first_word = CH_FIRST_WORD_RE.match(lexed)[1].upper()
    if first_word not in CH_READ_STATEMENTS:
        _refuse_ch_statement(first_word)
    if CH_PARALLEL_RE.search(lexed):
        _refuse_ch_statement("PARALLEL WITH")
    for cleaned in (_strip_sql_noise(sql), lexed):
        words = cleaned.split()
        if words and words[0].upper() in ("SHOW", "DESCRIBE", "DESC", "EXPLAIN"):
            continue
        match = CH_DML_BLOCKLIST_RE.search(cleaned)
        if match:
            _refuse_ch_statement(match.group())


CH_NO_CREDENTIALS_MSG = (
    "ClickHouse credentials are not configured (CH_USER/CH_PASSWORD are empty). "
    "Every ClickHouse tool will fail the same way: stop retrying and tell the user "
    "that the operator must run `make fly-ch-creds`."
)
CH_AUTH_REJECTED_MSG = (
    "ClickHouse rejected the credentials (Code: 516 AUTHENTICATION_FAILED): the "
    "account was rotated or the Fly secrets CH_USER/CH_PASSWORD are stale. Every "
    "ClickHouse tool will fail the same way: stop retrying and tell the user that "
    "the operator must run `make fly-ch-creds`."
)
CH_NO_GRANT_HINT = (
    "Code 497 means this account has no grant on the object, not that the data is "
    "missing. Do not retry the same object."
)
CH_NARROW_SAMPLE_HINT = (
    "Do not resend the same query: narrow the sample first. Filter by the event "
    "creation date column (for example the last 5 days) or by specific ids. pg_* "
    "databases are live PostgreSQL proxies, not ClickHouse copies: put a created_at "
    "or id filter inside a subquery of every pg_* table before any JOIN. Widen the "
    "window step by step only after the narrow query succeeded."
)
CH_HEAVY_QUERY_CODES = ("Code: 158", "Code: 159", "Code: 160", "Code: 241", "Code: 307")


def _ch_timeout_message(timeout_secs: int) -> str:
    return (
        f"ClickHouse did not answer within {timeout_secs}s, the query is too wide. "
        f"{CH_NARROW_SAMPLE_HINT}"
    )


CH_EVENTS_LIBRARY_RE = re.compile(r"\bevents_library\b", re.IGNORECASE)


def _ch_connection_params(sql: str = "") -> dict[str, str]:
    user = os.environ.get("CH_USER", "").strip()
    password = os.environ.get("CH_PASSWORD", "")
    if not user or not password:
        raise ValueError(CH_NO_CREDENTIALS_MSG)
    host = os.environ.get("CH_HOST", "ch-prod.yallasvc.net")
    if CH_EVENTS_LIBRARY_RE.search(sql):
        host = os.environ.get("CH_EVENTS_LIBRARY_HOST", "ch-prod-s1-r1.yallasvc.net")
    return {
        "host": host,
        "port": os.environ.get("CH_PORT", "8123"),
        "user": user,
        "password": password,
    }


def _ch_request(
    sql: str, db: str | None, params: dict[str, str]
) -> urllib.request.Request:
    # Used only when the server finds no FORMAT clause: masking still gets the names.
    query = {"default_format": "TSVWithNames"}
    if db:
        query["database"] = db
    url = f"http://{params['host']}:{params['port']}/?{urllib.parse.urlencode(query)}"
    return urllib.request.Request(
        url,
        data=sql.encode("utf-8"),
        method="POST",
        headers={
            "X-ClickHouse-User": params["user"],
            "X-ClickHouse-Key": params["password"],
        },
    )


def _ch_error_message(code: int, body: str) -> str:
    if "Code: 516" in body:
        return f"{CH_AUTH_REJECTED_MSG}\n{body}"
    if "Code: 497" in body:
        return f"ClickHouse error (HTTP {code}): {body}\n{CH_NO_GRANT_HINT}"
    if any(marker in body for marker in CH_HEAVY_QUERY_CODES):
        return f"ClickHouse error (HTTP {code}): {body}\n{CH_NARROW_SAMPLE_HINT}"
    return f"ClickHouse error (HTTP {code}): {body}"


def _ch_health_state() -> str:
    try:
        params = _ch_connection_params()
    except ValueError:
        return "no_credentials"
    try:
        req = _ch_request("SELECT 1", None, params)
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        return "auth_failed" if "Code: 516" in body else "unreachable"
    except Exception:
        return "unreachable"
    return "reachable"


def _validate_ch_identifier(name: str) -> str:
    """Validate ClickHouse identifier (database/table name)."""
    if not CH_IDENTIFIER_RE.match(name):
        raise ValueError(
            f"Invalid identifier: '{name}'. "
            f"Only letters, digits, and underscores are allowed."
        )
    return name


CH_NAMED_TSV_RE = re.compile(
    r"\bFORMAT\s+(?:TSV|TabSeparated)WithNames\b", re.IGNORECASE
)
CH_STAR_RE = re.compile(r"(?:\bSELECT\s+(?:DISTINCT\s+)?|,\s*|\.)\*", re.IGNORECASE)
# Every FORMAT in the raw text names another format unless what follows cannot start a
# name: comments, quoting and invisible blanks cannot hide the word itself.
CH_OTHER_FORMAT_RE = re.compile(
    r"\bFORMAT\b(?!\s*(?:[=!<>,.();:%+?'|\]}]|-(?!-)|/(?!\*)|\*(?!/)|$)"
    r"|\s+(?:TSVWithNames|TabSeparatedWithNames|ASC|DESC)\b)",
    re.IGNORECASE,
)


def check_ch_format(sql: str) -> None:
    """Credential masking reads the TSV header, so other formats must not need it."""
    cleaned = _strip_sql_noise(sql)
    if not CH_OTHER_FORMAT_RE.search(sql) and (
        not CH_FORMAT_RE.search(sql) or CH_NAMED_TSV_RE.search(cleaned)
    ):
        return
    # Raw text too: a quoted "--" or "/*" must not hide the names after it.
    both = f"{sql}\n{cleaned}"
    if CH_STAR_RE.search(both) or secret_columns(re.findall(r"\w+", both)):
        raise ValueError(
            "This FORMAT is not allowed with '*' or credential columns: remove the "
            "FORMAT clause (TSVWithNames is added automatically) and run it again."
        )


def mask_ch_tsv(text: str) -> str:
    lines = text.split("\n")
    # output_format_tsv_crlf_end_of_line leaves "\r" on the last name.
    hidden = secret_columns([name.rstrip("\r") for name in lines[0].split("\t")])
    if not hidden:
        return text
    for n, line in enumerate(lines[1:], start=1):
        cells = line.split("\t")
        for i in hidden:
            if i < len(cells) and cells[i] not in ("", "\\N"):
                cells[i] = SECRET_MASK
        lines[n] = "\t".join(cells)
    return "\n".join(lines)


def execute_ch_query(sql: str, db: str | None = None) -> str:
    """Execute ClickHouse query via HTTP API. Returns raw text response."""
    check_ch_sql_safety(sql)
    check_ch_format(sql)

    stripped = sql.strip().rstrip(";")

    # Auto-limit SELECT queries
    upper = stripped.upper()
    masked = _ch_mask_noise(stripped)
    tail = CH_TAIL_RE.search(masked).start()
    has_format = CH_FORMAT_RE.search(masked[tail:])
    rest = _ch_without_semicolons(stripped[tail:], masked[tail:])
    # Checked before LIMIT is appended: behind it a column named "format" reads as
    # a FORMAT clause.
    check_ch_format(stripped[:tail] + rest)
    if (upper.startswith("SELECT") or upper.startswith("WITH")) and not LIMIT_RE.search(
        masked
    ):
        # ClickHouse rejects LIMIT after FORMAT or SETTINGS.
        rest = " LIMIT 1000" + rest
    stripped = stripped[:tail] + rest

    # Auto-add FORMAT TSVWithNames
    if not has_format:
        stripped += "\nFORMAT TSVWithNames"

    # Checked again as sent: the edits above can move where a literal ends.
    check_ch_sql_safety(stripped)
    req = _ch_request(stripped, db, _ch_connection_params(stripped))
    try:
        body = _ch_post_with_retry(req, timeout=CH_QUERY_TIMEOUT_SECS)
        return mask_ch_tsv(body.decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise ValueError(_ch_error_message(e.code, body)) from None
    except TimeoutError:
        raise ValueError(_ch_timeout_message(CH_QUERY_TIMEOUT_SECS)) from None


# ---------------------------------------------------------------------------
# Export validators
# ---------------------------------------------------------------------------

EXPORT_FORMATS = frozenset({"csv", "json", "xlsx"})
OUT_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")

MAX_EXPORT_ROWS = 500_000
MAX_EXPORT_TIMEOUT_SECS = 300


def validate_out_name(name: str) -> str:
    """Validate human-readable base name for exported file."""
    if not isinstance(name, str) or not OUT_NAME_RE.match(name):
        raise ValueError(
            f"Invalid out_name: must match [A-Za-z0-9_-]{{1,64}}, got {name!r}"
        )
    return name


def validate_export_format(fmt: str) -> str:
    """Validate export format and normalize to lowercase."""
    if not isinstance(fmt, str):
        raise ValueError(f"Invalid format: must be str, got {type(fmt).__name__}")
    normalized = fmt.strip().lower()
    if normalized not in EXPORT_FORMATS:
        raise ValueError(
            f"Invalid format {fmt!r}: must be one of {sorted(EXPORT_FORMATS)}"
        )
    return normalized


def validate_export_bounds(max_rows: int, timeout_secs: int) -> tuple[int, int]:
    """Validate row/timeout bounds for export."""
    if not isinstance(max_rows, int) or max_rows <= 0 or max_rows > MAX_EXPORT_ROWS:
        raise ValueError(
            f"Invalid max_rows={max_rows}: must be 1..{MAX_EXPORT_ROWS}"
        )
    if (
        not isinstance(timeout_secs, int)
        or timeout_secs <= 0
        or timeout_secs > MAX_EXPORT_TIMEOUT_SECS
    ):
        raise ValueError(
            f"Invalid timeout_secs={timeout_secs}: must be 1..{MAX_EXPORT_TIMEOUT_SECS}"
        )
    return max_rows, timeout_secs


def resolve_upload_path(user_workspace: str, out_name: str, fmt: str) -> str:
    """Build absolute path under <user_workspace>/uploads/ with uuid prefix.

    Validates that the result stays under ALLOWED_PATH_ROOT (per-user workspace).
    Returns the absolute path.
    """
    import uuid as _uuid

    real_workspace = os.path.realpath(user_workspace)
    if not real_workspace.startswith(ALLOWED_PATH_ROOT):
        raise ValueError(
            f"Workspace path {user_workspace!r} resolves to {real_workspace!r} "
            f"outside allowed root {ALLOWED_PATH_ROOT!r}"
        )
    uploads_dir = os.path.join(real_workspace, "uploads")
    os.makedirs(uploads_dir, exist_ok=True)
    name = validate_out_name(out_name)
    extension = validate_export_format(fmt)
    short = _uuid.uuid4().hex[:12]
    return os.path.join(uploads_dir, f"{short}-{name}.{extension}")


# ---------------------------------------------------------------------------
# Format writers
# ---------------------------------------------------------------------------

import csv as _csv  # noqa: E402
from typing import Iterator  # noqa: E402

CSV_PREVIEW_VALUE_MAX = 200


def _coerce_csv_value(v: object) -> str:
    if v is None:
        return ""
    return str(v)


def write_csv_stream(
    out_path: str,
    columns: list[str],
    row_source: Iterator[tuple],
    max_rows: int,
) -> tuple[int, bool]:
    """Stream rows to a CSV file. Returns (rows_written, truncated)."""
    written = 0
    truncated = False
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = _csv.writer(fh, quoting=_csv.QUOTE_MINIMAL)
        writer.writerow(columns)
        for row in row_source:
            if written >= max_rows:
                truncated = True
                break
            writer.writerow([_coerce_csv_value(v) for v in row])
            written += 1
    return written, truncated


def read_csv_preview(path: str, limit: int = 5) -> list[dict]:
    """Read first `limit` data rows from CSV as list of dicts."""
    with open(path, newline="", encoding="utf-8") as fh:
        reader = _csv.DictReader(fh)
        out: list[dict] = []
        for row in reader:
            if len(out) >= limit:
                break
            trimmed = {
                k: (v[:CSV_PREVIEW_VALUE_MAX] if isinstance(v, str) else v)
                for k, v in row.items()
            }
            out.append(trimmed)
        return out


# ---------------------------------------------------------------------------
# execute_query_to_file (PostgreSQL)
# ---------------------------------------------------------------------------

SELECT_ONLY_RE = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)


def _check_select_only(sql: str) -> None:
    cleaned = _strip_sql_noise(sql).strip()
    if not SELECT_ONLY_RE.match(cleaned):
        raise ValueError(
            "query_to_file accepts only SELECT/WITH queries. "
            "For DML use query_file."
        )


def _open_pg_connection(params: dict, timeout_secs: int):
    """Open a PG connection with retry on initial transient connect failures."""
    _ = timeout_secs
    host = params.get("host")
    last_exc: BaseException | None = None
    for attempt in range(RETRY_MAX_ATTEMPTS):
        try:
            if host:
                _wait_for_vpn_route(host)
            return psycopg2.connect(
                host=params["host"],
                port=params["port"],
                user=params["user"],
                password=params["password"],
                dbname=params["dbname"],
                sslmode=params["sslmode"],
                connect_timeout=10,
            )
        except psycopg2.OperationalError as exc:
            last_exc = exc
            if not _is_transient_pg_error(exc) or attempt == RETRY_MAX_ATTEMPTS - 1:
                raise
            print(
                f"[retry] pg connect attempt {attempt + 1} failed: {exc}",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(RETRY_BACKOFFS_SECS[attempt])
    raise last_exc or RuntimeError("unreachable pg connect retry state")


def execute_query_to_file(
    env: str,
    db: str,
    sql: str,
    user_workspace: str,
    out_name: str,
    format: str,
    max_rows: int,
    timeout_secs: int,
) -> dict:
    """Stream SQL results to a file under <user_workspace>/uploads/.

    Returns a metadata dict: path, absolute_path, format, row_count, column_names,
    size_bytes, duration_ms, preview (first 5 rows), truncated, preview_capped_at.
    """
    import time as _time
    fmt = validate_export_format(format)
    max_rows, timeout_secs = validate_export_bounds(max_rows, timeout_secs)
    check_sql_safety(sql)
    _check_select_only(sql)
    if fmt == "xlsx":
        _ensure_openpyxl()
    abs_path = resolve_upload_path(user_workspace, out_name, fmt)
    params = resolve_connection_params(env, db)

    start = _time.monotonic()
    conn = _open_pg_connection(params, timeout_secs)
    columns: list[str] = []
    rows_written = 0
    truncated = False
    try:
        # statement_timeout must be applied on a plain cursor BEFORE opening a
        # server-side named cursor — psycopg2 cannot run SET inside a named cursor.
        with conn.cursor() as setup_cur:
            setup_cur.execute(f"SET statement_timeout = {timeout_secs * 1000}")
        with conn.cursor(name=f"export_{os.path.basename(abs_path)}") as cur:
            cur.itersize = 5000
            cur.execute(sql)
            # Named (server-side) cursors only populate cur.description after
            # the first FETCH. Peek one row to force binding, then prepend it
            # to the iterator.
            first_row = cur.fetchone()
            columns = [d[0] for d in cur.description] if cur.description else []
            if env == "prod":
                refuse_secret_export(columns)

            def _source():
                if first_row is not None:
                    yield first_row
                yield from cur

            if fmt == "csv":
                rows_written, truncated = write_csv_stream(
                    abs_path, columns, _source(), max_rows
                )
            elif fmt == "json":
                rows_written, truncated = write_json_stream(
                    abs_path, columns, _source(), max_rows
                )
            else:  # xlsx
                rows_written, truncated = write_xlsx(
                    abs_path, columns, _source(), max_rows
                )
    finally:
        conn.close()

    duration_ms = int((_time.monotonic() - start) * 1000)
    size_bytes = os.path.getsize(abs_path) if os.path.isfile(abs_path) else 0
    preview = _read_preview(abs_path, fmt, limit=5)

    rel_path = os.path.relpath(abs_path, start=os.path.realpath(user_workspace))
    return {
        "path": rel_path,
        "absolute_path": abs_path,
        "format": fmt,
        "row_count": rows_written,
        "column_names": columns,
        "size_bytes": size_bytes,
        "duration_ms": duration_ms,
        "preview": preview,
        "preview_capped_at": len(preview),
        "truncated": truncated,
    }


def _read_preview(path: str, fmt: str, limit: int) -> list[dict]:
    if fmt == "csv":
        return read_csv_preview(path, limit=limit)
    if fmt == "json":
        return read_json_preview(path, limit=limit)
    return read_xlsx_preview(path, limit=limit)


def _ensure_openpyxl() -> None:
    try:
        import openpyxl  # noqa: F401
    except ImportError as e:
        raise ValueError(
            "xlsx format requires 'openpyxl' package which is not installed"
        ) from e


def write_json_stream(
    out_path: str,
    columns: list[str],
    row_source: Iterator[tuple],
    max_rows: int,
) -> tuple[int, bool]:
    """Stream rows as NDJSON (one JSON object per line)."""
    written = 0
    truncated = False
    with open(out_path, "w", encoding="utf-8") as fh:
        for row in row_source:
            if written >= max_rows:
                truncated = True
                break
            obj = {col: _coerce_json_value(v) for col, v in zip(columns, row)}
            fh.write(json.dumps(obj, ensure_ascii=False, default=str) + "\n")
            written += 1
    return written, truncated


def _coerce_json_value(v: object):
    if v is None or isinstance(v, (int, float, bool, str)):
        return v
    return str(v)


def read_json_preview(path: str, limit: int = 5) -> list[dict]:
    out: list[dict] = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if len(out) >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


XLSX_HARD_CAP = 100_000


def write_xlsx(
    out_path: str,
    columns: list[str],
    row_source: Iterator[tuple],
    max_rows: int,
) -> tuple[int, bool]:
    """Write rows to XLSX. Enforces min(max_rows, XLSX_HARD_CAP) due to Excel limits."""
    import openpyxl
    from openpyxl.utils.exceptions import IllegalCharacterError

    effective_cap = min(max_rows, XLSX_HARD_CAP)
    wb = openpyxl.Workbook(write_only=True)
    ws = wb.create_sheet(title="export")
    ws.append(columns)
    written = 0
    truncated = False
    for row in row_source:
        if written >= effective_cap:
            truncated = True
            break
        try:
            ws.append([_coerce_xlsx_value(v) for v in row])
        except IllegalCharacterError:
            ws.append([_strip_xlsx_illegal(_coerce_xlsx_value(v)) for v in row])
        written += 1
    wb.save(out_path)
    # If we hit the effective cap but source has more rows, we may have consumed
    # one extra row from the iterator; that's OK — truncated=True is accurate.
    return written, truncated


_XLSX_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b-\x0c\x0e-\x1f]")


def _coerce_xlsx_value(v: object):
    if v is None or isinstance(v, (int, float, bool, str)):
        return v
    return str(v)


def _strip_xlsx_illegal(v: object):
    if isinstance(v, str):
        return _XLSX_ILLEGAL_RE.sub("", v)
    return v


def read_xlsx_preview(path: str, limit: int = 5) -> list[dict]:
    import openpyxl
    wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    ws = wb.active
    rows_iter = ws.iter_rows(values_only=True)
    try:
        header = list(next(rows_iter))
    except StopIteration:
        return []
    out: list[dict] = []
    for row in rows_iter:
        if len(out) >= limit:
            break
        out.append({h: v for h, v in zip(header, row)})
    wb.close()
    return out


# ---------------------------------------------------------------------------
# execute_ch_query_to_file (ClickHouse)
# ---------------------------------------------------------------------------


def execute_ch_query_to_file(
    sql: str,
    user_workspace: str,
    out_name: str,
    format: str = "csv",
    db: str = "analytics",
    max_rows: int = 100_000,
    timeout_secs: int = 120,
) -> dict:
    """Stream ClickHouse SELECT results to a file under <user_workspace>/uploads/."""
    import time as _time
    fmt = validate_export_format(format)
    max_rows, timeout_secs = validate_export_bounds(max_rows, timeout_secs)
    check_ch_sql_safety(sql)
    _check_select_only(sql)
    if fmt == "xlsx":
        _ensure_openpyxl()
    abs_path = resolve_upload_path(user_workspace, out_name, fmt)

    # ClickHouse native format = CSVWithNames (always); xlsx path pipes
    # CSVWithNames through pandas.
    ch_format = "CSVWithNames" if fmt in ("csv", "xlsx") else "JSONEachRow"
    stripped = sql.strip().rstrip(";")
    masked = _ch_mask_noise(stripped)
    tail = CH_TAIL_RE.search(masked).start()
    rest = _ch_without_semicolons(stripped[tail:], masked[tail:])
    stripped = (stripped[:tail] + CH_FORMAT_RE.sub("", rest)).strip()
    stripped += (
        f"\nSETTINGS max_result_rows = {max_rows},"
        f" result_overflow_mode = 'break'"
        f"\nFORMAT {ch_format}"
    )

    check_ch_sql_safety(stripped)  # the text the server gets
    req = _ch_request(stripped, db, _ch_connection_params(stripped))

    start = _time.monotonic()
    tmp_path = abs_path if fmt != "xlsx" else abs_path + ".tmp.csv"
    try:
        resp = _ch_post_with_retry_initial(req, timeout=timeout_secs)
        try:
            with open(tmp_path, "wb") as fh:
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    fh.write(chunk)
        finally:
            close = getattr(resp, "close", None)
            if close is not None:
                close()
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise ValueError(_ch_error_message(e.code, body)) from None
    except TimeoutError:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise ValueError(_ch_timeout_message(timeout_secs)) from None
    except (OSError, socket.error):
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    summarize = _summarize_json_file if fmt == "json" else _summarize_csv_file
    try:
        refuse_secret_export(summarize(tmp_path, max_rows)[0])
    except ValueError:
        os.unlink(tmp_path)
        raise

    # Parse CSV/JSON header + row_count; convert to xlsx if needed.
    if fmt == "csv":
        columns, row_count, truncated = _summarize_csv_file(tmp_path, max_rows)
    elif fmt == "json":
        columns, row_count, truncated = _summarize_json_file(tmp_path, max_rows)
    else:  # xlsx
        columns, row_count, truncated = _convert_csv_to_xlsx(tmp_path, abs_path, max_rows)
        os.unlink(tmp_path)

    duration_ms = int((_time.monotonic() - start) * 1000)
    size_bytes = os.path.getsize(abs_path)
    preview = _read_preview(abs_path, fmt, limit=5)
    rel_path = os.path.relpath(abs_path, start=os.path.realpath(user_workspace))
    return {
        "path": rel_path,
        "absolute_path": abs_path,
        "format": fmt,
        "row_count": row_count,
        "column_names": columns,
        "size_bytes": size_bytes,
        "duration_ms": duration_ms,
        "preview": preview,
        "preview_capped_at": len(preview),
        "truncated": truncated,
    }


def _summarize_csv_file(path: str, max_rows: int) -> tuple[list[str], int, bool]:
    with open(path, newline="", encoding="utf-8") as fh:
        reader = _csv.reader(fh)
        try:
            columns = next(reader)
        except StopIteration:
            return [], 0, False
        count = sum(1 for _ in reader)
    truncated = count >= max_rows
    return columns, count, truncated


def _summarize_json_file(path: str, max_rows: int) -> tuple[list[str], int, bool]:
    columns: list[str] = []
    count = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if not columns:
                try:
                    columns = list(json.loads(line).keys())
                except json.JSONDecodeError:
                    pass
            count += 1
    return columns, count, count >= max_rows


def _convert_csv_to_xlsx(
    csv_path: str, xlsx_path: str, max_rows: int
) -> tuple[list[str], int, bool]:
    """Convert a CSVWithNames file to xlsx, enforcing XLSX_HARD_CAP."""
    import openpyxl
    effective_cap = min(max_rows, XLSX_HARD_CAP)
    wb = openpyxl.Workbook(write_only=True)
    ws = wb.create_sheet(title="export")
    columns: list[str] = []
    written = 0
    truncated = False
    with open(csv_path, newline="", encoding="utf-8") as fh:
        reader = _csv.reader(fh)
        try:
            columns = next(reader)
            ws.append(columns)
        except StopIteration:
            wb.save(xlsx_path)
            return [], 0, False
        for row in reader:
            if written >= effective_cap:
                truncated = True
                break
            ws.append(row)
            written += 1
    wb.save(xlsx_path)
    return columns, written, truncated


# ---------------------------------------------------------------------------
# MCP Server
# ---------------------------------------------------------------------------

from mcp.server.fastmcp import FastMCP  # noqa: E402

mcp = FastMCP(
    "lalafo-db",
    # INFO prints two lines per stateless request and floods fly logs (backlog #251)
    log_level="WARNING",
    stateless_http=True,
    json_response=True,
    streamable_http_path="/",
)

HEALTH_THREADS = 2
_health_limiter: anyio.CapacityLimiter | None = None


def _off_loop(fn):
    @functools.wraps(fn)
    async def runner(*args, **kwargs):
        return await anyio.to_thread.run_sync(functools.partial(fn, *args, **kwargs))

    return runner


def _tool(fn):
    mcp.add_tool(_off_loop(fn), name=fn.__name__, description=fn.__doc__)
    return fn


async def _health_off_loop() -> str:
    global _health_limiter
    if _health_limiter is None:
        _health_limiter = anyio.CapacityLimiter(HEALTH_THREADS)
    return await anyio.to_thread.run_sync(health, limiter=_health_limiter)


@_tool
def query(env: str, db: str, sql: str) -> str:
    """Execute a SQL query against a Lalafo PostgreSQL database.

    Args:
        env: Environment — "stage" (full access) or "prod" (read-only replica).
        db: Database name, e.g. "catalog_microservice", "user_microservice".
        sql: SQL query string. DDL is blocked. SELECT auto-limited to 1000 rows.
    """
    try:
        result = execute_query(env, db, sql)
        output = json.dumps(result, ensure_ascii=False, default=str)
        output, _ = truncate_result(output)
        return output
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def query_file(env: str, db: str, sql_file: str) -> str:
    """Execute SQL from a file against a Lalafo PostgreSQL database.

    Args:
        env: Environment — "stage" or "prod".
        db: Database name.
        sql_file: Absolute path to SQL file under <workspace>/state/sql/*.sql.
    """
    try:
        real_path = validate_file_path(sql_file)
        if not os.path.isfile(real_path):
            return json.dumps({"error": f"File not found: {sql_file}"})
        with open(real_path) as f:
            sql = f.read()
        if not sql.strip():
            return json.dumps({"error": "SQL file is empty"})
        result = execute_query(env, db, sql)
        output = json.dumps(result, ensure_ascii=False, default=str)
        output, _ = truncate_result(output)
        return output
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def databases(env: str) -> str:
    """List available PostgreSQL databases and their descriptions.

    Args:
        env: Environment — "stage" or "prod".
    """
    if env not in ("stage", "prod"):
        return json.dumps({"error": f"Invalid environment: '{env}'. Must be 'stage' or 'prod'."})
    db_list = [
        {"name": name, "description": info["description"]}
        for name, info in sorted(DATABASES.items())
    ]
    return json.dumps(db_list, ensure_ascii=False)


@_tool
def ch_query(sql: str, db: str = "analytics") -> str:
    """Execute a read-only SQL query against Lalafo ClickHouse (prod).

    ClickHouse holds analytics tables and pg_* databases. Every pg_* table is a
    live proxy to the prod PostgreSQL of that microservice (engine PostgreSQL),
    not a copy: a query reads the rows from PostgreSQL at query time.

    Measure narrow first. Start with a small sample: filter ClickHouse tables by
    the event creation date column (for example the last 5 days) or by specific
    ids; filter every pg_* table by created_at or id inside its own subquery
    before any JOIN (a JOIN condition does not limit what is read from the
    proxy). Widen the window step by step only after the narrow query worked.
    A timeout means the query was too wide: narrow it, do not resend it.
    Engines and columns: SELECT database, name, engine FROM system.tables.

    Args:
        sql: SQL query. Only SELECT allowed. Auto-limited to 1000 rows.
             FORMAT TSVWithNames added automatically.
        db: ClickHouse database, default "analytics". For cross-db JOINs
            use "default" and qualify tables with full db.table names.
    """
    try:
        result = execute_ch_query(sql, db)
        result, _ = truncate_result(result)
        return result
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def ch_databases() -> str:
    """List available ClickHouse databases (analytics, pg_* live PostgreSQL proxies, etc.)."""
    try:
        result = execute_ch_query("SHOW DATABASES")
        return result
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def ch_tables(db: str) -> str:
    """List tables in a ClickHouse database.

    Args:
        db: Database name, e.g. "analytics", "pg_catalog_microservice".
    """
    try:
        safe_db = _validate_ch_identifier(db)
        result = execute_ch_query(f"SHOW TABLES FROM {safe_db}")
        return result
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def query_to_file(
    env: str,
    db: str,
    sql: str,
    workspace: str,
    out_name: str,
    format: str = "csv",
    max_rows: int = 100_000,
    timeout_secs: int = 120,
) -> str:
    """Execute SELECT and stream results to a file in workspace/uploads/.

    Returns metadata (path, row_count, column_names, preview of first 5 rows).
    The full result is in the file — NEVER loaded into agent context. Use this
    tool when the user asks to export/download data or the result has more than
    ~100 rows.

    Args:
        env: "stage" | "prod".
        db: Database name (e.g. "micromarket_microservice").
        sql: SELECT/WITH query. DDL/DML blocked.
        workspace: Absolute path of the caller's workspace directory
            (the one that contains uploads/, state/, memory/). E.g.
            /zeroclaw-data/workspaces/tg_<uid>/workspace
        out_name: Base name for output file, [A-Za-z0-9_-]{1,64}.
        format: "csv" (default) | "json" | "xlsx".
        max_rows: Row limit, default 100_000, hard cap 500_000.
        timeout_secs: Query timeout, default 120, hard cap 300.
    """
    try:
        result = execute_query_to_file(
            env=env, db=db, sql=sql,
            user_workspace=workspace,
            out_name=out_name, format=format,
            max_rows=max_rows, timeout_secs=timeout_secs,
        )
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def ch_query_to_file(
    sql: str,
    workspace: str,
    out_name: str,
    format: str = "csv",
    db: str = "analytics",
    max_rows: int = 100_000,
    timeout_secs: int = 120,
) -> str:
    """Execute ClickHouse SELECT and stream results to a file in workspace/uploads/.

    See `query_to_file` for usage and `ch_query` for how to bound the sample:
    pg_* tables are live PostgreSQL proxies, so filter each by created_at or id
    in its own subquery before a JOIN, and filter ClickHouse tables by the event
    creation date column.

    Args:
        sql: SELECT/WITH query. DDL/DML blocked.
        workspace: Absolute path of the caller's workspace directory
            (the one that contains uploads/, state/, memory/). E.g.
            /zeroclaw-data/workspaces/tg_<uid>/workspace
        out_name: Base name for output file, [A-Za-z0-9_-]{1,64}.
        format: "csv" (default) | "json" | "xlsx".
        db: ClickHouse database, default "analytics".
        max_rows: Row limit, default 100_000, hard cap 500_000.
        timeout_secs: Query timeout, default 120, hard cap 300.
    """
    try:
        result = execute_ch_query_to_file(
            sql=sql, user_workspace=workspace,
            out_name=out_name, format=format, db=db,
            max_rows=max_rows, timeout_secs=timeout_secs,
        )
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception as e:
        return json.dumps({"error": str(e)}, ensure_ascii=False)


@_tool
def health() -> str:
    """Check VPN connectivity, PostgreSQL and ClickHouse reachability."""
    result: dict = {
        "status": "ok",
        "vpn": "unknown",
        "stage": "unknown",
        "prod": "unknown",
        "prod_catalog": "unknown",
        "clickhouse": "unknown",
    }

    # Check tun0
    try:
        output = subprocess.run(
            ["ip", "link", "show", "tun0"],
            capture_output=True, text=True, timeout=5,
        )
        result["vpn"] = "tun0 up" if output.returncode == 0 else "tun0 down"
    except Exception:
        result["vpn"] = "tun0 check failed"

    # Check stage host TCP
    stage_host = os.environ.get("PG_STAGE_HOST", "stage.postgres.kube-two.yallasvc.net")
    stage_port = int(os.environ.get("PG_STAGE_PORT", "6432"))
    try:
        sock = socket.create_connection((stage_host, stage_port), timeout=2)
        sock.close()
        result["stage"] = "reachable"
    except Exception:
        result["stage"] = "unreachable"

    # Check prod host TCP
    prod_host = os.environ.get("PG_PROD_HOST", "slave.db.yallasvc.net")
    prod_port = int(os.environ.get("PG_PROD_PORT", "5432"))
    try:
        sock = socket.create_connection((prod_host, prod_port), timeout=2)
        sock.close()
        result["prod"] = "reachable"
    except Exception:
        result["prod"] = "unreachable"

    # Check prod catalog host TCP
    prod_catalog_host = os.environ.get("PG_PROD_CATALOG_HOST", "slave.catalog.db.yallasvc.net")
    try:
        sock = socket.create_connection((prod_catalog_host, prod_port), timeout=2)
        sock.close()
        result["prod_catalog"] = "reachable"
    except Exception:
        result["prod_catalog"] = "unreachable"

    result["clickhouse"] = _ch_health_state()

    result["routes"] = {
        "prod": "tun0" if _route_uses_tun0(
            PG_HOST_ROUTE_TARGETS["slave.db.yallasvc.net"]
        ) else "off-vpn",
        "prod_catalog": "tun0" if _route_uses_tun0(
            PG_HOST_ROUTE_TARGETS["slave.catalog.db.yallasvc.net"]
        ) else "off-vpn",
    }
    result["openvpn_recent_resets"] = _count_openvpn_resets(
        os.environ.get("OPENVPN_LOG_PATH", "/tmp/openvpn.log"),
        window_secs=300,
    )
    # Pool size is otherwise invisible from outside: a caller that sees slow
    # first-query-per-database and fast repeats can confirm reuse here instead
    # of guessing from timings.
    with _PG_POOL_LOCK:
        result["pg_pool"] = {
            "keys": len(_PG_POOL),
            "idle_connections": sum(len(b) for b in _PG_POOL.values()),
        }

    if (
        result["vpn"] != "tun0 up"
        or result["stage"] != "reachable"
        or result["prod"] != "reachable"
        or result["prod_catalog"] != "reachable"
        or result["clickhouse"] != "reachable"
    ):
        result["status"] = "degraded"
    return json.dumps(result)


# ---------------------------------------------------------------------------
# HTTP app: /mcp (MCP protocol) + /health (readiness probe)
# ---------------------------------------------------------------------------

def create_app():
    """Create Starlette app with both /mcp (MCP protocol) and /health (HTTP probe)."""
    import contextlib
    from collections.abc import AsyncIterator

    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Mount, Route

    async def health_handler(request):
        result = json.loads(await _health_off_loop())
        status = 200 if result.get("status") == "ok" else 503
        return JSONResponse(result, status_code=status)

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        async with mcp.session_manager.run():
            yield

    return Starlette(
        routes=[
            Route("/health", health_handler, methods=["GET"]),
            Mount("/mcp", app=mcp.streamable_http_app()),
        ],
        lifespan=lifespan,
    )


if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("MCP_DB_PORT", "4000"))
    print(f"[mcp-db-server] Starting on port {port}")
    uvicorn.run(create_app(), host="0.0.0.0", port=port, log_level="warning")
