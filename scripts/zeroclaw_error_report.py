"""Deterministic daily error report over Fly managed Prometheus.

The whole point of this script is the difference between "zero errors" and "we
did not look". Every number it prints is either backed by samples at both edges
of the window or is reported as `не измерено`. A missing family, a Manager
restart, an exporter gap or a failed query degrade the *completeness* line; they
never silently become 0.

Modes:

    zeroclaw_error_report.py --date 2026-09-06 --dry-run   # build, print, no state
    zeroclaw_error_report.py --date 2026-09-06 --send      # build, deliver, receipt
    zeroclaw_error_report.py --serve                       # 07:00 Asia/Bishkek worker
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import datetime as dt
import fcntl
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import time
from typing import Callable, Sequence
import urllib.error
import urllib.request
from zoneinfo import ZoneInfo

try:  # the image ships both scripts side by side; tests import from scripts/
    import zeroclaw_incidents
except ImportError:  # pragma: no cover - packaging guard
    try:
        from scripts import zeroclaw_incidents  # type: ignore[no-redef]
    except ImportError:  # pragma: no cover - degrades to no incident sections
        zeroclaw_incidents = None  # type: ignore[assignment]

DEFAULT_TIMEZONE = "Asia/Bishkek"
DEFAULT_SEND_HOUR = 7
DEFAULT_CATCHUP_UNTIL_HOUR = 10
DEFAULT_QUERY_TIMEOUT_SECS = 5.0
DEFAULT_QUERY_RETRIES = 2
DEFAULT_TOTAL_BUDGET_SECS = 60.0
#: Nominal exporter cadence. The real one is measured from the range vectors and
#: only falls back to this when there are too few points to measure.
DEFAULT_CADENCE_SECS = 15.0
STALE_FLOOR_SECS = 45.0
MAX_REPORT_CHARS = 3500

RECEIPT_KINDS = ("report", "unavailable_notice", "attachment")
RECEIPT_STATES = ("pending", "sending", "accepted", "failed", "unknown")


# ── window ───────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Window:
    date: dt.date
    timezone: str
    start_utc: dt.datetime
    end_utc: dt.datetime

    @property
    def duration_secs(self) -> int:
        return int((self.end_utc - self.start_utc).total_seconds())

    @property
    def range_selector(self) -> str:
        return f"{self.duration_secs}s"


def window_for_date(date: dt.date, tz: ZoneInfo) -> Window:
    """`[D 00:00, D+1 00:00)` in `tz`, converted to UTC.

    Computed through `zoneinfo`, never as `date ± fixed offset`: a DST or
    offset change makes the day 23 or 25 hours long, and a hard-coded offset
    would silently shift the whole report by an hour.
    """
    start_local = dt.datetime.combine(date, dt.time(0, 0), tzinfo=tz)
    end_local = dt.datetime.combine(
        date + dt.timedelta(days=1), dt.time(0, 0), tzinfo=tz
    )
    return Window(
        date=date,
        timezone=str(tz),
        start_utc=start_local.astimezone(dt.timezone.utc),
        end_utc=end_local.astimezone(dt.timezone.utc),
    )


# ── query client ─────────────────────────────────────────────────────────────


class QueryError(RuntimeError):
    def __init__(self, kind: str, detail: str = "") -> None:
        super().__init__(f"{kind}: {detail}" if detail else kind)
        self.kind = kind


def _validate_selector_value(value: str) -> str:
    """Selector values come from configuration, never from user input."""
    if not value or len(value) > 64:
        raise QueryError("selector", "empty or oversized selector value")
    for char in value:
        if not (char.isalnum() or char in "-_."):
            raise QueryError("selector", "selector value outside the allowlist")
    return value


class MetricsClient:
    """Read-only MetricsQL client with a bounded retry budget."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        app: str,
        timeout_secs: float = DEFAULT_QUERY_TIMEOUT_SECS,
        retries: int = DEFAULT_QUERY_RETRIES,
        total_budget_secs: float = DEFAULT_TOTAL_BUDGET_SECS,
        fetch: Callable[[str, dict[str, str], dict[str, str], float], bytes]
        | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.app = _validate_selector_value(app)
        self._timeout = timeout_secs
        self._retries = retries
        self._budget = total_budget_secs
        self._fetch = fetch or _http_get_json
        self._clock = clock
        self._sleep = sleep
        self._started = clock()

    def base_matcher(self) -> str:
        return f'app="{self.app}"'

    def _remaining(self) -> float:
        return self._budget - (self._clock() - self._started)

    @staticmethod
    def _authorization(token: str) -> str:
        """Fly org and read-only tokens carry their own scheme.

        `fly tokens create readonly` returns a macaroon that already starts with
        `FlyV1 `, and wrapping it in `Bearer` produces `Bearer FlyV1 ...`, which
        the metrics API rejects with 401. Measured against the live API on
        2026-09-07: `Bearer <macaroon>` -> 401, the macaroon verbatim -> 200.
        A full-access token (`fo1_...`) has no scheme and still needs `Bearer`.
        """
        candidate = token.strip()
        for scheme in ("FlyV1 ", "Bearer ", "FlyV1fm2_"):
            if candidate.startswith(scheme):
                return candidate
        return f"Bearer {candidate}"

    def _call(self, endpoint: str, params: dict[str, str]) -> dict:
        headers = {"Authorization": self._authorization(self._token)}
        attempt = 0
        while True:
            if self._remaining() <= 0:
                raise QueryError("timeout", "report budget exhausted")
            try:
                raw = self._fetch(
                    f"{self.base_url}{endpoint}",
                    params,
                    headers,
                    min(self._timeout, max(self._remaining(), 0.1)),
                )
                payload = json.loads(raw.decode("utf-8"))
            except QueryError as exc:
                # Auth is never retried: repeating a rejected credential cannot
                # start working, and a retry loop on 401 looks like an outage.
                if exc.kind == "auth" or attempt >= self._retries:
                    raise
                attempt += 1
                self._sleep(min(0.5 * attempt, self._remaining()))
                continue
            except (ValueError, urllib.error.URLError, OSError) as exc:
                if attempt >= self._retries:
                    raise QueryError("http", exc.__class__.__name__) from exc
                attempt += 1
                self._sleep(min(0.5 * attempt, self._remaining()))
                continue
            if payload.get("status") != "success":
                raise QueryError("parse", "response status is not success")
            return payload.get("data", {})

    def query(self, expr: str, at: dt.datetime) -> list[dict]:
        data = self._call(
            "/api/v1/query",
            {"query": expr, "time": _unix(at)},
        )
        return list(data.get("result", []))

    def query_range(
        self, expr: str, start: dt.datetime, end: dt.datetime, step_secs: float
    ) -> list[dict]:
        data = self._call(
            "/api/v1/query_range",
            {
                "query": expr,
                "start": _unix(start),
                "end": _unix(end),
                "step": str(int(max(step_secs, 1))),
            },
        )
        return list(data.get("result", []))


def _unix(moment: dt.datetime) -> str:
    return str(int(moment.timestamp()))


def _http_get_json(
    url: str, params: dict[str, str], headers: dict[str, str], timeout: float
) -> bytes:
    from urllib.parse import urlencode

    request = urllib.request.Request(
        f"{url}?{urlencode(params)}", headers=headers, method="GET"
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
            return response.read()
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise QueryError("auth", str(exc.code)) from exc
        raise QueryError("http", str(exc.code)) from exc
    except TimeoutError as exc:
        raise QueryError("timeout", "query timed out") from exc


# ── completeness ─────────────────────────────────────────────────────────────

COMPLETE = "полное"
INCOMPLETE = "неполное"
NO_DATA = "нет данных"


@dataclass(slots=True)
class Completeness:
    http: str = NO_DATA
    native: str = NO_DATA
    reasons: list[str] = field(default_factory=list)
    cadence_secs: float = DEFAULT_CADENCE_SECS

    def note(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)


def _series_points(series: dict) -> list[tuple[float, float]]:
    points: list[tuple[float, float]] = []
    for raw_ts, raw_value in series.get("values", []):
        try:
            points.append((float(raw_ts), float(raw_value)))
        except (TypeError, ValueError):
            continue
    return points


def measure_cadence(points: Sequence[tuple[float, float]]) -> float:
    """Cadence measured from the samples, not assumed from configuration."""
    deltas: list[float] = []
    previous_value: float | None = None
    previous_ts: float | None = None
    for timestamp, value in points:
        if previous_value is not None and value != previous_value:
            if previous_ts is not None:
                deltas.append(timestamp - previous_ts)
            previous_ts = timestamp
        elif previous_value is None:
            previous_ts = timestamp
        previous_value = value
    if not deltas:
        return DEFAULT_CADENCE_SECS
    deltas.sort()
    return max(deltas[len(deltas) // 2], 1.0)


def assess_completeness(
    *,
    snapshot_series: list[dict],
    manager_start_series: list[dict],
    daemon_expected: list[dict],
    daemon_up: list[dict],
    daemon_last_success: list[dict],
    daemon_start: list[dict],
    window: Window,
) -> Completeness:
    """HTTP and native completeness are computed separately.

    A child restart corrupts only the native reconciliation; the Manager's own
    counter kept running. A Manager restart or an exporter gap corrupts both.
    """
    result = Completeness()
    if not snapshot_series:
        result.note("нет серий exporter'а за окно")
        return result

    instances = {_instance_of(series) for series in snapshot_series}
    if len(instances) > 1:
        result.note(f"несколько instance: {len(instances)} — суммируются после проверки каждого")

    http_ok = True
    for series in snapshot_series:
        points = _series_points(series)
        if len(points) < 2:
            result.note("слишком мало точек exporter'а для проверки непрерывности")
            http_ok = False
            continue
        cadence = measure_cadence(points)
        result.cadence_secs = cadence
        if points[0][0] > window.start_utc.timestamp() + 3 * cadence:
            result.note("нет данных на левом крае окна")
            http_ok = False
        if points[-1][0] < window.end_utc.timestamp() - 3 * cadence:
            result.note("нет данных на правом крае окна")
            http_ok = False
        # Two different holes, and only the first one used to be detected.
        # (a) The exporter is alive but its snapshot stopped advancing.
        for timestamp, value in points:
            if timestamp - value > 3 * cadence:
                result.note("разрыв наблюдения exporter'а")
                http_ok = False
                break
        # (b) The samples themselves stop: the app died, the scrape failed, the
        # series vanished. Prometheus simply has fewer points, the edges still
        # match, and the window reads "complete" — the exact false green this
        # report exists to prevent.
        for previous, current in zip(points, points[1:]):
            if current[0] - previous[0] > 3 * cadence:
                gap = int(current[0] - previous[0])
                result.note(f"пропуск samples {gap} с")
                http_ok = False
                break

    for series in manager_start_series:
        values = {value for _ts, value in _series_points(series)}
        if len(values) > 1:
            result.note("Manager перезапускался — счётчики сброшены")
            http_ok = False

    if not manager_start_series:
        result.note("нет отметки старта Manager — базовая линия неизвестна")
        http_ok = False

    result.http = COMPLETE if http_ok else INCOMPLETE

    native_ok = http_ok
    if not daemon_expected:
        result.note("нет данных о зарегистрированных daemon")
        native_ok = False
    expected_slots = {
        _slot_of(series)
        for series in daemon_expected
        if any(value > 0 for _ts, value in _series_points(series))
    }
    up_by_slot = _by_slot(daemon_up)
    last_success_by_slot = _by_slot(daemon_last_success)
    start_by_slot = _by_slot(daemon_start)
    stale_limit = max(STALE_FLOOR_SECS, 3 * result.cadence_secs)
    for slot in sorted(expected_slots):
        name = _slot_name(slot)
        up_points = up_by_slot.get(slot, [])
        if not up_points or any(value < 1 for _ts, value in up_points):
            result.note(f"слот {name}: наблюдение daemon прерывалось")
            native_ok = False
        success_points = last_success_by_slot.get(slot, [])
        if not success_points:
            result.note(f"слот {name}: нет отметок последнего успешного опроса")
            native_ok = False
        for timestamp, value in success_points:
            if timestamp - value > stale_limit:
                result.note(f"слот {name}: устаревший снимок daemon")
                native_ok = False
                break
        # Per slot, not "is the whole list non-empty": one slot with a start
        # time does not vouch for the others, and without a start time a
        # restart on that slot is undetectable.
        start_points = [
            (timestamp, value)
            for timestamp, value in start_by_slot.get(slot, [])
            if value > 0
        ]
        if not start_points:
            result.note(f"слот {name}: нет времени старта — база сверки неизвестна")
            native_ok = False
        elif len({value for _ts, value in start_points}) > 1:
            result.note(f"слот {name}: daemon перезапускался — счётчики сброшены")
            native_ok = False

    result.native = COMPLETE if native_ok else INCOMPLETE
    return result


def _by_slot(series_list: list[dict]) -> dict[tuple[str, str], list[tuple[float, float]]]:
    """Group range vectors by (instance, slot).

    A plain dict keyed on the slot number silently keeps only the last series,
    so a broken slot on one Machine disappears behind a healthy slot of the
    same number on another.
    """
    grouped: dict[tuple[str, str], list[tuple[float, float]]] = {}
    for series in series_list:
        grouped.setdefault(_slot_of(series), []).extend(_series_points(series))
    return grouped


def _slot_name(slot: tuple[str, str]) -> str:
    instance, number = slot
    return f"{instance}/{number}" if instance else number


def _instance_of(series: dict) -> str:
    return str(series.get("metric", {}).get("instance", ""))


def _slot_of(series: dict) -> tuple[str, str]:
    """Identity of a daemon slot is (instance, slot), never the slot alone.

    Slot numbers restart at 00 on every Machine, so keying by the number alone
    lets a healthy slot 00 on one instance overwrite a broken slot 00 on
    another and the window reads "complete".
    """
    metric = series.get("metric", {})
    return (str(metric.get("instance", "")), str(metric.get("daemon_slot", "?")))


# ── report data ──────────────────────────────────────────────────────────────

MEASURED = "измерено"
UNMEASURED = "не измерено"


@dataclass(slots=True)
class Measurement:
    """A number that knows whether it was actually observed."""

    value: float | None
    state: str = MEASURED

    @property
    def measured(self) -> bool:
        return self.state == MEASURED and self.value is not None

    def render(self) -> str:
        return f"≈{_ru_number(self.value)}" if self.measured else UNMEASURED


@dataclass(slots=True)
class ReportData:
    window: Window
    completeness: Completeness
    webhook_requests: Measurement
    webhook_errors: Measurement
    webhook_by_code: list[tuple[str, str, float]]
    upload_errors: Measurement
    gateway_native_errors: Measurement
    daemon_restarts: Measurement
    #: A `zeroclaw_incidents.Digest`, or None when it could not be built
    #: (module missing, or the builder raised). Never a sign of "zero errors".
    digest: object | None = None


def _scalar(result: list[dict]) -> Measurement:
    """An absent family means "not measured", never 0.

    `or vector(0)` is deliberately not used: it turns "we never scraped this"
    into a confident zero, which is the single most dangerous output this
    report can produce.
    """
    if not result:
        return Measurement(None, UNMEASURED)
    total = 0.0
    for series in result:
        value = series.get("value")
        if not value or len(value) < 2:
            return Measurement(None, UNMEASURED)
        try:
            total += float(value[1])
        except (TypeError, ValueError):
            return Measurement(None, UNMEASURED)
    return Measurement(total)


def collect_report(client: MetricsClient, window: Window) -> ReportData:
    base = client.base_matcher()
    span = window.range_selector
    end = window.end_utc

    requests = client.query(
        f'sum(increase(zc_http_requests_total{{{base},route="webhook"}}[{span}]))',
        end,
    )
    errors = client.query(
        "sum(increase(zc_http_requests_total"
        f'{{{base},route="webhook",outcome="error"}}[{span}]))',
        end,
    )
    by_code = client.query(
        "sum by (error_code, component) (increase(zc_http_errors_total"
        f'{{{base},route="webhook"}}[{span}]))',
        end,
    )
    uploads = client.query(
        "sum(increase(zc_http_requests_total"
        f'{{{base},route="upload",outcome="error"}}[{span}]))',
        end,
    )
    native = client.query(
        "sum(increase(zeroclaw_errors_total"
        f'{{{base},component="gateway"}}[{span}]))',
        end,
    )
    restarts = client.query(
        f"sum(increase(zc_daemon_restarts_total{{{base}}}[{span}]))", end
    )

    step = DEFAULT_CADENCE_SECS
    snapshot_series = client.query_range(
        f"zc_metrics_snapshot_timestamp_seconds{{{base}}}",
        window.start_utc,
        window.end_utc,
        step,
    )
    completeness = assess_completeness(
        snapshot_series=snapshot_series,
        manager_start_series=client.query_range(
            f"zc_metrics_manager_start_time_seconds{{{base}}}",
            window.start_utc,
            window.end_utc,
            step,
        ),
        daemon_expected=client.query_range(
            f"zc_daemon_expected{{{base}}}", window.start_utc, window.end_utc, step
        ),
        daemon_up=client.query_range(
            f"zc_daemon_scrape_up{{{base}}}", window.start_utc, window.end_utc, step
        ),
        daemon_last_success=client.query_range(
            f"zc_daemon_last_success_timestamp_seconds{{{base}}}",
            window.start_utc,
            window.end_utc,
            step,
        ),
        daemon_start=client.query_range(
            f"zc_daemon_process_start_time_seconds{{{base}}}",
            window.start_utc,
            window.end_utc,
            step,
        ),
        window=window,
    )

    rows: list[tuple[str, str, float]] = []
    for series in by_code:
        metric = series.get("metric", {})
        value = series.get("value")
        if not value or len(value) < 2:
            continue
        try:
            amount = float(value[1])
        except (TypeError, ValueError):
            continue
        if amount <= 0:
            continue
        rows.append(
            (
                str(metric.get("error_code", "unknown")),
                str(metric.get("component", "unknown")),
                amount,
            )
        )
    rows.sort(key=lambda row: (-row[2], row[0]))

    return ReportData(
        window=window,
        completeness=completeness,
        webhook_requests=_scalar(requests),
        webhook_errors=_scalar(errors),
        webhook_by_code=rows,
        upload_errors=_scalar(uploads),
        gateway_native_errors=_scalar(native),
        daemon_restarts=_scalar(restarts),
    )


def _ru_number(value: float | None) -> str:
    if value is None:
        return UNMEASURED
    rounded = round(value)
    if abs(value - rounded) < 0.05:
        return str(int(rounded))
    return f"{value:.1f}".replace(".", ",")


def _ru_count(n: int, one: str, few: str, many: str) -> str:
    """Russian plural agreement: 1 отказ, 3 отказа, 5 отказов, 22 отказа…"""
    n_abs = abs(n)
    if n_abs % 100 in range(11, 15):
        word = many
    else:
        last = n_abs % 10
        if last == 1:
            word = one
        elif 2 <= last <= 4:
            word = few
        else:
            word = many
    return f"{n} {word}"


_SKIP_LOGGED: set[dt.date] = set()

_HTTP_REASONS = {
    "previous_turn_stuck": "предыдущий ответ ещё не закончился",
    "manager_internal_error": "внутренняя ошибка менеджера",
    "provider_request_rejected": "провайдер модели отклонил запрос",
    "provider_timeout": "модель не ответила вовремя",
    "provider_unavailable": "провайдер модели недоступен",
    "provider_auth_failed": "провайдер отклонил ключ",
    "daemon_start_failed": "процесс агента не запустился",
    "invalid_request": "неверный запрос",
}
_COUNTERS = {
    "webhook_requests": "Всего обращений",
    "webhook_errors": "Отклонённые обращения",
    "upload_errors": "Ошибки загрузки файлов",
    "gateway_native_errors": "Ошибки внутреннего шлюза",
    "daemon_restarts": "Перезапуски процессов агентов",
}


def _positive(measurement: Measurement) -> bool:
    return measurement.measured and measurement.value > 0


def _failures(count: int) -> str:
    return _ru_count(count, "сбой", "сбоя", "сбоев")


def _summary_line(data: ReportData) -> str:
    digest = data.digest
    parts = []
    if digest is None or digest.state == NO_DATA:
        parts.append("Журнал сбоев: нет данных")
    if digest and digest.groups and zeroclaw_incidents:
        cards, unknown, minor = zeroclaw_incidents.report_groups(digest.groups)
        if cards:
            problems = _ru_count(len(cards), "проблема", "проблемы", "проблем")
            failures = _failures(sum(g.count for card in cards for g in card))
            parts.append(f"**Требуют внимания: {problems} ({failures})**")
        if unknown:
            parts.append("исход неизвестен: " + _failures(sum(g.count for g in unknown)))
        if minor:
            parts.append("мелкие, работа завершена: " + _failures(sum(g.count for job in minor for g in job)))
    elif not parts:
        if digest.state != COMPLETE:
            parts.append("⚠️ Сбоев не видно, но журнал неполный")
        elif (
            any(not getattr(data, key).measured for key in _COUNTERS)
            or _positive(data.webhook_errors)
            or _positive(data.upload_errors)
            or _positive(data.gateway_native_errors)
            or data.webhook_by_code
            or data.completeness.http != COMPLETE
            or data.completeness.native != COMPLETE
        ):
            parts.append("В журнале сбоев нет")
        else:
            parts.append("✅ Сбоев не найдено")
    if _positive(data.webhook_errors):
        number = _ru_number(data.webhook_errors.value)
        requests = (_ru_count(int(number), "обращение", "обращения", "обращений")
                    if number.isdigit() else f"{number} обращения")
        parts.append(f"отклонено: ≈{requests}")
    return " · ".join(parts)


def _message_value(value: str, *, code: bool = False) -> str:
    if zeroclaw_incidents is not None:
        return zeroclaw_incidents.message_value(value, code=code)
    return "модуль инцидентов недоступен" if not code else "unknown"


def _http_details(data: ReportData) -> str:
    blocks = []
    if _positive(data.webhook_errors):
        total = data.webhook_requests
        text = f"Отклонённые обращения к агенту: {data.webhook_errors.render()}"
        if _positive(total):
            text += f" из {total.render()}"
        elif not total.measured:
            text += f", всего: {UNMEASURED}"
        blocks.append(text + ". Кого это затронуло, отчёт не видит.")
    codes = [row for row in data.webhook_by_code if row[2] > 0]
    if codes:
        lines = ["<details><summary>Почему отклонены</summary>", ""]
        for code, _, value in codes[:5]:
            reason = _HTTP_REASONS.get(code)
            label = f"`{_message_value(code, code=True)}`"
            if reason:
                label = f"{reason} · {label}"
            lines.append(f"- ≈{_ru_number(value)} · {label}")
        if len(codes) > 5:
            lines.append(f"- и ещё {len(codes) - 5}")
        blocks.append("\n".join([*lines, "", "</details>"]))
    for key in ("upload_errors", "gateway_native_errors"):
        measurement = getattr(data, key)
        if _positive(measurement):
            blocks.append(f"{_COUNTERS[key]}: {measurement.render()}")
    return "\n\n".join(blocks)


_SLOT_REASON_RE = re.compile(r"^слот (?:(?P<inst>[^/\s]+)/)?(?P<num>\d+): (?P<text>.+)$")


def _slot_ranges(numbers: list[str]) -> str:
    ordered = sorted(set(numbers), key=int)
    parts, run = [], [ordered[0]]
    for number in ordered[1:]:
        if int(number) == int(run[-1]) + 1:
            run.append(number)
        else:
            parts.append(run)
            run = [number]
    parts.append(run)
    return ", ".join(r[0] if len(r) == 1 else f"{r[0]}–{r[-1]}" for r in parts)


def _collapse_slot_reasons(reasons: list[str]) -> list[str]:
    order: list[tuple[str, object]] = []
    slots: dict[tuple[str, str], list[str]] = {}
    originals: dict[tuple[str, str], str] = {}
    for reason in reasons:
        match = _SLOT_REASON_RE.match(reason)
        if not match:
            order.append(("plain", reason))
            continue
        key = (match.group("inst") or "", match.group("text"))
        if key not in slots:
            slots[key] = []
            originals[key] = reason
            order.append(("slot", key))
        slots[key].append(match.group("num"))
    out = []
    for kind, value in order:
        if kind == "plain":
            out.append(value)
            continue
        numbers = slots[value]
        if len(numbers) == 1:
            out.append(originals[value])
            continue
        instance, text = value
        prefix = f"{instance}/" if instance else ""
        out.append(f"слоты {prefix}{_slot_ranges(numbers)}: {text}")
    return out


def _plain_reason(reason: str) -> str:
    if "daemon перезапускался" in reason:
        return "Процессы агентов перезапускались, часть показаний потеряна."
    if "Manager перезапускался" in reason:
        return "Менеджер перезапускался, часть показаний потеряна."
    if reason.startswith("снимок инцидентов не вёлся"):
        return "Журнал сбоев не пополнялся " + reason.rsplit(" ", 1)[-1]
    if reason.startswith("снимок инцидентов за сутки отсутствует"):
        return "За сутки нет записей о проверке журнала."
    if reason.startswith("развёртка сообщила"):
        return "При сборе журнала произошла ошибка."
    if reason.startswith("развёртка не нашла"):
        return "Не удалось найти рабочие пространства."
    if reason.startswith("пропуск samples"):
        return reason.replace("пропуск samples", "Перерыв в измерениях")
    if "exporter" in reason:
        return "Для проверки непрерывности наблюдения не хватает показаний."
    if "наблюдение daemon прерывалось" in reason or "устаревший снимок daemon" in reason:
        return "Показания процессов агентов поступали с перебоями."
    if "нет времени старта" in reason or "нет отметки старта" in reason:
        return "Время запуска неизвестно, сброс счётчиков проверить нельзя."
    if "нет данных о зарегистрированных daemon" in reason:
        return "Не удалось проверить список процессов агентов."
    return reason


def _coverage(data: ReportData) -> str:
    digest = data.digest
    state = digest.state if digest else NO_DATA
    journal = {COMPLETE: "за сутки полный", "частичное": "за сутки неполный"}.get(state, "— нет данных")
    states = (data.completeness.http, data.completeness.native)
    metrics = ("нет данных" if states == (NO_DATA, NO_DATA) else
               "наблюдение полное" if states == (COMPLETE, COMPLETE) else "данные неполные")
    lines = ["<details><summary>Насколько полны данные</summary>", "",
             f"- Журнал сбоев {journal}.", f"- Счётчики Prometheus: {metrics}."]
    for key, label in _COUNTERS.items():
        measurement = getattr(data, key)
        if not measurement.measured:
            lines.append(f"- {label}: {UNMEASURED}.")
        elif _positive(measurement) and (key == "daemon_restarts" or
                                       (key == "webhook_requests" and not _positive(data.webhook_errors))):
            lines.append(f"- {label}: {measurement.render()}.")
    reasons = list(data.completeness.reasons)
    if digest:
        reasons.extend(digest.reasons)
    reasons = list(dict.fromkeys(_plain_reason(r) for r in _collapse_slot_reasons(reasons)))
    lines.extend(f"- {_message_value(reason)}" for reason in reasons[:5])
    if len(reasons) > 5:
        lines.append(f"- и ещё {len(reasons) - 5}")
    if digest:
        counts = digest.counters
        if recovered := counts.get("recovered_episodes"):
            lines.append(f"- Обрывы связи с моделью, которые восстановились сами: {recovered}.")
        if tests := sum(counts.get("test_users", {}).values()):
            lines.append(f"- Сбои тестовых пользователей не учтены: {tests}.")
        if digest.gate_count:
            lines.append(f"- Ожидаемые отказы не учтены: {digest.gate_count}.")
        days = counts.get("history_days")
        if days is not None and zeroclaw_incidents and days < zeroclaw_incidents.HISTORY_DAYS:
            lines.append(f"- новизна не оценена (история {days} из {zeroclaw_incidents.HISTORY_DAYS} дн.)")
    return "\n".join([*lines, "", "</details>"])


def _render_report_parts(data: ReportData) -> tuple[str, int]:
    window = data.window
    start_local = window.start_utc.astimezone(ZoneInfo(window.timezone))
    head = f"# 🛡 ZeroClaw — ошибки за {start_local:%d.%m}\n\n{_summary_line(data)}"
    footer = (_coverage(data) + "\n\n> Отчёт не показывает, дошло ли сообщение до Telegram "
              "и были ли ошибки на стороне бота.")
    http = _http_details(data)
    if data.digest is not None and zeroclaw_incidents is not None:
        lines, dropped = zeroclaw_incidents.render_sections(
            data.digest, budget=MAX_REPORT_CHARS - len(head) - len(footer) - 3,
            timezone_name=window.timezone, http=http,
        )
        if lines:
            head += "\n" + "\n".join(lines)
    else:
        dropped = 0
        if http:
            head += "\n\n### ❔ Исход неизвестен\n\n" + http
    return f"{head}\n\n{footer}", dropped


def render_report(data: ReportData) -> str:
    """Бот включает Rich Markdown через RICH_MESSAGES_ENABLED = "true" в fly.toml.
    При отказе Telegram запасной путь показывает теги <details> буквально.
    """
    text, _dropped = _render_report_parts(data)
    return text


def render_unavailable_notice(window: Window, kind: str) -> str:
    start_local = window.start_utc.astimezone(ZoneInfo(window.timezone))
    return (
        f"# ⚠️ ZeroClaw — отчёт за {start_local:%d.%m} не построен\n"
        "\n"
        f"**Причина:** запрос к метрикам не удался (`{kind}`)\n"
        "\n"
        "> Это НЕ означает отсутствие ошибок — наблюдение недоступно."
    )


# ── delivery ─────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ReceiptKey:
    date: str
    timezone: str
    recipient: str
    kind: str

    def filename(self) -> str:
        safe_tz = self.timezone.replace("/", "-")
        return f"{self.date}__{safe_tz}__{self.recipient}__{self.kind}.json"


def _utc_stamp() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReceiptStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def path(self, key: ReceiptKey) -> Path:
        return self.root / key.filename()

    def load(self, key: ReceiptKey) -> dict | None:
        try:
            return json.loads(self.path(key).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def payload_path(self, key: ReceiptKey) -> Path:
        return self.root / f"{key.filename()[: -len('.json')]}.payload.md"

    def write(self, key: ReceiptKey, state: str, **extra: object) -> dict:
        if state not in RECEIPT_STATES:
            raise ValueError(f"unknown receipt state: {state}")
        receipt = {
            "date": key.date,
            "timezone": key.timezone,
            "recipient": key.recipient,
            "kind": key.kind,
            "state": state,
            "updated_at": _utc_stamp(),
            **extra,
        }
        self._atomic_write(
            self.path(key), json.dumps(receipt, ensure_ascii=False, indent=2).encode("utf-8")
        )
        return receipt

    def sent_path(self, key: ReceiptKey) -> Path:
        return self.root / f"{key.filename()[: -len('.json')]}.sent.md"

    def write_sent(self, key: ReceiptKey, text: str) -> Path:
        target = self.sent_path(key)
        self._atomic_write(target, text.encode("utf-8"))
        return target

    def prune_sent(self, today: dt.date, keep_days: int = 14) -> int:
        removed = 0
        cutoff = (today - dt.timedelta(days=keep_days)).isoformat()
        try:
            paths = list(self.root.glob("*.sent.md"))
        except OSError:
            return 0
        for path in paths:
            if path.name[:10] < cutoff:
                try:
                    path.unlink()
                    removed += 1
                except OSError:
                    pass
        return removed

    def write_payload(self, key: ReceiptKey, text: str) -> tuple[Path, str]:
        data = text.encode("utf-8")
        target = self.payload_path(key)
        self._atomic_write(target, data)
        return target, hashlib.sha256(data).hexdigest()

    def read_payload(self, key: ReceiptKey) -> bytes | None:
        try:
            return self.payload_path(key).read_bytes()
        except OSError:
            return None

    def remove_payload(self, key: ReceiptKey) -> None:
        try:
            self.payload_path(key).unlink()
        except OSError:
            pass

    def _atomic_write(self, target: Path, data: bytes) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".tmp")
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        # fsync the directory too: without it the rename can be lost on a crash
        # and a delivered report would look unsent.
        directory = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


class DeliveryError(RuntimeError):
    pass


def classify_response(
    status: int, body: bytes, content_type: str
) -> tuple[str, str]:
    """Map the bot's `/zeroclaw/notify` contract onto a receipt state.

    Three distinct 4xx meanings live behind the same status code, so the body
    type decides, never a keyword scan of the free-form `description`:

    * text `Bad Request` / `Unauthorized` — the request never reached Telegram.
      Permanent `failed`, retrying it cannot help.
    * JSON `{"status":"error"}` — the bot accepted the payload and Telegram
      refused *after* the send was attempted. `unknown`: the endpoint returns no
      typed retryable flag and no sent-parts count, so a retry may duplicate.
    """
    text = body.decode("utf-8", errors="replace").strip()
    if status == 200:
        try:
            payload = json.loads(text)
        except ValueError:
            return "unknown", "200 with a non-JSON body"
        if isinstance(payload, dict) and payload.get("status") == "ok":
            return "accepted", "ok"
        return "unknown", "200 without status=ok"
    if status in (400, 401) and "json" not in content_type.lower():
        return "failed", f"{status} {text[:80]}"
    if status == 400:
        return "unknown", "400 status=error — send may have partially happened"
    if 500 <= status < 600:
        return "unknown", f"{status} upstream failure"
    return "unknown", f"unexpected status {status}"


def deliver(
    *,
    notify_url: str,
    notify_secret: str,
    recipient: int,
    message: str,
    timeout: float = 15.0,
    opener: Callable[[urllib.request.Request, float], tuple[int, bytes, str]]
    | None = None,
) -> tuple[str, str]:
    """Synchronous send with a validated receipt.

    `OperatorErrorNotifier` and `_post_operator_telegram` are deliberately not
    reused: the first is asynchronous and returns nothing to the caller, the
    second swallows every exception. Neither can produce a receipt.
    """
    payload = json.dumps({"user_id": recipient, "message": message}).encode("utf-8")
    request = urllib.request.Request(
        url=notify_url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Webhook-Secret": notify_secret,
        },
    )
    send = opener or _open_notify
    try:
        status, body, content_type = send(request, timeout)
    except urllib.error.HTTPError as exc:
        return classify_response(
            exc.code, exc.read(), exc.headers.get("Content-Type", "")
        )
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return "unknown", f"transport failure: {exc.__class__.__name__}"
    return classify_response(status, body, content_type)


def _open_notify(
    request: urllib.request.Request, timeout: float
) -> tuple[int, bytes, str]:
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        return (
            response.status,
            response.read(),
            response.headers.get("Content-Type", ""),
        )


def deliver_file(
    name: str,
    body: str,
    caption: str,
    *,
    config: ReportConfig,
    opener: Callable[[urllib.request.Request, float], tuple[int, bytes, str]]
    | None = None,
    timeout: float = 30.0,
) -> tuple[str, str]:
    """Best-effort multipart upload of the full incident list (spec §8).

    Mirrors `workspace/scripts/send_file_telegram.py:95-145`, the proven
    stdlib client for this endpoint — four parts (`file`, `user_id`,
    `caption`, `filename`), CRLF-delimited, `X-Webhook-Secret` header.
    """
    boundary = "----ZeroClawErrorReportBoundary"
    parts: list[bytes] = [
        f"--{boundary}\r\n".encode(),
        f'Content-Disposition: form-data; name="file"; filename="{name}"\r\n'.encode(),
        b"Content-Type: application/octet-stream\r\n\r\n",
        body.encode("utf-8"),
        b"\r\n",
        f"--{boundary}\r\n".encode(),
        b'Content-Disposition: form-data; name="user_id"\r\n\r\n',
        str(config.recipient).encode(),
        b"\r\n",
        f"--{boundary}\r\n".encode(),
        b'Content-Disposition: form-data; name="caption"\r\n\r\n',
        caption.encode("utf-8"),
        b"\r\n",
        f"--{boundary}\r\n".encode(),
        b'Content-Disposition: form-data; name="filename"\r\n\r\n',
        name.encode("utf-8"),
        b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    request = urllib.request.Request(
        url=config.notify_file_url,
        data=b"".join(parts),
        method="POST",
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "X-Webhook-Secret": config.notify_secret,
        },
    )
    send = opener or _open_notify
    try:
        status, resp_body, content_type = send(request, timeout)
    except urllib.error.HTTPError as exc:
        return classify_response(
            exc.code, exc.read(), exc.headers.get("Content-Type", "")
        )
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        return "unknown", f"transport failure: {exc.__class__.__name__}"
    return classify_response(status, resp_body, content_type)


# ── owner gate ───────────────────────────────────────────────────────────────


def owner_check(env: dict[str, str]) -> tuple[bool, str]:
    """Exactly one Machine may send.

    A missing owner ID disables sending outright. A copied config on a second
    Machine does not make it the owner — that is the whole point: two volumes
    with identical flags must not both deliver.
    """
    configured = (env.get("ZEROCLAW_REPORT_OWNER_MACHINE_ID") or "").strip()
    actual = (env.get("FLY_MACHINE_ID") or "").strip()
    if not configured:
        return False, "ZEROCLAW_REPORT_OWNER_MACHINE_ID is not set — sending disabled"
    if not actual:
        return False, "FLY_MACHINE_ID is not visible — cannot prove ownership"
    if configured != actual:
        return False, "not the owner Machine"
    return True, "owner"


class ProcessLock:
    """Local `flock` against two processes on the same volume.

    Not a distributed lock: cross-Machine exclusion is the owner-ID gate's job.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._handle = None

    def __enter__(self) -> "ProcessLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.path, "w", encoding="utf-8")  # noqa: SIM115
        try:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._handle.close()
            self._handle = None
            raise DeliveryError("another report process holds the lock") from exc
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._handle is not None:
            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
            self._handle.close()
            self._handle = None


# ── orchestration ────────────────────────────────────────────────────────────


@dataclass(slots=True)
class ReportConfig:
    state_root: Path
    recipient: int
    timezone: str = DEFAULT_TIMEZONE
    notify_url: str = ""
    notify_secret: str = ""
    notify_file_url: str = ""
    metrics_base_url: str = ""
    metrics_token: str = ""
    app: str = "ai-forge-zeroclaw"
    #: Must match the sweeper's own interval, or the completeness gap check
    #: measures against a cadence nobody runs at.
    sweep_interval_secs: float = 1800.0

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "ReportConfig":
        env = dict(os.environ if env is None else env)
        data_root = Path(env.get("ZEROCLAW_DATA_ROOT", "/zeroclaw-data"))
        return cls(
            state_root=data_root / "observability" / "reports",
            recipient=int(env.get("ZEROCLAW_OPERATOR_USER_ID", "0") or 0),
            timezone=env.get("ZEROCLAW_REPORT_TIMEZONE", DEFAULT_TIMEZONE),
            notify_url=env.get("NOTIFY_URL", ""),
            notify_secret=env.get("NOTIFY_SECRET", ""),
            notify_file_url=env.get("NOTIFY_FILE_URL", ""),
            metrics_base_url=env.get(
                "ZEROCLAW_METRICS_QUERY_URL",
                "https://api.fly.io/prometheus/personal",
            ),
            metrics_token=env.get("ZEROCLAW_METRICS_QUERY_TOKEN", ""),
            app=env.get("FLY_APP_NAME", "ai-forge-zeroclaw"),
            # Same env name and same 300s floor as the sweeper's own reading.
            sweep_interval_secs=_sweep_interval(env),
        )


def _sweep_interval(env: dict[str, str]) -> float:
    try:
        return max(float(env.get("ZEROCLAW_INCIDENTS_SWEEP_SECS", "1800")), 300.0)
    except ValueError:
        return 1800.0


def run_once(
    *,
    config: ReportConfig,
    date: dt.date,
    send: bool,
    retry_unknown: bool = False,
    client_factory: Callable[[ReportConfig], MetricsClient] | None = None,
    deliver_fn: Callable[..., tuple[str, str]] = deliver,
    digest_builder: Callable[[Path, dt.datetime, dt.datetime], object] | None = None,
    file_deliver_fn: Callable[[str, str, str], tuple[str, str]] | None = None,
    env: dict[str, str] | None = None,
    exporter: object | None = None,
) -> dict:
    """Build one report and, when asked, deliver it exactly once."""
    env = dict(os.environ if env is None else env)
    tz = ZoneInfo(config.timezone)
    window = window_for_date(date, tz)
    store = ReceiptStore(config.state_root)
    key = ReceiptKey(
        date=date.isoformat(),
        timezone=config.timezone,
        recipient=str(config.recipient),
        kind="report",
    )
    factory = client_factory or _default_client
    outcome: dict[str, object] = {"date": date.isoformat(), "kind": "report"}
    attachment_key = ReceiptKey(
        date=key.date, timezone=key.timezone, recipient=key.recipient, kind="attachment",
    )
    sender = file_deliver_fn or (
        lambda name, body, caption: deliver_file(name, body, caption, config=config)
    )
    if send:
        message_state = (store.load(key) or {}).get("state")
        held = {"accepted": "already-accepted", "failed": "already-failed"}
        if message_state in held or (message_state == "unknown" and not retry_unknown):
            allowed, reason = owner_check(env)
            if not allowed:
                outcome.update({"state": "not-owner", "reason": reason})
                return outcome
            outcome["state"] = held.get(message_state, "unknown-held")
            with ProcessLock(config.state_root / ".report.lock"):
                attachment = _settle_attachment(
                    store=store,
                    key=attachment_key,
                    message_state=message_state,
                    retry_unknown=retry_unknown,
                    sender=sender,
                    name=f"zeroclaw-errors-{date.isoformat()}.md",
                    caption=f"ZeroClaw — полный список инцидентов за {date:%d.%m}",
                )
            if attachment is not None:
                outcome["attachment"] = attachment
            if date not in _SKIP_LOGGED:
                _SKIP_LOGGED.add(date)
                print(
                    f"[zeroclaw-error-report] skipped date={date.isoformat()} "
                    f"state={outcome['state']}",
                    flush=True,
                )
            return outcome

    # The incidents digest is read from the data root, independently of
    # Prometheus: a metrics outage must not blind the runtime-incidents axis,
    # and a broken snapshot must not blind the HTTP axis either. `state_root`
    # is `<data_root>/observability/reports`, so `.parent.parent` is the data
    # root the builder expects.
    builder = digest_builder
    if builder is None and zeroclaw_incidents is not None:
        # Only the module's own builder gets the keywords: an injected builder
        # keeps the three-positional contract the tests rely on.
        builder = functools.partial(
            zeroclaw_incidents.build_digest,
            timezone_name=config.timezone,
            sweep_interval_secs=config.sweep_interval_secs,
        )
    digest: object | None
    digest_reason: str | None  # human prose, never an invented exception name
    if builder is None:
        digest = None
        digest_reason = "модуль инцидентов недоступен — раздел по каналам не построен"
    else:
        try:
            digest = builder(
                config.state_root.parent.parent, window.start_utc, window.end_utc
            )
            digest_reason = None
        except Exception as exc:  # a broken snapshot must not crash the report
            digest = None
            digest_reason = f"сборка инцидентов не удалась: {type(exc).__name__}"

    dropped = 0
    try:
        client = factory(config)
        data = collect_report(client, window)
        data.digest = digest
        if digest_reason:
            data.completeness.note(digest_reason)
        message, dropped = _render_report_parts(data)
        outcome["kind"] = "report"
    except QueryError as exc:
        _bump(exporter, "query_failed")
        key = ReceiptKey(
            date=key.date,
            timezone=key.timezone,
            recipient=key.recipient,
            kind="unavailable_notice",
        )
        notice = render_unavailable_notice(window, exc.kind)
        message = notice
        outcome["kind"] = "unavailable_notice"
        outcome["query_error"] = exc.kind
        # The incident axis does not depend on Prometheus at all — it is read
        # from the local volume — so an HTTP outage must not hide it. Fold
        # the (already-built) digest's channel sections into the notice.
        if zeroclaw_incidents is not None and digest is not None and digest.groups:
            header = "**Инциденты за сутки (не зависят от HTTP):**"
            skeleton = "\n".join([notice, "", header])
            budget = max(MAX_REPORT_CHARS - len(skeleton) - 1, 0)
            section_lines, dropped = zeroclaw_incidents.render_sections(
                digest, budget=budget, timezone_name=window.timezone
            )
            if section_lines:
                message = "\n".join([notice, "", header, *section_lines])
    else:
        _bump(exporter, "built")
        print(
            f"[zeroclaw-error-report] built date={date.isoformat()} kind={outcome['kind']}",
            flush=True,
        )

    outcome["message"] = message
    if not send:
        outcome["state"] = "dry-run"
        return outcome

    allowed, reason = owner_check(env)
    if not allowed:
        outcome["state"] = "not-owner"
        outcome["reason"] = reason
        return outcome

    file_needed = bool(dropped and digest is not None and zeroclaw_incidents is not None)
    sent_now = False
    with ProcessLock(config.state_root / ".report.lock"):
        existing = store.load(key)
        message_state = existing.get("state") if existing is not None else None
        proceed = True
        if existing is not None:
            if message_state == "accepted":
                outcome["state"] = "already-accepted"
                proceed = False
            elif message_state == "failed":
                outcome["state"] = "already-failed"
                proceed = False
            elif message_state == "sending" and not retry_unknown:
                # A durable `sending` means a previous process reached the
                # network and never came back. The bot may well have delivered
                # the message before dying, so this is exactly the `unknown`
                # case: promote it, then hold. Re-sending automatically here
                # would duplicate the operator's report after every crash.
                store.write(
                    key, "unknown", detail="process died after sending"
                )
                message_state = "unknown"
                outcome["state"] = "unknown-held"
                proceed = False
            elif message_state == "unknown" and not retry_unknown:
                # An unknown send may already have reached Telegram. Retrying is
                # an explicit operator decision, not an automatic one.
                outcome["state"] = "unknown-held"
                proceed = False
        if proceed:
            if file_needed and store.load(attachment_key) is None:
                payload_file, payload_sha = store.write_payload(
                    attachment_key,
                    zeroclaw_incidents.render_attachment(
                        digest, date.isoformat(), timezone_name=config.timezone
                    ),
                )
                store.write(
                    attachment_key,
                    "pending",
                    payload_sha256=payload_sha,
                    payload_path=str(payload_file),
                )
            store.prune_sent(dt.datetime.now(tz).date())
            sent_file = store.write_sent(key, message)
            store.write(key, "sending", attempted_at=_utc_stamp(), sent_path=str(sent_file))
            state, detail = deliver_fn(
                notify_url=config.notify_url,
                notify_secret=config.notify_secret,
                recipient=config.recipient,
                message=message,
            )
            store.write(key, state, detail=detail, sent_path=str(sent_file))
            message_state = state
            outcome["state"] = state
            outcome["detail"] = detail
            sent_now = True
        attachment = _settle_attachment(
            store=store,
            key=attachment_key,
            message_state=message_state,
            retry_unknown=retry_unknown,
            sender=sender,
            name=f"zeroclaw-errors-{date.isoformat()}.md",
            caption=f"ZeroClaw — полный список инцидентов за {date:%d.%m}",
        )
        if attachment is not None:
            outcome["attachment"] = attachment
    if sent_now:
        _bump(exporter, "accepted" if outcome["state"] == "accepted" else "send_failed")
    return outcome


def _settle_attachment(
    *,
    store: ReceiptStore,
    key: ReceiptKey,
    message_state: object,
    retry_unknown: bool,
    sender: Callable[[str, str, str], tuple[str, str]],
    name: str,
    caption: str,
) -> dict | None:
    receipt = store.load(key)
    if receipt is None:
        return None
    state = receipt.get("state")
    carried = {
        "payload_sha256": receipt.get("payload_sha256"),
        "payload_path": receipt.get("payload_path"),
    }
    if state in ("accepted", "failed"):
        return {"state": state, "detail": str(receipt.get("detail", ""))}
    if state == "pending" and message_state == "failed":
        store.write(key, "failed", detail="report message failed", **carried)
        store.remove_payload(key)
        return {"state": "failed", "detail": "report message failed"}
    if message_state != "accepted":
        return {"state": state, "detail": "held: report message is not accepted"}
    if state == "sending" and not retry_unknown:
        store.write(key, "unknown", detail="process died after sending", **carried)
        return {"state": "unknown-held", "detail": "process died after sending"}
    if state == "unknown" and not retry_unknown:
        return {"state": "unknown-held", "detail": str(receipt.get("detail", ""))}
    payload = store.read_payload(key)
    if payload is None:
        store.write(key, "failed", detail="payload missing", **carried)
        return {"state": "failed", "detail": "payload missing"}
    if hashlib.sha256(payload).hexdigest() != carried["payload_sha256"]:
        store.write(key, "failed", detail="payload hash mismatch", **carried)
        store.remove_payload(key)
        return {"state": "failed", "detail": "payload hash mismatch"}
    store.write(key, "sending", attempted_at=_utc_stamp(), **carried)
    try:
        file_state, detail = sender(name, payload.decode("utf-8"), caption)
    except Exception as exc:  # the tail must never fail the day
        file_state, detail = "failed", f"sender raised {type(exc).__name__}"
        print(
            f"[zeroclaw-error-report] attachment failed: {type(exc).__name__}",
            flush=True,
        )
    if file_state not in ("accepted", "failed", "unknown"):
        file_state, detail = "unknown", f"unexpected sender state {file_state}"
    store.write(key, file_state, detail=detail, **carried)
    if file_state in ("accepted", "failed"):
        store.remove_payload(key)
    return {"state": file_state, "detail": detail}


def _bump(exporter: object | None, outcome: str) -> None:
    if exporter is None:
        return
    recorder = getattr(exporter, "record_report_run", None)
    if callable(recorder):
        try:
            recorder(outcome)
        except Exception:
            pass


def _default_client(config: ReportConfig) -> MetricsClient:
    if not config.metrics_token:
        raise QueryError("auth", "ZEROCLAW_METRICS_QUERY_TOKEN is not set")
    return MetricsClient(
        base_url=config.metrics_base_url,
        token=config.metrics_token,
        app=config.app,
    )


def due_date(
    now_local: dt.datetime,
    *,
    send_hour: int = DEFAULT_SEND_HOUR,
    catchup_until_hour: int = DEFAULT_CATCHUP_UNTIL_HOUR,
) -> dt.date | None:
    """Which calendar day is due right now, or None.

    The window is `[send_hour, catchup_until_hour)` so a Manager restarted at
    08:30 still delivers yesterday's report; past the catch-up hour it needs an
    explicit `--date`, because a report delivered at 19:00 is noise.
    """
    if send_hour <= now_local.hour < catchup_until_hour:
        return (now_local - dt.timedelta(days=1)).date()
    return None


def run_worker(
    *,
    config: ReportConfig,
    stop: Callable[[], bool],
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], dt.datetime] | None = None,
    send: bool = False,
    exporter: object | None = None,
    tick_secs: float = 60.0,
) -> None:
    tz = ZoneInfo(config.timezone)
    clock = now or (lambda: dt.datetime.now(tz))
    while not stop():
        target = due_date(clock())
        if target is not None:
            try:
                run_once(config=config, date=target, send=send, exporter=exporter)
            except DeliveryError:
                pass
            except Exception as exc:  # never let the worker die on one bad day
                print(
                    f"[zeroclaw-error-report] tick failed: {exc.__class__.__name__}",
                    flush=True,
                )
        sleep(tick_secs)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZeroClaw daily error report")
    parser.add_argument("--date", help="calendar date in the report timezone")
    parser.add_argument("--dry-run", action="store_true", help="build only")
    parser.add_argument("--send", action="store_true", help="deliver to Telegram")
    parser.add_argument(
        "--retry-unknown",
        action="store_true",
        help="explicitly accept the risk of a duplicate for an unknown receipt",
    )
    parser.add_argument("--serve", action="store_true", help="run the daily worker")
    args = parser.parse_args(argv)

    config = ReportConfig.from_env()
    if args.serve:
        run_worker(config=config, stop=lambda: False, send=args.send)
        return 0

    tz = ZoneInfo(config.timezone)
    if args.date:
        target = dt.date.fromisoformat(args.date)
    else:
        target = (dt.datetime.now(tz) - dt.timedelta(days=1)).date()

    if args.send and args.dry_run:
        parser.error("--send and --dry-run are mutually exclusive")

    result = run_once(
        config=config,
        date=target,
        send=args.send,
        retry_unknown=args.retry_unknown,
    )
    print(result.get("message", ""))
    print(f"-- state: {result.get('state')} {result.get('detail', '')}", flush=True)
    if result.get("query_error"):
        print(f"-- query_error: {result['query_error']}", flush=True)
    attachment = result.get("attachment")
    if attachment:
        print(f"-- attachment: {attachment['state']} {attachment['detail']}", flush=True)
    if result.get("state") == "dry-run" and result.get("query_error"):
        return 2
    return 0 if result.get("state") in ("dry-run", "accepted") else 1


if __name__ == "__main__":
    raise SystemExit(main())
