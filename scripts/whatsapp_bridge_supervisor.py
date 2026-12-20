#!/usr/bin/env python3
import fcntl
import json
import os
import selectors
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from queue import Empty, Full, Queue

STOP = threading.Event()
HEARTBEAT = 60
LOG_LIMIT = 5 << 20
LOG_QUEUE_SIZE = 128
TERMINAL = {10: "logged_out", 12: "stream_replaced"}


def iso(timestamp: float | None = None) -> str:
    return datetime.fromtimestamp(
        time.time() if timestamp is None else timestamp, UTC
    ).isoformat()


def write_atomic(path: Path, payload: dict) -> None:
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        tmp = Path(file.name)
        try:
            json.dump(payload, file)
            file.flush()
            if path.name == "stop":
                os.fsync(file.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
    if path.name == "stop":
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def append_log(path: Path, chunk: bytes) -> None:
    while chunk:
        size = path.stat().st_size if path.exists() else 0
        if size >= LOG_LIMIT:
            path.replace(path.with_suffix(".log.1"))
            size = 0
        count = min(LOG_LIMIT - size, len(chunk))
        with path.open("ab") as file:
            file.write(chunk[:count])
        chunk = chunk[count:]


class LogCounters:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.write_errors = 0
        self.dropped_chunks = 0

    def snapshot(self) -> dict[str, int]:
        with self.lock:
            return {
                "log_write_errors": self.write_errors,
                "log_dropped_chunks": self.dropped_chunks,
            }


def log_writer(
    path: Path, chunks: Queue[bytes], done: threading.Event, counters: LogCounters
) -> None:
    while True:
        try:
            chunk = chunks.get(timeout=0.05)
        except Empty:
            if done.is_set():
                return
            continue
        try:
            append_log(path, chunk)
        except OSError:
            with counters.lock:
                counters.write_errors += 1


def enqueue_log(chunks: Queue[bytes], chunk: bytes, counters: LogCounters) -> None:
    try:
        chunks.put_nowait(chunk)
    except Full:
        with counters.lock:
            counters.dropped_chunks += 1


def pairing_in_progress(lock_path: Path) -> bool:
    try:
        with lock_path.open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    return False


def run_child(data: Path, binary: str, tick: float, publish, emit_log) -> int:
    try:
        child = subprocess.Popen(
            [binary, "run", "--data", str(data)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    except OSError:
        emit_log(b"[supervisor] failed to start bridge\n")
        return 1
    assert child.stderr is not None
    with child.stderr, selectors.DefaultSelector() as selector:
        selector.register(child.stderr, selectors.EVENT_READ)
        try:
            heartbeat = time.monotonic()
            shutdown = None
            while True:
                now = time.monotonic()
                code = child.poll()
                if STOP.is_set() and shutdown is None and code is None:
                    child.terminate()
                    shutdown = now + 10
                    publish("stopping", pid=child.pid)
                elif shutdown is not None and now >= shutdown and code is None:
                    child.kill()
                elif not STOP.is_set() and now >= heartbeat:
                    publish("running", pid=child.pid)
                    heartbeat = now + HEARTBEAT

                if not selector.get_map():
                    if code is not None:
                        return code
                    time.sleep(min(tick, 0.1))
                    continue
                ready = selector.select(0 if code is not None else min(tick, 1))
                if not ready and code is not None:
                    return code
                for key, _ in ready:
                    chunk = os.read(key.fd, 65536)
                    if chunk:
                        emit_log(chunk)
                    else:
                        selector.unregister(key.fileobj)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def loop(data: Path, binary: str, tick: float, base: float) -> None:
    restarts: deque[float] = deque()
    delay = base
    code = None
    supervisor_id = f"{os.getpid()}-{uuid.uuid4().hex}"
    drain_incomplete = False
    unflushed_chunks = 0
    stop_file = data / "bridge/stop"
    session_file = data / "bridge/session.db"
    chunks: Queue[bytes] = Queue(maxsize=LOG_QUEUE_SIZE)
    counters = LogCounters()
    done = threading.Event()
    writer = threading.Thread(
        target=log_writer, args=(data / "logs/bridge.log", chunks, done, counters), daemon=True
    )
    writer.start()

    def emit_log(chunk: bytes) -> None:
        enqueue_log(chunks, chunk, counters)

    def publish(state: str, *, pid: int | None = None, retry_at: str | None = None):
        now = time.time()
        while restarts and restarts[0] <= now - 3600:
            restarts.popleft()
        write_atomic(data / "supervisor.json", {
            "state": state, "child_pid": pid, "restarts_1h": len(restarts),
            "last_exit_code": code, "next_start_at": retry_at, "heartbeat_at": iso(now),
            "supervisor_id": supervisor_id, "log_drain_incomplete": drain_incomplete,
            "log_unflushed_chunks": unflushed_chunks,
            **counters.snapshot(),
        })

    while not STOP.is_set():
        if stop_file.exists():
            try:
                reason = json.loads(stop_file.read_text()).get("reason")
            except (OSError, ValueError, AttributeError):
                reason = None
            publish(reason if reason == "stream_replaced" else "logged_out")
            STOP.wait(min(tick, HEARTBEAT))
            continue
        if pairing_in_progress(data / "bridge/lock"):
            publish("pairing")
            STOP.wait(min(tick, HEARTBEAT))
            continue
        if not session_file.is_file() or not (data / "config.json").is_file():
            publish("not_paired")
            STOP.wait(min(tick, HEARTBEAT))
            continue

        started = time.monotonic()
        code = run_child(data, binary, tick, publish, emit_log)
        if code in TERMINAL:
            write_atomic(stop_file, {"reason": TERMINAL[code], "at": iso()})
            publish(TERMINAL[code])
            continue
        if STOP.is_set():
            break
        if code in (3, 11):
            publish("pairing" if code == 3 else "not_paired")
            STOP.wait(min(tick, HEARTBEAT))
            continue
        if time.monotonic() - started >= 600:
            delay = base
        if code:
            restarts.append(time.time())
        retry_at = iso(time.time() + delay)
        deadline = time.monotonic() + delay
        while not STOP.is_set():
            publish("backoff", retry_at=retry_at)
            remaining = deadline - time.monotonic()
            if remaining <= HEARTBEAT:
                STOP.wait(max(0, remaining))
                break
            STOP.wait(HEARTBEAT)
        delay = min(delay * 2, base * 30)
    done.set()
    writer.join(timeout=0.5)
    unflushed_chunks = chunks.qsize()
    drain_incomplete = writer.is_alive() or unflushed_chunks > 0
    publish("stopping")


def main() -> None:
    os.umask(0o077)
    data = Path(os.environ.get("WA_DATA_DIR", "/zeroclaw-data/whatsapp"))
    if not data.is_dir():
        return
    (data / "logs").mkdir(exist_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: STOP.set())
    tick = float(os.environ.get("WA_SUPERVISOR_TICK", "15"))
    base = float(os.environ.get("WA_BACKOFF_BASE", "30"))
    if not 0 < tick < float("inf") or not 0 < base < float("inf"):
        raise SystemExit("invalid WhatsApp supervisor timings")
    loop(data, os.environ.get("WA_BRIDGE_BIN", "whatsapp-bridge"), tick, base)


if __name__ == "__main__":
    main()
