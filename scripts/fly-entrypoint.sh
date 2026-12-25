#!/bin/sh
set -eu

# Thin runtime-only entrypoint (Phase 3 of the V3 config-migration project).
#
# Config is NO LONGER patched/migrated here. The native schema_version=3
# templates (config.toml + config.fly.toml.template) carry every setting the
# entrypoint used to inject, and per-user config cutover now lives in
# scripts/gateway_manager.py (WorkspaceBootstrapper.cutover_peruser_config).
# This file only: seeds the template config from secrets on first boot,
# sanitizes a legacy workspace copy, brings up OpenVPN + sidecars, and execs
# the manager.

legacy_config_dir="/zeroclaw-data/.zeroclaw"
legacy_workspace_dir="/zeroclaw-data/workspace"
config_dir="/zeroclaw-data/template/.zeroclaw"
config_file="$config_dir/config.toml"
workspace_dir="/zeroclaw-data/template/workspace"
shared_auth_dir="/zeroclaw-data/shared-auth"
manager_dir="/zeroclaw-data/manager"
workspaces_dir="/zeroclaw-data/workspaces"
template_file="/seed/config.fly.toml.template"
openvpn_log_path="${OPENVPN_LOG_PATH:-/tmp/openvpn.log}"

mkdir -p "$config_dir" "$workspace_dir" "$shared_auth_dir" "$manager_dir" "$workspaces_dir"

vpn_route_ok() {
  ip link show tun0 >/dev/null 2>&1 || return 1
  ip route get 46.4.211.98 2>/dev/null | grep -q ' dev tun0 ' || return 1
  ip route get 195.201.82.13 2>/dev/null | grep -q ' dev tun0 ' || return 1
}

start_openvpn_watchdog() {
  (
    set +e
    failures=0
    restarts=0
    restarts_window_start=$(date +%s)
    restarts_limit=${VPN_WATCHDOG_MAX_RESTARTS:-5}
    restarts_window_secs=${VPN_WATCHDOG_RESTARTS_WINDOW_SECS:-3600}
    cooldown_secs=${VPN_WATCHDOG_COOLDOWN_SECS:-900}
    while true; do
      if vpn_route_ok; then
        failures=0
      else
        failures=$((failures + 1))
        echo "[vpn-watchdog] tun0/routes unhealthy (failures=$failures)" >&2
        if [ "$failures" -ge 3 ]; then
          now=$(date +%s)
          if [ "$((now - restarts_window_start))" -ge "$restarts_window_secs" ]; then
            restarts=0
            restarts_window_start=$now
          fi
          if [ "$restarts" -ge "$restarts_limit" ]; then
            echo "[vpn-watchdog] CRITICAL: ${restarts_limit} restarts in last ${restarts_window_secs}s; backing off ${cooldown_secs}s before next attempt" >&2
            sleep "$cooldown_secs"
            restarts=0
            restarts_window_start=$(date +%s)
            failures=0
            continue
          fi
          restarts=$((restarts + 1))
          echo "[vpn-watchdog] restarting openvpn (restart $restarts/$restarts_limit in window)" >&2
          pkill -x openvpn || true
          sleep 1
          openvpn --config /zeroclaw-data/vpn/client.ovpn --daemon --log "$openvpn_log_path" || echo "[vpn-watchdog] ERROR: openvpn restart command failed" >&2
          failures=0
        fi
      fi
      sleep "${VPN_WATCHDOG_INTERVAL_SECS:-5}"
    done
  ) &
  VPN_WATCHDOG_PID=$!
  echo "[fly-entrypoint] OpenVPN watchdog started (pid=$VPN_WATCHDOG_PID)"
}

start_sidecar_watchdog() {
  # $1 = log name, $2 = script in /usr/local/bin, $3 = port of its /health.
  # The MCP DB sidecar can wedge while its process is still alive: prod
  # 2026-08-25 showed pid up, 1 thread, ~0 CPU, 40 sockets in CLOSE_WAIT and
  # every request (even a plain GET /health) hanging for 42+ minutes, so every
  # DB-backed skill silently timed out until the machine was restarted by hand.
  # /health lives on the same event loop as /mcp, so a hung loop fails it.
  # Restart budget mirrors the OpenVPN watchdog above.
  (
    set +e
    name=$1
    script=$2
    port=$3
    failures=0
    restarts=0
    restarts_window_start=$(date +%s)
    restarts_limit=${MCP_DB_WATCHDOG_MAX_RESTARTS:-5}
    restarts_window_secs=${MCP_DB_WATCHDOG_RESTARTS_WINDOW_SECS:-3600}
    cooldown_secs=${MCP_DB_WATCHDOG_COOLDOWN_SECS:-900}
    probe_timeout=${MCP_DB_WATCHDOG_PROBE_TIMEOUT_SECS:-5}
    while true; do
      if curl -s -m "$probe_timeout" -o /dev/null "http://localhost:$port/health"; then
        failures=0
      else
        failures=$((failures + 1))
        echo "[$name-watchdog] /health unhealthy (failures=$failures)" >&2
        if [ "$failures" -ge 3 ]; then
          now=$(date +%s)
          if [ "$((now - restarts_window_start))" -ge "$restarts_window_secs" ]; then
            restarts=0
            restarts_window_start=$now
          fi
          if [ "$restarts" -ge "$restarts_limit" ]; then
            echo "[$name-watchdog] CRITICAL: ${restarts_limit} restarts in last ${restarts_window_secs}s; backing off ${cooldown_secs}s before next attempt" >&2
            sleep "$cooldown_secs"
            restarts=0
            restarts_window_start=$(date +%s)
            failures=0
            continue
          fi
          restarts=$((restarts + 1))
          echo "[$name-watchdog] restarting $script (restart $restarts/$restarts_limit in window)" >&2
          # TERM is not enough on its own: a process wedged (or stopped) keeps
          # holding the port, and the replacement then cannot bind -- the
          # restart budget burns down while nothing recovers.
          pkill -f "python3 /usr/local/bin/$script" || true
          sleep 2
          pkill -KILL -f "python3 /usr/local/bin/$script" || true
          sleep 1
          python3 "/usr/local/bin/$script" &
          # Give the replacement time to bind before probing again, or the next
          # three probes fail against a still-booting server and spend another
          # restart.
          for _ in $(seq 1 "${MCP_DB_WATCHDOG_READY_WAIT_SECS:-30}"); do
            curl -s -m "$probe_timeout" -o /dev/null "http://localhost:$port/health" && break
            sleep 1
          done
          failures=0
        fi
      fi
      sleep "${MCP_DB_WATCHDOG_INTERVAL_SECS:-30}"
    done
  ) &
  echo "[fly-entrypoint] $1 watchdog started (pid=$!)"
}

copy_sanitized_workspace_template() {
  python3 - "$1" "$2" <<'PY'
from pathlib import Path
import os
import shutil
import sys

src = Path(sys.argv[1])
dst = Path(sys.argv[2])

if not src.exists():
    raise SystemExit(0)

dst.mkdir(parents=True, exist_ok=True)
excluded_dirs = {"memory", "state", "logs", "cron"}
excluded_suffixes = (".db", ".db-shm", ".db-wal")

for path in src.rglob("*"):
    rel = path.relative_to(src)
    if any(part in excluded_dirs for part in rel.parts):
        continue
    if path.is_file() and path.name.endswith(excluded_suffixes):
        continue

    target = dst / rel
    if path.is_dir():
        target.mkdir(parents=True, exist_ok=True)
        continue

    target.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        if target.exists() or target.is_symlink():
            target.unlink()
        target.symlink_to(os.readlink(path))
        continue

    shutil.copy2(path, target)
PY
}

# Legacy single-user -> multi-user template migration: seed the template
# workspace from the old single-user workspace if the template is still empty.
if [ -d "$legacy_workspace_dir" ] && [ -z "$(find "$workspace_dir" -mindepth 1 -maxdepth 1 2>/dev/null | head -n 1)" ]; then
  copy_sanitized_workspace_template "$legacy_workspace_dir" "$workspace_dir"
fi

# Carry forward shared auth profiles (codex OAuth etc.) from the legacy layout.
for auth_file in auth-profiles.json .secret_key; do
  if [ -f "$legacy_config_dir/$auth_file" ] && [ ! -f "$shared_auth_dir/$auth_file" ]; then
    cp "$legacy_config_dir/$auth_file" "$shared_auth_dir/$auth_file"
  fi
done

# (Re)seed the template config from the baked native-V3 template on EVERY boot.
# The config is no longer patched after this — all settings are already in the
# template; only the secret placeholders are substituted here. This MUST run
# unconditionally (not just on first boot): the template config is a derived
# seed (NOT per-user data — per-user configs live under workspaces/ and are
# handled by the manager's marker-gated cutover), so re-seeding it to match the
# deployed image is how a new template (e.g. this V3 migration) actually reaches
# an EXISTING volume. A `[ ! -f ]` gate would skip the update on every upgrade,
# leaving the volume template stale (regression observed on the v3-disk deploy:
# the V3 template never replaced the V1 one, so cutover regenerated V1). Idempotent
# (same baked template + same secrets) and also keeps rotated secrets in sync.
if [ -z "${ZEROCLAW_WEBHOOK_SECRET:-}" ]; then
  echo "ZEROCLAW_WEBHOOK_SECRET is required to initialize Fly runtime config." >&2
  exit 1
fi
sed -e "s|__ZEROCLAW_WEBHOOK_SECRET__|$ZEROCLAW_WEBHOOK_SECRET|g" \
    -e "s|__OPENROUTER_API_KEY__|${OPENROUTER_API_KEY:-}|g" \
    -e "s|__ZEROCLAW_BEARER_TOKEN__|${ZEROCLAW_BEARER_TOKEN:-}|g" \
    -e "s|__CODEMAP_API_KEY__|${CODEMAP_API_KEY:-}|g" \
    -e "s|__CODEMAP_SEMANTIC_API_KEY__|${CODEMAP_SEMANTIC_API_KEY:-}|g" \
    -e "s|__BRAVE_API_KEY__|${BRAVE_API_KEY:-}|g" \
    -e "s|__DATAHUB_GMS_TOKEN__|${DATAHUB_GMS_TOKEN:-}|g" \
    "$template_file" > "$config_file"
chmod 0600 "$config_file"

# Heavy Jira/code-analysis delegates routinely exceed ten minutes. Keep the
# baked one-hour safety cap explicit so an incomplete mirror cannot silently
# restore the old 600s limit on an existing Fly volume.
if ! grep -Eq '^[[:space:]]*agentic_timeout_secs[[:space:]]*=[[:space:]]*3600([[:space:]]*(#.*)?)?$' "$config_file"; then
  echo "Fly runtime config must set delegate.agentic_timeout_secs=3600." >&2
  exit 1
fi

# --- OpenVPN ---
if [ -f /zeroclaw-data/vpn/client.ovpn ] && command -v openvpn > /dev/null 2>&1; then
    openvpn --config /zeroclaw-data/vpn/client.ovpn --daemon --log "$openvpn_log_path"
    for i in $(seq 1 15); do
        ip link show tun0 > /dev/null 2>&1 && break
        sleep 1
    done
    if ip link show tun0 > /dev/null 2>&1; then
        echo "[fly-entrypoint] OpenVPN: tun0 is up"
        if vpn_route_ok; then
            echo "[fly-entrypoint] OpenVPN: prod DB routes use tun0"
        else
            echo "[fly-entrypoint] WARNING: OpenVPN tun0 is up but prod DB routes are not ready"
        fi
        start_openvpn_watchdog
    else
        echo "[fly-entrypoint] WARNING: OpenVPN tun0 did not come up, DB tools will be unavailable"
    fi
fi

# --- MCP DB Server ---
if ip link show tun0 > /dev/null 2>&1; then
    python3 /usr/local/bin/mcp_db_server.py &
    MCP_DB_PID=$!
    MCP_DB_READY=0
    for i in $(seq 1 15); do
        if curl -s "http://localhost:${MCP_DB_PORT:-4000}/health" > /dev/null 2>&1; then
            MCP_DB_READY=1
            break
        fi
        sleep 1
    done
    if [ "$MCP_DB_READY" -eq 1 ]; then
        echo "[fly-entrypoint] MCP DB Server started (pid=$MCP_DB_PID)"
    else
        echo "[fly-entrypoint] WARNING: MCP DB Server started (pid=$MCP_DB_PID) but /health is not healthy"
    fi
    start_sidecar_watchdog mcp-db mcp_db_server.py "${MCP_DB_PORT:-4000}"
fi

# --- MCP Graylog Server — independent of VPN ---
echo "[fly-entrypoint] Starting MCP Graylog Server on port ${GRAYLOG_MCP_PORT:-4001}..."
python3 /usr/local/bin/mcp_graylog.py &
MCP_GRAYLOG_PID=$!
MCP_GRAYLOG_READY=0
for i in $(seq 1 10); do
    if curl -s "http://localhost:${GRAYLOG_MCP_PORT:-4001}/health" > /dev/null 2>&1; then
        MCP_GRAYLOG_READY=1
        break
    fi
    sleep 1
done
if [ "$MCP_GRAYLOG_READY" -eq 1 ]; then
    echo "[fly-entrypoint] MCP Graylog Server started (pid=$MCP_GRAYLOG_PID)"
else
    echo "[fly-entrypoint] WARNING: MCP Graylog Server (pid=$MCP_GRAYLOG_PID) /health not yet OK — cookie may be expired/missing"
fi
start_sidecar_watchdog mcp-graylog mcp_graylog.py "${GRAYLOG_MCP_PORT:-4001}"

echo "[fly-entrypoint] Starting DataHub MCP on 127.0.0.1:${DATAHUB_MCP_PORT:-4002}..."
env -u DATAHUB_GMS_TOKEN LOGURU_LEVEL=WARNING FASTMCP_LOG_LEVEL=WARNING DATAHUB_GMS_URL="${DATAHUB_GMS_URL:-https://datahub.yallasvc.net/api/gms}" DATAHUB_TELEMETRY_ENABLED=false FASTMCP_HOST=127.0.0.1 FASTMCP_PORT="${DATAHUB_MCP_PORT:-4002}" /opt/datahub-mcp/bin/mcp-server-datahub-http &
DATAHUB_MCP_PID=$!
DATAHUB_MCP_READY=0
for i in $(seq 1 20); do
    if curl -s "http://127.0.0.1:${DATAHUB_MCP_PORT:-4002}/health" > /dev/null 2>&1; then
        DATAHUB_MCP_READY=1
        break
    fi
    sleep 1
done
if [ "$DATAHUB_MCP_READY" -eq 1 ]; then
    echo "[fly-entrypoint] DataHub MCP started (pid=$DATAHUB_MCP_PID)"
else
    echo "[fly-entrypoint] WARNING: DataHub MCP (pid=$DATAHUB_MCP_PID) /health not OK — datahub__* tools unavailable"
fi

# --- Lightpanda CDP sidecar (fast read-only parsing engine for agent-browser --cdp) ---
# Shared, stateless, localhost-only. Started like the MCP sidecars; no respawn
# (Chrome path is the fallback if it dies). Plain start-block only — no new shell
# functions/loops (dash + set -eu crash-loop lesson, 2026-05-22). See spec 2026-06-05.
echo "[fly-entrypoint] Starting Lightpanda CDP server on 127.0.0.1:${LIGHTPANDA_PORT:-9222}..."
LIGHTPANDA_DISABLE_TELEMETRY=true lightpanda serve --host 127.0.0.1 --port "${LIGHTPANDA_PORT:-9222}" &
LIGHTPANDA_PID=$!
LIGHTPANDA_READY=0
for i in $(seq 1 10); do
    if curl -s "http://127.0.0.1:${LIGHTPANDA_PORT:-9222}/json/version" > /dev/null 2>&1; then
        LIGHTPANDA_READY=1
        break
    fi
    sleep 1
done
if [ "$LIGHTPANDA_READY" -eq 1 ]; then
    echo "[fly-entrypoint] Lightpanda CDP server started (pid=$LIGHTPANDA_PID)"
else
    echo "[fly-entrypoint] WARNING: Lightpanda (pid=$LIGHTPANDA_PID) /json/version not healthy — parsing falls back to Chrome"
fi

if [ -d /zeroclaw-data/whatsapp ]; then
    python3 /usr/local/bin/whatsapp_bridge_supervisor.py &
    echo "[fly-entrypoint] WhatsApp bridge supervisor started (pid=$!)"
fi

export ZEROCLAW_DATA_ROOT=/zeroclaw-data
exec python3 /usr/local/bin/gateway_manager.py
