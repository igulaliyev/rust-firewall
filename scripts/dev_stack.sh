#!/usr/bin/env bash
# Автоматический запуск и управление локальным стеком Rust NGFW Web UI
# (firewall-agent + firewall-agent --telemetry + firewall-api).
#
# - Хранит состояние постоянно в ~/.local/state/rust-firewall-dev (переживает перезагрузку).
# - Однократно мигрирует существующий OOBE/TLS/keystore из /tmp/fw-dev без потери аккаунта.
# - При доступном systemd --user устанавливает и включает юниты автозапуска (default.target).
# - При отсутствии systemd --user работает в фоновом PID-режиме (nohup + логи).

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_BASE_DIR="${HOME}/.local/state/rust-firewall-dev"
BASE_DIR="${FW_DEV_BASE_DIR:-${DEFAULT_BASE_DIR}}"
if [ -n "${FW_API_LISTEN:-}" ]; then
  LISTEN_ADDR="${FW_API_LISTEN}"
elif [ -f /proc/net/if_inet6 ]; then
  LISTEN_ADDR="[::]:8443"
else
  LISTEN_ADDR="0.0.0.0:8443"
fi
LISTEN_PORT="${LISTEN_ADDR##*:}"
ENV_FILE="${BASE_DIR}/dev.env"
UNIT_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
CARGO_BIN_DIR="${HOME}/.cargo/bin"

if [ -d "${CARGO_BIN_DIR}" ] && [[ ":${PATH}:" != *":${CARGO_BIN_DIR}:"* ]]; then
  export PATH="${CARGO_BIN_DIR}:${PATH}"
fi

# Автоматическое определение user-шины systemd для неинтерактивных оболочек/SSH
CURRENT_UID="$(id -u)"
if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/${CURRENT_UID}" ]; then
  export XDG_RUNTIME_DIR="/run/user/${CURRENT_UID}"
fi
if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] && [ -S "/run/user/${CURRENT_UID}/bus" ]; then
  export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${CURRENT_UID}/bus"
fi

FORCE_BUILD=0
FOLLOW_LOGS=0
CMD="up"

for arg in "$@"; do
  case "${arg}" in
    up|start|down|stop|restart|rebuild|status|logs|autostart-disable|help|-h|--help)
      CMD="${arg}"
      ;;
    --build)
      FORCE_BUILD=1
      ;;
    -f|--follow)
      FOLLOW_LOGS=1
      ;;
    *)
      echo "Неизвестный аргумент: ${arg}" >&2
      echo "Использование: $0 [up|down|restart|rebuild|status|logs|autostart-disable] [--build] [-f|--follow]" >&2
      exit 2
      ;;
  esac
done

systemd_available() {
  if [ "${FW_NO_SYSTEMD:-0}" = "1" ]; then
    return 1
  fi
  if [ "${BASE_DIR}" != "${DEFAULT_BASE_DIR}" ]; then
    return 1
  fi
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl --user show-environment >/dev/null 2>&1
}

is_owned_by_me() {
  local p="$1"
  [ -e "${p}" ] && [ ! -L "${p}" ] && [ "$(stat -c '%u' "${p}")" = "${CURRENT_UID}" ]
}

detect_lan_ips() {
  if command -v ip >/dev/null 2>&1; then
    ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); if (a[1] != "") print a[1]}'
  fi
}

build_dev_extra_origins() {
  local origins=()
  local ip4
  while IFS= read -r ip4; do
    [ -z "${ip4}" ] && continue
    origins+=("https://${ip4}:${LISTEN_PORT}" "https://${ip4}")
  done < <(detect_lan_ips)
  local host_name
  host_name="$(hostname 2>/dev/null || true)"
  if [ -n "${host_name}" ]; then
    origins+=("https://${host_name}:${LISTEN_PORT}" "https://${host_name}")
  fi
  local IFS=,
  echo "${origins[*]}"
}

ensure_state_and_env() {
  mkdir -p \
    "${BASE_DIR}/state" \
    "${BASE_DIR}/api-state" \
    "${BASE_DIR}/logs" \
    "${BASE_DIR}/run/sshd" \
    "${BASE_DIR}/run/config" \
    "${BASE_DIR}/run/secrets" \
    "${BASE_DIR}/run/rosenpass"
  chmod 700 "${BASE_DIR}" "${BASE_DIR}/state" "${BASE_DIR}/api-state" "${BASE_DIR}/logs" "${BASE_DIR}/run"

  # Бесшовная однократная миграция из временного /tmp/fw-dev (сохраняем OOBE, TOTP, TLS-сертификат и keystore)
  if [ "${BASE_DIR}" = "${DEFAULT_BASE_DIR}" ]; then
    if [ ! -f "${BASE_DIR}/api-state/auth_store.json" ] && is_owned_by_me "/tmp/fw-dev/api-state"; then
      cp -a /tmp/fw-dev/api-state/. "${BASE_DIR}/api-state/"
      echo "[dev-stack] Мигрирован api-state (OOBE/TOTP/TLS) из /tmp/fw-dev/api-state -> ${BASE_DIR}/api-state"
    fi
    if [ ! -d "${BASE_DIR}/state/keystore" ] && is_owned_by_me "/tmp/fw-dev/state/keystore"; then
      cp -a /tmp/fw-dev/state/. "${BASE_DIR}/state/"
      echo "[dev-stack] Мигрирован state/keystore из /tmp/fw-dev/state -> ${BASE_DIR}/state"
    fi
  fi

  local extra_origins
  extra_origins="$(build_dev_extra_origins)"

  local tmp_env="${ENV_FILE}.tmp.$$"
  umask 077
  cat >"${tmp_env}" <<EOF
FW_DEV_MOCK_DATAPLANE=1
FW_STATE_DIR=${BASE_DIR}/state
FW_API_STATE_DIR=${BASE_DIR}/api-state
FW_AGENT_SOCK=${BASE_DIR}/run/agent.sock
FW_PRIVILEGED_SOCK=${BASE_DIR}/run/privileged.sock
FW_API_MTLS_SOCK=${BASE_DIR}/run/api-mtls.sock
FW_BOOTSTRAP_TOKEN_PATH=${BASE_DIR}/run/bootstrap.token
FW_SSHD_RUNTIME_DIR=${BASE_DIR}/run/sshd
FW_RUNTIME_CONFIG_DIR=${BASE_DIR}/run/config
FIREWALL_SECRETS_DIR=${BASE_DIR}/run/secrets
FIREWALL_ROSENPASS_DIR=${BASE_DIR}/run/rosenpass
FIREWALL_BIRD_CONF=${BASE_DIR}/run/config/bird.conf
FIREWALL_HA_CONFIG=${BASE_DIR}/run/config/ha-config.json
FIREWALL_HA_STATUS=${BASE_DIR}/run/ha-status.json
FIREWALL_TI_STATUS=${BASE_DIR}/run/ti-status.json
FIREWALL_TI_CIDRS_SNAPSHOT=${BASE_DIR}/run/ti-cidrs.json
FIREWALL_L7_GUARD_HANDOFF_SOCK=${BASE_DIR}/run/nfq-handoff.sock
FW_TELEMETRY_SOCK=${BASE_DIR}/run/l7-guard.sock
FW_TELEMETRY_METRICS=${BASE_DIR}/run/metrics.json
FW_UI_DIST_DIR=${REPO_DIR}/ui/gateway-ui/dist
FW_API_LISTEN=${LISTEN_ADDR}
FW_DEV_EXTRA_ORIGINS=${extra_origins}
EOF
  mv -f "${tmp_env}" "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"
}

ensure_binaries() {
  local need_ui=0
  local need_bins=0

  if [ "${FORCE_BUILD}" = "1" ] || [ ! -f "${REPO_DIR}/ui/gateway-ui/dist/app.js" ]; then
    need_ui=1
  fi
  if [ "${FORCE_BUILD}" = "1" ] \
    || [ ! -x "${REPO_DIR}/target/debug/firewall-agent" ] \
    || [ ! -x "${REPO_DIR}/target/debug/firewall-api" ]; then
    need_bins=1
  fi

  if [ "${need_ui}" = "1" ]; then
    echo "[dev-stack] Сборка Web UI (just ui-build)..."
    (cd "${REPO_DIR}" && just ui-build)
  fi
  if [ "${need_bins}" = "1" ]; then
    echo "[dev-stack] Сборка firewall-agent и firewall-api (dev-mock-hsm)..."
    (cd "${REPO_DIR}" && CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}" cargo build -p firewall-agent -p firewall-api --features firewall-agent/dev-mock-hsm)
  fi
}

install_systemd_units() {
  mkdir -p "${UNIT_DIR}"

  cat >"${UNIT_DIR}/rust-firewall-agent.service" <<EOF
[Unit]
Description=Rust NGFW Control Plane Agent (Local Dev)
PartOf=rust-firewall-dev.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStartPre=/usr/bin/mkdir -p ${BASE_DIR}/state ${BASE_DIR}/api-state ${BASE_DIR}/run/sshd ${BASE_DIR}/run/config ${BASE_DIR}/run/secrets ${BASE_DIR}/run/rosenpass
ExecStart=${REPO_DIR}/target/debug/firewall-agent
Restart=on-failure
RestartSec=1s

[Install]
WantedBy=rust-firewall-dev.target
EOF

  cat >"${UNIT_DIR}/rust-firewall-telemetry.service" <<EOF
[Unit]
Description=Rust NGFW RAM Telemetry Collector (Local Dev)
PartOf=rust-firewall-dev.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStartPre=/usr/bin/mkdir -p ${BASE_DIR}/run
ExecStart=${REPO_DIR}/target/debug/firewall-agent --telemetry
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=rust-firewall-dev.target
EOF

  cat >"${UNIT_DIR}/rust-firewall-api.service" <<EOF
[Unit]
Description=Rust NGFW Web UI & HTTPS API (Local Dev)
PartOf=rust-firewall-dev.target
Requires=rust-firewall-agent.service
After=rust-firewall-agent.service

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
ExecStartPre=/usr/bin/mkdir -p ${BASE_DIR}/api-state ${BASE_DIR}/run
ExecStart=${REPO_DIR}/target/debug/firewall-api
Restart=on-failure
RestartSec=1s

[Install]
WantedBy=rust-firewall-dev.target
EOF

  cat >"${UNIT_DIR}/rust-firewall-dev.target" <<EOF
[Unit]
Description=Rust NGFW Local Dev Stack (agent + telemetry + Web UI API)
Wants=rust-firewall-agent.service rust-firewall-telemetry.service rust-firewall-api.service

[Install]
WantedBy=default.target
EOF
}

pid_is_alive() {
  local pidfile="$1"
  [ -f "${pidfile}" ] || return 1
  local pid
  pid="$(cat "${pidfile}" 2>/dev/null || true)"
  [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null
}

stop_pidfile() {
  local pidfile="$1"
  if [ -f "${pidfile}" ]; then
    local pid
    pid="$(cat "${pidfile}" 2>/dev/null || true)"
    if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
      kill -TERM "${pid}" 2>/dev/null || true
      local i
      for i in $(seq 1 25); do
        if ! kill -0 "${pid}" 2>/dev/null; then
          break
        fi
        sleep 0.2
      done
      if kill -0 "${pid}" 2>/dev/null; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
    fi
    rm -f "${pidfile}"
  fi
}

stop_pid_daemons() {
  stop_pidfile "${BASE_DIR}/run/api.pid"
  stop_pidfile "${BASE_DIR}/run/telemetry.pid"
  stop_pidfile "${BASE_DIR}/run/agent.pid"

  # При работе со стандартным стеком дополнительно останавливаем старые ручные процессы текущего пользователя
  if [ "${BASE_DIR}" = "${DEFAULT_BASE_DIR}" ]; then
    pkill -TERM -u "${CURRENT_UID}" -x firewall-api 2>/dev/null || true
    pkill -TERM -u "${CURRENT_UID}" -x firewall-agent 2>/dev/null || true
    local i
    for i in $(seq 1 25); do
      if ! pgrep -u "${CURRENT_UID}" -x firewall-api >/dev/null 2>&1 \
        && ! pgrep -u "${CURRENT_UID}" -x firewall-agent >/dev/null 2>&1; then
        break
      fi
      sleep 0.2
    done
  fi
}

probe_https_ready() {
  if command -v curl >/dev/null 2>&1; then
    curl -ksf --max-time 2 \
      --resolve "localhost:${LISTEN_PORT}:127.0.0.1" \
      "https://localhost:${LISTEN_PORT}/index.html" >/dev/null 2>&1
    return $?
  fi
  python3 - "${LISTEN_PORT}" <<'PY' >/dev/null 2>&1
import ssl, sys, urllib.request
port = int(sys.argv[1])
ctx = ssl._create_unverified_context()
req = urllib.request.Request(f"https://127.0.0.1:{port}/index.html", headers={"Host": f"localhost:{port}"})
with urllib.request.urlopen(req, context=ctx, timeout=2) as resp:
    sys.exit(0 if resp.status == 200 else 1)
PY
}

wait_healthy() {
  local i
  for i in $(seq 1 50); do
    if [ -S "${BASE_DIR}/run/agent.sock" ] && probe_https_ready; then
      return 0
    fi
    sleep 0.2
  done
  echo "[dev-stack] ОШИБКА: веб-панель на https://localhost:${LISTEN_PORT} не ответила за 10с." >&2
  if systemd_available; then
    journalctl --user -u rust-firewall-agent.service -u rust-firewall-api.service -n 30 --no-pager >&2 || true
  else
    tail -n 30 "${BASE_DIR}/logs/agent.log" "${BASE_DIR}/logs/api.log" >&2 || true
  fi
  return 1
}

start_pid_daemons() {
  set -a
  # shellcheck disable=SC1090
  . "${ENV_FILE}"
  set +a

  if ! pid_is_alive "${BASE_DIR}/run/agent.pid"; then
    nohup "${REPO_DIR}/target/debug/firewall-agent" \
      >>"${BASE_DIR}/logs/agent.log" 2>&1 </dev/null &
    echo $! >"${BASE_DIR}/run/agent.pid"
  fi

  local i
  for i in $(seq 1 25); do
    [ -S "${BASE_DIR}/run/agent.sock" ] && break
    sleep 0.2
  done

  if ! pid_is_alive "${BASE_DIR}/run/telemetry.pid"; then
    nohup "${REPO_DIR}/target/debug/firewall-agent" --telemetry \
      >>"${BASE_DIR}/logs/telemetry.log" 2>&1 </dev/null &
    echo $! >"${BASE_DIR}/run/telemetry.pid"
  fi

  if ! pid_is_alive "${BASE_DIR}/run/api.pid"; then
    nohup "${REPO_DIR}/target/debug/firewall-api" \
      >>"${BASE_DIR}/logs/api.log" 2>&1 </dev/null &
    echo $! >"${BASE_DIR}/run/api.pid"
  fi
}

print_summary() {
  echo ""
  echo "=== Rust NGFW Local Dev Stack ==="
  local lan_ip
  while IFS= read -r lan_ip; do
    [ -z "${lan_ip}" ] && continue
    echo "  URL по сети:  https://${lan_ip}:${LISTEN_PORT}  (напрямую без SSH-туннеля)"
  done < <(detect_lan_ips)
  echo "  URL локально: https://localhost:${LISTEN_PORT}  (на сервере или через SSH/IDE проброс порта)"
  echo "  Слушает:      ${LISTEN_ADDR}"
  echo "  Хранилище:    ${BASE_DIR}"
  if systemd_available; then
    local en
    en="$(systemctl --user is-enabled rust-firewall-dev.target 2>/dev/null || echo 'disabled')"
    echo "  Менеджер:     systemd --user (автозапуск: ${en})"
    echo "  Сервисы:      agent=$(systemctl --user is-active rust-firewall-agent.service 2>/dev/null || true), telemetry=$(systemctl --user is-active rust-firewall-telemetry.service 2>/dev/null || true), api=$(systemctl --user is-active rust-firewall-api.service 2>/dev/null || true)"
  else
    echo "  Менеджер:     фоновые процессы (логи: ${BASE_DIR}/logs/)"
    echo "  PID:          agent=$(cat "${BASE_DIR}/run/agent.pid" 2>/dev/null || echo '-'), telemetry=$(cat "${BASE_DIR}/run/telemetry.pid" 2>/dev/null || echo '-'), api=$(cat "${BASE_DIR}/run/api.pid" 2>/dev/null || echo '-')"
  fi
  if probe_https_ready; then
    echo "  HTTPS статус: OK (200 /index.html)"
  else
    echo "  HTTPS статус: НЕДОСТУПЕН"
  fi
  if [ -f "${BASE_DIR}/api-state/auth_store.json" ]; then
    echo "  OOBE аккаунт: настроен (сохранён в ${BASE_DIR}/api-state/auth_store.json)"
  elif [ -f "${BASE_DIR}/run/bootstrap.token" ]; then
    echo "  OOBE токен:   $(cat "${BASE_DIR}/run/bootstrap.token")"
  else
    echo "  OOBE аккаунт: ожидание инициализации"
  fi
}

cmd_up() {
  ensure_state_and_env
  ensure_binaries

  if systemd_available; then
    install_systemd_units
    systemctl --user daemon-reload
    if ! systemctl --user is-active --quiet rust-firewall-api.service; then
      stop_pid_daemons
    fi
    systemctl --user enable --now rust-firewall-dev.target >/dev/null
    systemctl --user start rust-firewall-agent.service rust-firewall-telemetry.service rust-firewall-api.service
    if command -v loginctl >/dev/null 2>&1; then
      loginctl enable-linger "$(id -un)" >/dev/null 2>&1 || true
    fi
  else
    start_pid_daemons
  fi

  wait_healthy
  print_summary
}

cmd_down() {
  if systemd_available; then
    systemctl --user stop \
      rust-firewall-dev.target \
      rust-firewall-api.service \
      rust-firewall-telemetry.service \
      rust-firewall-agent.service >/dev/null 2>&1 || true
  fi
  stop_pid_daemons
  echo "[dev-stack] Локальный стек Rust NGFW остановлен."
}

cmd_status() {
  print_summary
}

cmd_logs() {
  if systemd_available; then
    if [ "${FOLLOW_LOGS}" = "1" ]; then
      exec journalctl --user -u rust-firewall-agent.service -u rust-firewall-telemetry.service -u rust-firewall-api.service -f
    else
      journalctl --user -u rust-firewall-agent.service -u rust-firewall-telemetry.service -u rust-firewall-api.service -n 80 --no-pager
    fi
  else
    if [ "${FOLLOW_LOGS}" = "1" ]; then
      exec tail -f "${BASE_DIR}/logs/agent.log" "${BASE_DIR}/logs/telemetry.log" "${BASE_DIR}/logs/api.log"
    else
      tail -n 40 "${BASE_DIR}/logs/agent.log" "${BASE_DIR}/logs/telemetry.log" "${BASE_DIR}/logs/api.log" 2>/dev/null || echo "Логи пока пусты."
    fi
  fi
}

cmd_autostart_disable() {
  cmd_down
  if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user disable --now rust-firewall-dev.target >/dev/null 2>&1 || true
  fi
  rm -f \
    "${UNIT_DIR}/rust-firewall-dev.target" \
    "${UNIT_DIR}/rust-firewall-agent.service" \
    "${UNIT_DIR}/rust-firewall-telemetry.service" \
    "${UNIT_DIR}/rust-firewall-api.service"
  if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
  fi
  echo "[dev-stack] Автозапуск systemd --user отключён и юниты удалены."
}

case "${CMD}" in
  up|start)
    cmd_up
    ;;
  down|stop)
    cmd_down
    ;;
  restart)
    cmd_down
    cmd_up
    ;;
  rebuild)
    FORCE_BUILD=1
    cmd_down
    cmd_up
    ;;
  status)
    cmd_status
    ;;
  logs)
    cmd_logs
    ;;
  autostart-disable)
    cmd_autostart_disable
    ;;
  help|-h|--help)
    cat <<EOF
Использование: $0 <команда> [--build] [-f|--follow]

Команды:
  up | start          Запустить стек (и включить автозапуск systemd --user)
  down | stop         Остановить все демоны стека
  restart             Перезапустить стек (добавьте --build для пересборки)
  rebuild             Пересобрать Web UI + бинарники и перезапустить стек
  status              Показать статус сервисов, HTTPS и OOBE
  logs                Показать логи (-f / --follow для потокового вывода)
  autostart-disable   Отключить автозапуск systemd --user и удалить юниты
EOF
    ;;
esac
