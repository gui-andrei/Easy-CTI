#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env_ubuntu.sh"
load_cti_env "$ROOT/.env"
PY="$ROOT/.venv/bin/python"
[[ -x "$PY" ]] || { echo "Ambiente não instalado. Execute ./install_ubuntu.sh" >&2; exit 1; }
API_ONLY=false; DASHBOARD_ONLY=false; TIMEOUT=60; OPEN_BROWSER=true
while (($#)); do
  case "$1" in
    --api-only) API_ONLY=true ;;
    --dashboard-only) DASHBOARD_ONLY=true ;;
    --timeout) shift; TIMEOUT="${1:?Informe os segundos}" ;;
    --no-browser) OPEN_BROWSER=false ;;
    -h|--help) echo "Uso: ./scripts/start_ubuntu.sh [--api-only|--dashboard-only] [--timeout SEGUNDOS] [--no-browser]"; exit 0 ;;
    *) echo "Opção desconhecida: $1" >&2; exit 2 ;;
  esac
  shift
done
$API_ONLY && $DASHBOARD_ONLY && { echo "Use somente --api-only ou --dashboard-only" >&2; exit 2; }
[[ "$TIMEOUT" =~ ^[0-9]+$ ]] && ((TIMEOUT >= 5 && TIMEOUT <= 300)) || { echo "Timeout deve estar entre 5 e 300" >&2; exit 2; }
HOST="${CTI_HOST:-127.0.0.1}"; API_PORT="${CTI_API_PORT:-8091}"; UI_PORT="${CTI_DASHBOARD_PORT:-8506}"
[[ "$API_PORT" != "$UI_PORT" ]] || { echo "CTI_API_PORT e CTI_DASHBOARD_PORT precisam ser diferentes" >&2; exit 1; }
case "$HOST" in 127.0.0.1|localhost|::1) ;; *) [[ "${CTI_ALLOW_REMOTE:-false}" == "true" ]] || { echo "Exposição remota bloqueada" >&2; exit 1; };; esac
START_API=true; START_UI=true
$DASHBOARD_ONLY && START_API=false
$API_ONLY && START_UI=false
[[ "${CTI_START_STREAMLIT:-true}" == "false" ]] && START_UI=false
mkdir -p "$ROOT"/{logs,run,data}
cd "$ROOT"
export PYTHONPATH="$ROOT" CTI_API_URL="http://127.0.0.1:$API_PORT"

url_ok(){
  local url="$1" api="${2:-false}"
  "$PY" - "$url" "$api" <<'PY' >/dev/null 2>&1
import json, sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=2) as r:
    data=r.read()
    if r.status != 200: raise SystemExit(1)
    if sys.argv[2] == 'true' and json.loads(data).get('status') != 'ok': raise SystemExit(1)
PY
}
port_free(){
  "$PY" - "$1" <<'PY' >/dev/null 2>&1
import socket, sys
s=socket.socket(); s.settimeout(.5)
try:
    if s.connect_ex(('127.0.0.1', int(sys.argv[1]))) == 0: raise SystemExit(1)
finally: s.close()
PY
}
wait_url(){
  local url="$1" api="${2:-false}"
  for ((i=0;i<TIMEOUT;i++)); do url_ok "$url" "$api" && return 0; sleep 1; done
  return 1
}
clear_stale_pid(){
  local name="$1" file="$ROOT/run/$1.pid"
  [[ -f "$file" ]] || return 0
  local pid; pid="$(cat "$file" 2>/dev/null || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null && return 0
  rm -f "$file"
}
log_tail(){ local f="$ROOT/logs/$1.log"; [[ -f "$f" ]] && { echo "--- $(basename "$f") ---"; tail -n 20 "$f"; }; }
clear_stale_pid api; clear_stale_pid dashboard
API_URL="http://127.0.0.1:$API_PORT/health"; UI_URL="http://127.0.0.1:$UI_PORT/_stcore/health"
API_PID=""; UI_PID=""; API_READY=false; UI_READY=false
url_ok "$API_URL" true && API_READY=true
url_ok "$UI_URL" false && UI_READY=true

if $START_API && ! $API_READY; then
  port_free "$API_PORT" || { echo "Porta da API $API_PORT ocupada. Altere CTI_API_PORT no .env ou encerre o processo." >&2; exit 1; }
  if command -v setsid >/dev/null 2>&1; then
    nohup setsid "$PY" -m uvicorn cti.api:app --host "$HOST" --port "$API_PORT" >"$ROOT/logs/api.log" 2>&1 & API_PID=$!
  else
    nohup "$PY" -m uvicorn cti.api:app --host "$HOST" --port "$API_PORT" >"$ROOT/logs/api.log" 2>&1 & API_PID=$!
  fi
  echo "$API_PID" > "$ROOT/run/api.pid"
elif $START_API; then
  EXPECTED_VERSION="$(tr -d '[:space:]' < "$ROOT/VERSION")"
  RUNNING_VERSION="$("$PY" -c 'import json,sys,urllib.request
try: print(json.load(urllib.request.urlopen(sys.argv[1],timeout=2)).get("version",""))
except Exception: print("")' "$API_URL")"
  if [ "$RUNNING_VERSION" != "$EXPECTED_VERSION" ]; then
    echo "ERRO: outra versão do EASY CTI (${RUNNING_VERSION:-desconhecida}) já está rodando na porta $API_PORT. Esta pasta é a versão $EXPECTED_VERSION." >&2
    echo "Pare a versão antiga (./stop_ubuntu.sh na pasta dela) ou altere CTI_API_PORT no .env." >&2
    exit 1
  fi
  echo "AVISO: API do EASY CTI $EXPECTED_VERSION já responde na porta $API_PORT; reutilizando o processo existente."
fi
if $START_UI && ! $UI_READY; then
  if port_free "$UI_PORT"; then
    if command -v setsid >/dev/null 2>&1; then
      nohup setsid "$PY" -m streamlit run "$ROOT/cti/dashboard.py" --server.address "$HOST" --server.port "$UI_PORT" --server.headless true --server.enableXsrfProtection true --browser.gatherUsageStats false >"$ROOT/logs/dashboard.log" 2>&1 & UI_PID=$!
    else
      nohup "$PY" -m streamlit run "$ROOT/cti/dashboard.py" --server.address "$HOST" --server.port "$UI_PORT" --server.headless true --server.enableXsrfProtection true --browser.gatherUsageStats false >"$ROOT/logs/dashboard.log" 2>&1 & UI_PID=$!
    fi
    echo "$UI_PID" > "$ROOT/run/dashboard.pid"
  else
    echo "AVISO: porta do Streamlit $UI_PORT ocupada; API/HTML continuará disponível." >&2
    START_UI=false
  fi
elif $START_UI; then
  echo "AVISO: Streamlit já responde na porta $UI_PORT; reutilizando o processo existente."
fi

if $START_API && ! wait_url "$API_URL" true; then
  [[ -n "$UI_PID" ]] && kill "$UI_PID" 2>/dev/null || true
  [[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null || true
  rm -f "$ROOT/run/api.pid" "$ROOT/run/dashboard.pid"
  log_tail api
  echo "A API não ficou pronta dentro do tempo limite." >&2; exit 1
fi
$START_API && API_READY=true
if $START_UI; then
  if wait_url "$UI_URL" false; then UI_READY=true
  else
    [[ -n "$UI_PID" ]] && kill "$UI_PID" 2>/dev/null || true
    rm -f "$ROOT/run/dashboard.pid"
    log_tail dashboard
    $DASHBOARD_ONLY && { echo "O Streamlit não ficou pronto dentro do tempo limite." >&2; exit 1; }
    echo "AVISO: Streamlit não iniciou; API e dashboard HTML permanecem disponíveis." >&2
  fi
fi
printf 'Dashboard HTML: http://%s:%s/dashboard\nAPI health:     http://%s:%s/health\nAPI docs:       http://%s:%s/docs\n' "$HOST" "$API_PORT" "$HOST" "$API_PORT" "$HOST" "$API_PORT"
$UI_READY && printf 'Streamlit:      http://%s:%s\n' "$HOST" "$UI_PORT"
# v2.4.1 — primeiro acesso no próprio dashboard: o script NÃO pede usuário nem senha; só avisa (e abre o navegador, se houver).
if $API_READY; then
  FIRST_RUN="$("$PY" -m cti user-status --json 2>/dev/null || true)"
  if [[ "$FIRST_RUN" == *'"needs_bootstrap": true'* && "$FIRST_RUN" == *'"auth_enabled": true'* ]]; then
    SETUP_URL="http://$HOST:$API_PORT/"
    [[ "$HOST" == "::1" ]] && SETUP_URL="http://[::1]:$API_PORT/"
    echo
    echo "Primeiro acesso ao EASY CTI: abra $SETUP_URL — o próprio dashboard vai pedir para criar o usuário administrador e a senha."
    echo "  (alternativa pelo terminal: .venv/bin/python -m cti user-add <usuario> --admin)"
    if $OPEN_BROWSER && [[ -t 1 ]] && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && command -v xdg-open >/dev/null 2>&1; then
      (xdg-open "$SETUP_URL" >/dev/null 2>&1 &) || true
    fi
  fi
fi
