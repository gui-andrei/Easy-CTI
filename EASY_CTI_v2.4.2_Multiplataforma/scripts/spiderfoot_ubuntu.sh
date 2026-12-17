#!/usr/bin/env bash
# Auxiliar OPCIONAL do CTI (desde a v2.2.0): instala e executa o SpiderFoot 4.0 em pasta e ambiente virtual
# próprios, sempre vinculado a 127.0.0.1. O CTI funciona normalmente sem o SpiderFoot.
set -Eeuo pipefail
umask 077
SF_DIR="${SPIDERFOOT_DIR:-$HOME/cti-spiderfoot}"
SF_VERSION="${SPIDERFOOT_VERSION:-v4.0}"
SF_LISTEN="${SPIDERFOOT_LISTEN:-127.0.0.1:5001}"
SF_REPO="https://github.com/smicallef/spiderfoot.git"
SF_IMAGE="cti-spiderfoot:4.0"
PID_FILE="$SF_DIR/spiderfoot.pid"
LOG_FILE="$SF_DIR/spiderfoot.log"

usage() {
  cat <<TXT
Uso: ./scripts/spiderfoot_ubuntu.sh <install|start|stop|status|docker>
  install  clona o SpiderFoot ${SF_VERSION} em ${SF_DIR}/app e cria ${SF_DIR}/venv
  start    inicia em ${SF_LISTEN} (somente loopback)
  stop     encerra o processo iniciado por este script
  status   mostra PID e testa /ping
  docker   alternativa: constrói a imagem do repositório e publica apenas em 127.0.0.1
Variáveis: SPIDERFOOT_DIR, SPIDERFOOT_VERSION, SPIDERFOOT_LISTEN (127.0.0.1:PORTA ou localhost:PORTA)
TXT
}

[[ "$SF_LISTEN" =~ ^(127\.0\.0\.1|localhost):([0-9]{2,5})$ ]] || {
  echo "SPIDERFOOT_LISTEN deve ser 127.0.0.1:PORTA ou localhost:PORTA (exposição remota bloqueada)." >&2; exit 2; }
SF_PORT="${BASH_REMATCH[2]}"
((SF_PORT >= 1024 && SF_PORT <= 65535)) || { echo "Porta inválida: $SF_PORT" >&2; exit 2; }

ping_sf() {
  python3 - "http://127.0.0.1:${SF_PORT}/ping" <<'PY' 2>/dev/null
import json, sys, urllib.request
req = urllib.request.Request(sys.argv[1], headers={"Accept": "application/json"})
with urllib.request.urlopen(req, timeout=3) as r:
    data = json.loads(r.read().decode())
    if not (isinstance(data, list) and data and data[0] == "SUCCESS"):
        raise SystemExit(1)
    print("SpiderFoot", data[1], "respondendo")
PY
}

running() { [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; }

do_install() {
  command -v git >/dev/null || { echo "git não encontrado: sudo apt-get install -y git" >&2; exit 1; }
  command -v python3 >/dev/null || { echo "Python 3 não encontrado" >&2; exit 1; }
  mkdir -p "$SF_DIR"
  if [[ -d "$SF_DIR/app/.git" ]]; then
    echo "SpiderFoot já clonado em $SF_DIR/app"
  else
    git clone --depth 1 --branch "$SF_VERSION" "$SF_REPO" "$SF_DIR/app"
  fi
  python3 -m venv "$SF_DIR/venv"
  "$SF_DIR/venv/bin/python" -m pip install --upgrade pip wheel
  if ! "$SF_DIR/venv/bin/python" -m pip install --requirement "$SF_DIR/app/requirements.txt"; then
    echo "[AVISO] Dependências do SpiderFoot 4.0 (2022) falharam neste Python. Use Python 3.10/3.11 ou a opção 'docker'." >&2
    exit 1
  fi
  echo "SpiderFoot instalado em $SF_DIR (separado do CTI)."
  echo "No .env do CTI: CTI_SPIDERFOOT_ENABLED=true e CTI_SPIDERFOOT_URL=http://127.0.0.1:${SF_PORT}"
}

do_start() {
  [[ -x "$SF_DIR/venv/bin/python" && -f "$SF_DIR/app/sf.py" ]] || { echo "Execute primeiro: $0 install" >&2; exit 1; }
  if running; then echo "SpiderFoot já em execução (PID $(cat "$PID_FILE"))."; ping_sf || true; return; fi
  (cd "$SF_DIR/app" && nohup "$SF_DIR/venv/bin/python" sf.py -l "$SF_LISTEN" >>"$LOG_FILE" 2>&1 & echo $! >"$PID_FILE")
  for _ in $(seq 1 30); do
    if ping_sf; then echo "Interface: http://127.0.0.1:${SF_PORT} · log: $LOG_FILE"; return; fi
    sleep 1
  done
  echo "SpiderFoot não respondeu em 30 s; consulte $LOG_FILE" >&2; exit 1
}

do_stop() {
  if running; then kill "$(cat "$PID_FILE")"; rm -f "$PID_FILE"; echo "SpiderFoot encerrado."; else echo "SpiderFoot não está em execução por este script."; rm -f "$PID_FILE"; fi
}

do_status() {
  if running; then echo "PID $(cat "$PID_FILE") ativo"; else echo "PID não registrado ou obsoleto"; fi
  ping_sf || { echo "SpiderFoot indisponível em 127.0.0.1:${SF_PORT}"; return 1; }
}

do_docker() {
  command -v docker >/dev/null || { echo "Docker não encontrado." >&2; exit 1; }
  command -v git >/dev/null || { echo "git não encontrado." >&2; exit 1; }
  mkdir -p "$SF_DIR"
  [[ -d "$SF_DIR/app/.git" ]] || git clone --depth 1 --branch "$SF_VERSION" "$SF_REPO" "$SF_DIR/app"
  docker build -t "$SF_IMAGE" "$SF_DIR/app"
  docker rm -f cti-spiderfoot >/dev/null 2>&1 || true
  docker run -d --name cti-spiderfoot --restart unless-stopped -p "127.0.0.1:${SF_PORT}:5001" "$SF_IMAGE"
  echo "Contêiner publicado somente em 127.0.0.1:${SF_PORT}."
}

case "${1:-}" in
  install) do_install ;;
  start) do_start ;;
  stop) do_stop ;;
  status) do_status ;;
  docker) do_docker ;;
  -h|--help|"") usage ;;
  *) echo "Ação desconhecida: $1" >&2; usage; exit 2 ;;
esac
