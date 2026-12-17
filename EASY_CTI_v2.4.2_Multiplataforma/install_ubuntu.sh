#!/usr/bin/env bash
set -Eeuo pipefail
trap 'echo "[ERRO] linha $LINENO: instalação interrompida" >&2' ERR
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VALIDATE_ONLY=false
START=false
INSTALL_PD=false
INSTALL_PD_EXTRAS=false
for arg in "$@"; do
  case "$arg" in
    --validate-only) VALIDATE_ONLY=true ;;
    --start) START=true ;;
    --install-projectdiscovery) INSTALL_PD=true ;;
    --install-pd-extras) INSTALL_PD_EXTRAS=true ;;
    -h|--help) echo "Uso: ./install_ubuntu.sh [--validate-only] [--start] [--install-projectdiscovery] [--install-pd-extras]"
               echo "  --install-projectdiscovery  subfinder, dnsx, naabu, httpx, nuclei, tlsx, uncover, asnmap, vulnx e notify"
               echo "  --install-pd-extras         só tlsx, uncover, asnmap, vulnx e notify (v2.4.0)"; exit 0 ;;
    *) echo "Opção desconhecida: $arg" >&2; exit 2 ;;
  esac
done
command -v python3 >/dev/null || { echo "Python 3 não encontrado" >&2; exit 1; }
python3 - <<'PY'
import sys
assert sys.version_info >= (3,10), "Python 3.10+ obrigatório"
print("Python", sys.version.split()[0], "OK")
PY
bash -n "$ROOT/scripts/projectdiscovery_ubuntu.sh"
bash -n "$ROOT/install_ubuntu.sh" "$ROOT/start_ubuntu.sh" "$ROOT/stop_ubuntu.sh" "$ROOT/status_ubuntu.sh" "$ROOT/scripts/start_ubuntu.sh" "$ROOT/scripts/stop_ubuntu.sh" "$ROOT/scripts/status_ubuntu.sh" "$ROOT/scripts/migrate_ubuntu.sh"
PYTHONPATH="$ROOT" python3 -m compileall -q "$ROOT/cti"
if $VALIDATE_ONLY; then
  echo "Pré-validação concluída. Nenhum pacote foi instalado."
  exit 0
fi
if ! grep -qi '^ID=ubuntu' /etc/os-release 2>/dev/null; then
  echo "Este instalador completo exige Ubuntu 22.04/24.04. Use --validate-only em outros Linux." >&2
  exit 1
fi
if [[ $EUID -eq 0 ]]; then
  echo "Execute como usuário comum com acesso a sudo; não execute diretamente como root." >&2
  exit 1
fi
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip ca-certificates curl
python3 -m venv "$ROOT/.venv"
"$ROOT/.venv/bin/python" -m pip install --upgrade pip setuptools wheel
"$ROOT/.venv/bin/python" -m pip install --requirement "$ROOT/requirements.txt"
if [[ -f "$ROOT/.env" ]]; then
  # Migração v1.0.0 -> v1.1.0: banco passa a se chamar data/cti.db
  sed -i -E 's#^CTI_DB_PATH=data/cti_[A-Za-z0-9]+\.db[[:space:]]*$#CTI_DB_PATH=data/cti.db#' "$ROOT/.env"
else
  cp "$ROOT/.env.example" "$ROOT/.env"; chmod 600 "$ROOT/.env"
fi
mkdir -p "$ROOT"/{data,logs,run}
PYTHONPATH="$ROOT" "$ROOT/.venv/bin/python" -m cti init-db >/dev/null
PYTHONPATH="$ROOT" "$ROOT/.venv/bin/python" -m cti doctor --no-port-check
chmod 700 "$ROOT/data" "$ROOT/logs" "$ROOT/run"
chmod 600 "$ROOT/data/cti.db" "$ROOT/.env"
chmod +x "$ROOT"/scripts/*_ubuntu.sh "$ROOT"/*_ubuntu.sh
if $INSTALL_PD; then
  # Opcional: subfinder, dnsx, naabu, httpx, nuclei, tlsx, uncover, asnmap, vulnx e notify (ProjectDiscovery). Nada é executado contra alvos.
  bash "$ROOT/scripts/projectdiscovery_ubuntu.sh" install || echo "[aviso] Ferramentas ProjectDiscovery não instaladas; o CTI funciona sem elas."
elif $INSTALL_PD_EXTRAS; then
  # Opcional (v2.4.0): só tlsx, uncover, asnmap, vulnx e notify. Nada é executado contra alvos.
  bash "$ROOT/scripts/projectdiscovery_ubuntu.sh" install tlsx uncover asnmap vulnx notify || echo "[aviso] Ferramentas não instaladas; o CTI funciona sem elas."
fi
echo "EASY CTI instalado em: $ROOT"
echo "Inicie com: $ROOT/start_ubuntu.sh"
echo "Primeiro acesso ao EASY CTI: abra http://127.0.0.1:8091/ — o próprio dashboard vai pedir para criar o usuário administrador e a senha."
echo "  (alternativa pelo terminal: .venv/bin/python -m cti user-add <usuario> --admin)"
$START && "$ROOT/start_ubuntu.sh"
