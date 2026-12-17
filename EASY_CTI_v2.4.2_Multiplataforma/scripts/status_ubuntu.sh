#!/usr/bin/env bash
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="$ROOT/.venv/bin/python"
[[ -x "$PY" ]] || { echo "Ambiente não instalado. Execute ./install_ubuntu.sh" >&2; exit 1; }
export PYTHONPATH="$ROOT"
exec "$PY" -m cti status "$@"
