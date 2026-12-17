#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEEP_ENV=false
[[ "${1:-}" == "--help" || "${1:-}" == "-h" ]] && { echo "Uso: ./scripts/migrate_ubuntu.sh CAMINHO_VERSAO_ANTERIOR [--keep-current-env]"; exit 0; }
SOURCE="${1:?Informe a pasta da instalação anterior}"
shift || true
[[ "${1:-}" == "--keep-current-env" ]] && KEEP_ENV=true
SOURCE="$(cd "$SOURCE" && pwd)"
[[ "$SOURCE" != "$ROOT" ]] || { echo "A origem precisa ser diferente da pasta atual" >&2; exit 1; }
[[ -d "$SOURCE/data" ]] || { echo "A origem não contém a pasta data" >&2; exit 1; }
for name in api dashboard; do
  file="$ROOT/run/$name.pid"
  if [[ -f "$file" ]] && kill -0 "$(cat "$file")" 2>/dev/null; then echo "Pare o CTI atual antes da migração" >&2; exit 1; fi
done
stamp="$(date +%Y%m%d-%H%M%S)"; backup="$ROOT/backups/migration-$stamp"
mkdir -p "$backup" "$ROOT/data"
[[ -d "$ROOT/data" ]] && cp -a "$ROOT/data" "$backup/"
[[ -f "$ROOT/.env" ]] && cp -a "$ROOT/.env" "$backup/"
cp -a "$SOURCE/data/." "$ROOT/data/"
$KEEP_ENV || { [[ ! -f "$SOURCE/.env" ]] || cp -a "$SOURCE/.env" "$ROOT/.env"; }
chmod 700 "$ROOT/data" "$ROOT/backups" "$backup"
[[ ! -f "$ROOT/.env" ]] || chmod 600 "$ROOT/.env"
find "$ROOT/data" -type f -exec chmod 600 {} +
echo "Migração concluída. Backup anterior: $backup"
echo "Execute ./install_ubuntu.sh e depois ./start_ubuntu.sh."
