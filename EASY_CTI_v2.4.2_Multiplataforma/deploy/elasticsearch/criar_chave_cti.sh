#!/usr/bin/env bash
# CTI v2.4.0 — cria a API key de MENOR PRIVILÉGIO para o CTI (somente índices cti-*), usando o usuário elastic.
# Uso: ./criar_chave_cti.sh [app|init]   (app = uso diário; init = storage-init/migração, mais permissões)
# A senha do elastic é pedida sem eco e não fica gravada. Copie o campo "encoded" para o cofre do CTI como ELASTICSEARCH_API_KEY.
set -euo pipefail
cd "$(dirname "$0")"
MODE="${1:-app}"
ES_URL="${ES_URL:-https://127.0.0.1:9200}"
CA="${CA:-certs/ca/ca.crt}"
PREFIX="${CTI_ES_INDEX_PREFIX:-cti-}"
[ -f "$CA" ] || { echo "CA não encontrada em $CA (rode docker compose up -d primeiro)"; exit 1; }
read -r -s -p "Senha do usuário elastic: " PW; echo
if [ "$MODE" = "init" ]; then
  BODY='{"name":"cti-init","expiration":"1d","role_descriptors":{"cti_init":{"cluster":["monitor","manage_ilm","manage_index_templates"],"indices":[{"names":["'"$PREFIX"'*"],"privileges":["create_index","manage","read","write","view_index_metadata","maintenance"]}]}}}'
else
  BODY='{"name":"cti-app","role_descriptors":{"cti_app":{"cluster":["monitor"],"indices":[{"names":["'"$PREFIX"'*"],"privileges":["read","write","view_index_metadata","maintenance"]},{"names":["'"$PREFIX"'audit-*"],"privileges":["create_doc"]}]}}}'
fi
curl -sS --fail --cacert "$CA" -u "elastic:$PW" -H "Content-Type: application/json" -X POST "$ES_URL/_security/api_key" -d "$BODY"
echo
echo "Copie o valor de \"encoded\" para o cofre do CTI (Configurações › Gerenciar credencial › ELASTICSEARCH_API_KEY)."
