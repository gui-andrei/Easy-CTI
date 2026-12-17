# Elasticsearch 8.x + Kibana de laboratório para o CTI (v2.4.0)

Instância **própria do CTI**, nó único, **segurança e TLS ligados**, publicada **somente em 127.0.0.1**. Para uso pessoal/laboratório; para produção veja `docs/ELASTICSEARCH.md` (instalação nativa, heap, backup).

> **Versão:** `STACK_VERSION=8.15.3` em `.env.example`. **Confira o patch 8.x mais recente antes de usar** e ajuste o valor.
> **Licença:** Elasticsearch/Kibana sob Elastic License 2.0 (ELv2), SSPL ou AGPL v3 — gratuitos para uso pessoal/interno. Revise a licença se o CTI for distribuído a terceiros ou oferecido como serviço.

## Requisitos

* Docker Engine 24+ com o plugin `docker compose`.
* ~4 GB de RAM livres (Elasticsearch 2 GB com heap de 1 GB + Kibana 1 GB). Em Linux: `sudo sysctl -w vm.max_map_count=262144` (permanente em `/etc/sysctl.d/99-elasticsearch.conf`).

## Subir

```bash
cd deploy/elasticsearch
cp .env.example .env && chmod 600 .env      # troque TODAS as senhas
docker compose up -d                          # setup gera a CA e os certificados em ./certs
docker compose ps                             # es01 e kibana "healthy" (1–3 min)
curl --cacert certs/ca/ca.crt -u elastic https://127.0.0.1:9200   # pede a senha do elastic
```

Kibana: <http://127.0.0.1:5601> (usuário `elastic`). A pasta `certs/` contém a chave privada da CA: **não copie, não versione, não compartilhe** (o pacote do CTI nunca a inclui).

## Ligar o CTI

1. Crie a API key de menor privilégio (somente índices `cti-*`):
   ```bash
   ./criar_chave_cti.sh init    # chave temporária (1 dia) para storage-init e migração
   ./criar_chave_cti.sh app     # chave de uso diário: monitor + read/write/view_index_metadata/maintenance em cti-*
   ```
   Copie o campo `encoded` para o cofre do CTI como **`ELASTICSEARCH_API_KEY`** (⚙️ Configurações › Gerenciar credencial). Nunca no `.env`.
2. No `.env` do CTI: `CTI_ES_URL=https://127.0.0.1:9200` e `CTI_ES_CA_CERT=<caminho>/deploy/elasticsearch/certs/ca/ca.crt` (TLS continua verificado).
3. Em ⚙️ Configurações › 🗄️ Banco de dados: **Testar conexão** → **Inicializar índices** → **1. Ensaio (dry-run)** → **2. Migrar do SQLite** (ou `python -m cti storage-init --to elasticsearch` e `python -m cti storage-migrate --from sqlite --to elasticsearch --dry-run`).
4. Defina `CTI_STORAGE_BACKEND=elasticsearch` no `.env` do CTI e reinicie. Troque a chave `init` pela `app` no cofre.

## Parar, atualizar, remover

```bash
docker compose stop            # para (dados preservados nos volumes)
docker compose pull && docker compose up -d   # depois de mudar STACK_VERSION (leia as notas de versão da Elastic)
docker compose down            # remove contêineres (volumes ficam)
docker compose down -v         # APAGA os dados do Elasticsearch/Kibana (o SQLite do CTI não é afetado)
```

O `docker-compose.yml` define `action.auto_create_index=-cti-*,+*`: índices do CTI nunca são criados automaticamente com mapeamento dinâmico — só pelo `storage-init`.
