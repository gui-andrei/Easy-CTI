# Elasticsearch 8.x (e OpenSearch 2.x) no CTI — v2.4.0

A partir da v2.4.0 o **Elasticsearch 8.x** é o armazenamento principal recomendado dos **dados de inteligência** do CTI, numa **instância própria do CTI**. O **OpenSearch 2.x** é uma alternativa opcional pela mesma camada (`cti/storage/`). O padrão continua **SQLite** (`CTI_STORAGE_BACKEND=sqlite`) para que o CTI funcione logo após a instalação, sem infraestrutura extra.

> Backend Elasticsearch/OpenSearch da v2.4.0 (entregue na etapa 1). Toda a validação no ambiente de construção usou um **cluster simulado em memória** (testes de contrato) — a validação contra um Elasticsearch/OpenSearch real fica pendente no ambiente-alvo.

## 1. O que vai para o cluster e o que fica no SQLite

| Dados | Onde | Índice (alias de leitura) |
|---|---|---|
| Objetos STIX (observáveis/IOCs, malware, atores, técnicas, vulnerabilidades, vítimas do ransomware.live, relatórios) | cluster | `cti-kb-objects` |
| Relações STIX e *sightings* | cluster | `cti-kb-relationships` |
| Proveniência (relatório → objeto) e aliases | cluster | `cti-kb-provenance`, `cti-kb-aliases` |
| Investigações / histórico de IOCs | cluster | `cti-investigations` |
| Achados ativos (fila "Corrigir primeiro"), varreduras, inventário | cluster | `cti-active-findings`, `cti-active-runs`, `cti-active-run-findings`, `cti-active-assets` |
| **Evidência bruta aparada** (nuclei/httpx/naabu/banners, evidência da postura) | cluster, **retenção curta** | `cti-raw-evidence` (ILM "raw") |
| Postura externa (análises, ativos, achados passivos) | cluster | `cti-posture-scans`, `cti-posture-assets`, `cti-posture-findings` |
| SpiderFoot (escaneamentos e achados) | cluster | `cti-spiderfoot-scans`, `cti-spiderfoot-findings`, `cti-spiderfoot-scan-findings` |
| Shodan (cache de exploits públicos e Honeyscore) | cluster | `cti-shodan` |
| Notícias, menções à marca, vazamentos/dark web | cluster, **retenção configurável** | `cti-news`, `cti-social`, `cti-underground` (ILM "news") |
| Biblioteca YARA | cluster | `cti-yara` |
| **Usuários, sessões, cofre, configurações, auditoria** | **sempre SQLite local** | — (auditoria: espelho opcional `cti-audit`) |

**Por que usuários/sessões/cofre/configurações/auditoria ficam no SQLite?** Precisam de **consistência imediata** e transações curtas (login, bloqueio por tentativas, CSRF, bootstrap do primeiro administrador com `BEGIN IMMEDIATE`, troca de senha que encerra sessões). O Elasticsearch é *near-real-time*: um documento só aparece na busca depois do *refresh* (≈1 s), não há transação entre documentos e a leitura "acabei de gravar" exige `refresh=wait_for`. Para dados de autenticação isso seria um risco; para inteligência é o modelo ideal (busca textual, agregações, retenção, volume). A auditoria pode ser **espelhada** num índice somente-inclusão (`CTI_ES_AUDIT_MIRROR=true`, operação `create`, papel com `create_doc`), sem deixar de existir no SQLite.

## 2. Como os dados chegam ao cluster (consistência)

* **Outbox transacional.** Gatilhos SQLite nas tabelas de inteligência gravam cada inclusão/alteração/exclusão em `storage_outbox` **na mesma transação** da escrita. Logo depois do `commit`, o CTI envia a fila pela API `_bulk` com **`refresh=wait_for`** — a tela que acabou de gravar já encontra o dado na busca global. Os módulos existentes (notícias, postura, SpiderFoot, grafo…) não precisaram ser reescritos.
* **Cluster fora do ar ou cofre bloqueado?** A escrita local continua normal; as mudanças ficam na fila (nada se perde) e seguem na próxima escrita ou no botão **Sincronizar agora** (`POST /api/storage/flush`, `python -m cti storage-flush`). Há espera progressiva (5–60 s) para não atrasar o painel.
* **Ids idempotentes.** `_id` = id STIX (objetos/relações), chave primária da tabela ou SHA-256 da chave composta. Reimportar ou repetir a migração **nunca duplica**.
* **Versionamento externo.** Cada documento leva `version` = sequência do outbox + 1 (`version_type=external_gte`); a migração usa a versão 1. Uma migração antiga **nunca sobrescreve** uma alteração mais nova (o cluster responde 409 e o CTI conta como "já mais novo").
* **Recusas.** Item recusado com 429/5xx volta para a fila; recusa definitiva (ex.: erro de mapeamento) vai para `storage_deadletter` (visível no painel) sem travar a fila.
* **Índices não inicializados** → nada é enviado (o CTI nunca deixa o cluster criar índices dinâmicos); a fila espera o `storage-init`.
* **Leituras.** A busca global, os indicadores por agregação e a busca textual do grafo leem do cluster (o `LIKE '%termo%'` do SQLite foi substituído por `multi_match`/`term`/`wildcard` em campos analisados; em falha do cluster, volta ao SQLite). As demais telas continuam lendo a cópia operacional local, idêntica.

## 3. Índices, mapeamentos, aliases e retenção

* **Mapeamento explícito** (`dynamic: false`): `keyword` × `text` (analisador `cti_text` = standard + lowercase + asciifolding, funciona para português sem *stemming* agressivo), `date`, **`ip`** para IPs (`ignore_malformed`), `nested` para referências externas STIX e portas do inventário, `boolean`/`integer`/`float`. O restante da linha vai em `data` (guardado no `_source`, **não indexado**) para evitar explosão de mapeamento. Campos comuns: `doc_id`, `table`, `synced_at`, `title`, `search_text`, `keywords` (valores exatos: IOC, IP, CVE, hashes), `tlp`, `checksum`.
* **Modelos de índice** (`_index_template/cti-<tipo>-template`) com configurações (1 shard, 0 réplicas em nó único — `CTI_ES_SHARDS`, `CTI_ES_REPLICAS`), mapeamento e alias de leitura.
* **Aliases.** Leitura `cti-<tipo>` e escrita `cti-<tipo>-write` (`is_write_index`). Índices estáticos `cti-<tipo>-v1`: uma reindexação futura cria `-v2`, reindexa e troca os aliases de forma atômica, sem mudar o CTI. Tipos com retenção usam *rollover* (`cti-news-000001`, `-000002`…); atualizações vão para a geração onde o documento já está (sem duplicar entre gerações).
* **Ciclo de vida.** ILM (Elasticsearch) / ISM (OpenSearch): `cti-raw-policy` (evidência bruta, `CTI_ES_RAW_RETENTION_DAYS`, padrão 90 dias) e `cti-news-policy` (notícias/menções/vazamentos, `CTI_ES_NEWS_RETENTION_DAYS`, padrão 365 dias): *hot* com *rollover* (`CTI_ES_ROLLOVER_MAX_AGE`, 30 dias, ou 10 GB por shard primário) → *delete*. A retenção vale no cluster; o SQLite local não é apagado pelo CTI.
* **Evidência bruta aparada** a `CTI_ES_EVIDENCE_MAX_CHARS` (8000) num índice próprio com retenção curta; o achado principal fica sem a evidência volumosa.
* **Paginação** por `search_after` (ordem estável `synced_at` + `doc_id`; `GET /api/storage/browse`, "Carregar mais" da busca global). **Agregações** (`terms`/`filter`) para os indicadores (`GET /api/storage/kpis`).

## 4. Migração SQLite → Elasticsearch/OpenSearch

```bash
python -m cti storage-status                                   # backend, fila, saúde e índices
python -m cti storage-init --to elasticsearch                  # modelos, ILM/ISM e aliases (idempotente)
python -m cti storage-migrate --from sqlite --to elasticsearch --dry-run    # ensaio: contagens por tipo, nada é enviado
python -m cti storage-migrate --from sqlite --to elasticsearch --batch 500  # migra e verifica
python -m cti storage-migrate --from sqlite --to elasticsearch --reset      # reenvia tudo (idempotente)
```

* **Nunca apaga** nada do SQLite. **Idempotente** (ids determinísticos) e **retomável** (ponto de controle por tabela em `storage_migration`; uma falha no meio continua do último lote confirmado).
* Ao final: **verificação** por tabela — contagem de documentos (`_count` por `table`) × linhas esperadas e **checksums de amostra** (documento recalculado do SQLite × `_source` no cluster).
* Itens de notícias/menções/evidência bruta mais antigos que a retenção não são enviados (contados como "fora da retenção").
* As credenciais vêm do cofre: o comando pede a senha do cofre sem eco (`--vault-password-stdin` para automação; `--sem-cofre` para cluster sem autenticação de laboratório).
* No painel: ⚙️ Configurações › 🗄️ **Banco de dados** → **Testar conexão**, **Inicializar índices**, **1. Ensaio (dry-run)**, confirmar e **2. Migrar do SQLite** (progresso por tabela, erros e resultado da verificação). Ações administrativas, auditadas.

Depois da migração: `CTI_STORAGE_BACKEND=elasticsearch` no `.env` e reinicie. Se voltar ao SQLite por um período, o painel avisa "migração recomendada" ao retornar (rode com `--reset`).

## 5. Segurança

* **TLS ligado por padrão** (`CTI_ES_VERIFY_TLS=true`). Use `CTI_ES_CA_CERT` com a CA do cluster. Desligar a verificação exige a opção explícita e mostra aviso permanente no painel, no status e no CLI — nunca em silêncio. `http://` só com `CTI_ES_ALLOW_HTTP=true` e **apenas em loopback**.
* **Credenciais somente no cofre:** `ELASTICSEARCH_API_KEY` (preferida; valor `encoded` ou `id:api_key`) ou `ELASTICSEARCH_CREDENTIALS` (`usuário:senha`). Nunca na URL (recusada), nunca no `.env`, nunca em logs/erros (redação de `Authorization`, `usuário:senha@`, valores do cofre e suas formas base64).
* **Sem SSRF:** a URL vem só do `.env` (`CTI_ES_URL`); nenhuma rota da API aceita URL. Validação: `https`, sem credenciais/consulta/fragmento/caminho; loopback, RFC 1918, CGNAT, link-local e ULA aceitos por ser infraestrutura local; endereço público só com `CTI_ES_ALLOW_REMOTE_URL=true`.
* **Menor privilégio** (script `deploy/elasticsearch/criar_chave_cti.sh`):
  * chave **app** (uso diário): cluster `monitor`; índices `cti-*`: `read`, `write`, `view_index_metadata`, `maintenance`; `cti-audit-*`: `create_doc`;
  * chave **init** (temporária, 1 dia — `storage-init`/migração): cluster `monitor`, `manage_ilm`, `manage_index_templates`; índices `cti-*`: `create_index`, `manage`, `read`, `write`, `view_index_metadata`, `maintenance`.
  * Nunca use o superusuário `elastic` no CTI.
* `action.auto_create_index=-cti-*,+*` no Docker de laboratório (recomendado também na instalação nativa).

## 6. Docker Compose de laboratório

`deploy/elasticsearch/` — Elasticsearch 8.x + Kibana, nó único, segurança e TLS com certificados gerados por um contêiner *setup*, portas **só em 127.0.0.1**, limites de memória (2 GB/heap 1 GB + 1 GB) e volumes persistentes. Versão fixada `8.15.3` — **confira o patch 8.x mais recente antes de usar**. Passo a passo em `deploy/elasticsearch/README.md`.

## 7. Instalação nativa

**Memória:** ~4 GB de RAM recomendados para o CTI + Elasticsearch (+ Kibana opcional). **Heap da JVM:** no máximo 50% da RAM destinada ao Elasticsearch e menos de ~31 GB; `-Xms` = `-Xmx`. Para o CTI pessoal, 1–2 GB de heap bastam. Ajuste em `jvm.options.d/heap.options` (`-Xms1g` / `-Xmx1g`).

### Ubuntu 22.04/24.04 (pacote APT oficial)

```bash
wget -qO - https://artifacts.elastic.co/GPG-KEY-elasticsearch | sudo gpg --dearmor -o /usr/share/keyrings/elasticsearch-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" | \
  sudo tee /etc/apt/sources.list.d/elastic-8.x.list
sudo apt-get update && sudo apt-get install elasticsearch      # anota a senha do elastic exibida na instalação
echo -e "-Xms1g\n-Xmx1g" | sudo tee /etc/elasticsearch/jvm.options.d/heap.options
# /etc/elasticsearch/elasticsearch.yml: network.host: 127.0.0.1  ·  action.auto_create_index: "-cti-*,+*"
sudo systemctl daemon-reload && sudo systemctl enable --now elasticsearch
sudo cp /etc/elasticsearch/certs/http_ca.crt ~/cti-es-ca.crt && sudo chown "$USER" ~/cti-es-ca.crt   # → CTI_ES_CA_CERT
```

### Windows 10/11/Server

1. Baixe o `.zip` do Elasticsearch 8.x em <https://www.elastic.co/downloads/elasticsearch> e confira o SHA-512 publicado.
2. Extraia em `C:\Elastic\elasticsearch-8.x`. Em `config\jvm.options.d\heap.options`: `-Xms1g` e `-Xmx1g`. Em `config\elasticsearch.yml`: `network.host: 127.0.0.1` e `action.auto_create_index: "-cti-*,+*"`.
3. Primeira execução (PowerShell): `.\bin\elasticsearch.bat` — a segurança/TLS é configurada automaticamente; anote a senha do `elastic`. Para serviço: `.\bin\elasticsearch-service.bat install` e `start`.
4. CA: `config\certs\http_ca.crt` → `CTI_ES_CA_CERT=C:\Elastic\elasticsearch-8.x\config\certs\http_ca.crt`.
5. API key: Kibana › Dev Tools ou `curl.exe --cacert ... -u elastic -X POST https://127.0.0.1:9200/_security/api_key` com o corpo do `criar_chave_cti.sh`.

## 8. Licença

O Elasticsearch e o Kibana são distribuídos sob **Elastic License 2.0 (ELv2), SSPL ou AGPL v3** (à escolha, conforme a versão) — **gratuitos para uso pessoal/interno**. Revisão de licença só é necessária se o CTI (com o Elasticsearch embutido) for **distribuído a terceiros** ou **oferecido como serviço**. O OpenSearch é Apache 2.0.

## 9. OpenSearch 2.x (alternativa opcional)

`CTI_STORAGE_BACKEND=opensearch` (ou `--to opensearch`). Mesmas APIs de documento/consulta; diferenças isoladas no backend: **ISM** (`_plugins/_ism/policies`, `plugins.index_state_management.rollover_alias`) no lugar do ILM; credenciais nos mesmos segredos do cofre. Trecho de Compose (laboratório, ajuste a versão e a senha):

```yaml
services:
  opensearch:
    image: opensearchproject/opensearch:2.17.1      # confira o patch 2.x mais recente
    environment:
      - discovery.type=single-node
      - OPENSEARCH_INITIAL_ADMIN_PASSWORD=${OPENSEARCH_INITIAL_ADMIN_PASSWORD}
      - OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g
      - action.auto_create_index=-cti-*,+*
    ports: ["127.0.0.1:9200:9200"]
    mem_limit: 2147483648
    volumes: [osdata:/usr/share/opensearch/data]
volumes:
  osdata:
```

O plugin de segurança do OpenSearch usa certificados de demonstração por padrão — para algo além de laboratório, gere certificados próprios e aponte `CTI_ES_CA_CERT`. O indexador do **Wazuh** é OpenSearch, mas **não** deve ser usado para gravar dados do CTI (a leitura de alertas do Wazuh, prevista na etapa 3, usa um cliente separado, somente leitura).

## 10. API, CLI e painel

| Rota | Uso |
|---|---|
| `GET /api/storage/status?probe=true` | backend atual, destino, TLS, credenciais (sem segredos), fila, migração, saúde, versão, índices, nº de documentos |
| `POST /api/storage/test` (admin) | Testar conexão |
| `POST /api/storage/init` (admin) | Inicializar índices |
| `POST /api/storage/migrate` (admin) | `{"dry_run": true}` → ensaio; `{"dry_run": false, "confirm": true, "batch": 500, "reset": false}` → migração em segundo plano |
| `GET /api/storage/migrate/status` | progresso da migração |
| `POST /api/storage/flush` (admin) | Sincronizar agora |
| `GET /api/storage/kpis` | indicadores por agregação |
| `GET /api/storage/browse?type=&after=` (admin) | documentos de um índice com `search_after` |
| `GET /api/search?q=&types=&after=` | busca global "Buscar em tudo" (409 com SQLite) |

A caixa **Buscar em tudo** (barra superior) fica desabilitada com o SQLite e ativa com o backend de cluster.

## 11. Erros (mensagens em português)

| Situação | Mensagem / código |
|---|---|
| Cluster fora do ar | "Elasticsearch inacessível em …" (502) — a fila guarda as mudanças |
| Certificado | "Falha na verificação TLS … Configure CTI_ES_CA_CERT" (502) |
| 401 | "Credenciais do Elasticsearch recusadas (HTTP 401) … (o cofre precisa estar aberto)" |
| 403 | "Permissão insuficiente … privilégios documentados nos índices cti-*" |
| 429 | "Elasticsearch sobrecarregado (HTTP 429) … reduza CTI_ES_BULK_SIZE" (503; o CTI tenta de novo) |
| 5xx | "Erro interno do Elasticsearch (HTTP 5xx)" |
| Cluster vermelho | "Cluster … em estado VERMELHO" — inicialização recusada (503) |
| Índices ausentes | "Índices do CTI ainda não inicializados … storage-init" |

## 12. Limitações e pendências

* Validação apenas com o **cluster simulado** (contrato). Pendente: Elasticsearch 8.x e OpenSearch 2.x reais (nomes de campos de `_cat`, ISM com `if_seq_no`, desempenho do `_bulk`, ILM em execução).
* As telas legadas leem a cópia operacional do SQLite; leituras nativas no cluster nesta etapa: busca global, indicadores e busca do grafo.
* Rollover de índices estáticos e reindexação `-v1 → -v2` ainda são manuais (documentados acima).

## Limpar pesquisas com o cluster (v2.4.2)

**🔑 Configurações → 🧹 Limpar pesquisas** (ou `python -m cti cleanup`) apaga as categorias escolhidas no SQLite local numa única
transação e, com `CTI_STORAGE_BACKEND=elasticsearch|opensearch`:

* para cada tabela apagada por completo, `POST cti-<tipo>/_delete_by_query?conflicts=proceed&refresh=true` com
  `{"term": {"table": "<tabela>"}}` e `synced_at` ≤ momento da limpeza (mais `cti-raw-evidence` por `source_table` quando os
  achados ativos/passivos saem); o resultado traz a contagem por índice;
* depois do sucesso no cluster, as entradas pendentes do outbox (e da lista de recusados) dessas tabelas são descartadas;
* no grafo com "manter referência MITRE ATT&CK", as exclusões seguem pelo outbox, documento a documento (o ATT&CK fica);
* cluster fora do ar: o SQLite é limpo mesmo assim e as exclusões ficam na fila do outbox — use **Sincronizar agora** depois.

A simulação mostra também quantos documentos de cada índice correspondem às tabelas escolhidas (`_count`).
