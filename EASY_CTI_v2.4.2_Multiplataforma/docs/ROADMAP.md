# Roadmap — CTI v2.4.0 (concluída em 4 etapas) e ideias para a v2.5

A v2.4.0 foi entregue em **4 etapas**, cada uma testada e empacotada separadamente (versões `2.4.0-beta.1` a `2.4.0`). Resumo final: `docs/ENTREGA_FINAL_v2.4.0.md`.

| Etapa | Versão | Escopo | Situação |
|---|---|---|---|
| 1 | 2.4.0-beta.1 | **Elasticsearch 8.x** como armazenamento principal dos dados de inteligência (OpenSearch 2.x opcional), migração SQLite → cluster, busca global, Docker de laboratório; **Shodan Exploits + Honeyscore** | ✅ concluída (validação com cluster/Shodan **simulados**) |
| 2 | 2.4.0-beta.2 | **Inferência e decaimento**: regras explicáveis (ex.: hash `indicates` malware ∧ malware `attributed-to`/usado por intrusion-set ⇒ `related-to`/`attributed-to` **inferido**, com confiança menor, tracejado no grafo, nunca "confirmado"; IOC → setor/país a partir das vítimas do ransomware.live), motor com liga/desliga por regra, proveniência listando a regra e as arestas de origem, reexecução sob demanda e agendada; **decaimento** do score por tipo de IOC (IP/URL rápido, domínio médio, hash lento — meia-vida configurável), `valid_until`, IOCs vencidos fora de exportações/feeds, revalorização quando avistados de novo, tela com score atual × original e curva de decaimento | ✅ concluída (`docs/INFERENCIA_E_DECAIMENTO.md`) |
| 3 | 2.4.0-beta.3 | **TAXII 2.1** cliente (discovery, API roots, coleções, objetos com paginação/`added_after`, autenticação básica/API key do cofre, importação agendada) + feeds genéricos RSS/CSV/JSON com mapeamento de campos; **servidor TAXII 2.1 somente leitura** (coleções por TLP e tipo, autenticação obrigatória, vencidos/decaídos excluídos) para sincronizar instâncias; **CrowdStrike Falcon** (OAuth2 *client credentials* no cofre, nuvem selecionável; envio de IOCs pela IOC Management API — `detect` por padrão, `prevent` só com aprovação de administrador, expiração ligada ao decaimento, remoção ao vencer, prévia *dry-run*, fila de aprovação por IOC; leitura de alertas → *sightings* STIX); **Wazuh** (listas CDB pela API do servidor com JWT, uma lista por tipo de IOC, orientação de *reload*; leitura somente leitura dos alertas do indexador `wazuh-alerts-*` com consultas limitadas no tempo → *sightings*) | ✅ concluída (serviços externos **simulados**; `docs/TAXII.md`, `docs/CROWDSTRIKE.md`, `docs/WAZUH.md`) |
| 4 | 2.4.0 | **ProjectDiscovery**: tlsx (postura TLS → achados, score opcional), uncover (busca passiva multi-motor com chaves do cofre, "visto por <motor>"), asnmap (ASN/faixas para **sugerir** escopo — só o administrador adiciona), **vulnx** (sucessor do cvemap; KEV/EPSS/CVSS/PoC/template nuclei na fila "Corrigir primeiro"), notify (alertas para Teams/Slack/Discord/e-mail, desligado por padrão); QA final, documentação de entrega | ✅ concluída (ferramentas **simuladas**; `docs/PROJECTDISCOVERY.md`) |

Regras mantidas em todas as etapas: ações ativas exigem escopo autorizado, aprovação e auditoria; nenhum bloqueio automático; credenciais só no cofre; redação de segredos; respostas de terceiros tratadas como não confiáveis; validação real pendente sempre declarada.

## Etapa 4 — o que foi entregue (2.4.0)

* `cti/tlsx_posture.py`, `cti/uncover.py`, `cti/asnmap.py`, `cti/vulnx.py`, `cti/notify.py`, rotas em `cti/pd_api.py`; `cti/pdtools.py` ganhou as 5 ferramentas, `private_files` (arquivos temporários 0600) e `extra_env` (segredos fora da linha de comando).
* Painel: card "🧰 ProjectDiscovery" em 🔌 Integrações (estado, versão, **Testar**, Abrir), sub-áreas **🔐 TLS e superfície** (abas tlsx, uncover, asnmap, vulnx) e **🔔 Notificações**; selo "🧪 template nuclei disponível" e explicação do vulnx na fila "Corrigir primeiro".
* Gatilhos do notify: achado crítico novo (varredura ativa e tlsx), item 🆕 de risco alto (marca, redes sociais, vazamentos) e avistamentos Falcon/Wazuh.
* Instaladores: `--install-pd-extras` / `-InstallProjectDiscoveryExtras` (só instalam; nada é executado contra alvos).
* Pendente no ambiente-alvo: validar opções/campos com os binários reais (tlsx `version_enum`/`cipher_enum`, sintaxe por motor do uncover, provider-config SMTP do notify, campos do vulnx).

## Ideias para a v2.5 (não comprometidas)

| Tema | Ideia |
|---|---|
| Armazenamento | leitura nativa no cluster pelas telas legadas; reindexação `-v1 → -v2` automatizada; PIT para paginação longa; snapshots do Elasticsearch documentados |
| ProjectDiscovery | katana (rastreamento autorizado e limitado), cdncheck para separar CDN/nuvem, agendamento do tlsx com janela, diferença de certificados (troca de emissor/chave) |
| notify | resumo diário (digest) em vez de mensagem por evento; silenciar por ativo/janela; modelos de mensagem por canal |
| Inteligência | regras de inferência adicionais (campanha → setor), pontuação de confiança por fonte aprendida com avistamentos, enriquecimento com MISP (somente leitura) |
| Integrações | Microsoft Sentinel/Defender (leitura de alertas → avistamentos) com a mesma fila de aprovação; TAXII com `date_added` por coleção |
| Operação | SSO (OIDC) opcional, papéis mais finos (somente leitura, operador ativo), backup/restauração pelo painel, empacotamento em contêiner |
| Qualidade | validação com binários e serviços reais em laboratório isolado; testes E2E do Windows real |

## Etapa 3 — o que foi entregue (2.4.0-beta.3)

* `cti/egress.py` (saída HTTPS controlada, anti-SSRF), `cti/taxii_client.py`, `cti/feeds.py` (TAXII/RSS/CSV/JSON, mapeamento de campos, deduplicação, proveniência, agendador), `cti/taxii_server.py` (TAXII 2.1 somente leitura, tokens com SHA-256, TLP/tipo/decaimento), `cti/falcon.py`, `cti/wazuh.py`, `cti/push_queue.py` (fila de aprovação), `cti/sightings.py`, rotas em `cti/sharing_api.py`.
* Painel: cards em 🔌 Integrações (Feeds, Servidor TAXII, Falcon, Wazuh — estado, testar conexão, última sincronização, erros) e sub-áreas 📥 Feeds de ameaças, 📤 Servidor TAXII, 📮 Fila de envio e 👁️ Avistamentos.
* Pendente no ambiente-alvo: validar caminhos/campos com TAXII, Falcon e Wazuh reais (contratos só simulados); `date_added` por coleção no servidor TAXII; regras de `prevent`/expiração de hashes por versão do Falcon.

## Etapa 1 — o que foi entregue (2.4.0-beta.1)

* `cti/storage/elasticsearch.py`, `es_client.py`, `es_indices.py`: backend `elasticsearch`/`opensearch` (REST puro com `requests`, sem dependência nova), **outbox transacional** (gatilhos SQLite → `_bulk` com `refresh=wait_for`), versionamento externo, ids determinísticos, índices por tipo com mapeamento explícito, modelos, aliases de leitura/escrita, ILM/ISM, evidência bruta aparada com retenção curta, `search_after`, agregações, busca global e busca do grafo no cluster.
* CLI `storage-status`, `storage-init`, `storage-migrate` (dry-run, lote, retomada, `--reset`, verificação por contagem e checksums), `storage-flush`; rotas `/api/storage/*` e `/api/search`; ⚙️ Configurações › 🗄️ Banco de dados e caixa **Buscar em tudo**.
* `deploy/elasticsearch/` (Compose de laboratório com segurança/TLS, 127.0.0.1, limites de memória, volumes) e `docs/ELASTICSEARCH.md` (instalação nativa Windows/Ubuntu, heap, licença, OpenSearch).
* Shodan Exploits (metadados, nunca código) e Honeyscore; nova ordem da fila "Corrigir primeiro" (`docs/SHODAN.md`).

### Pontos do SQLite tratados na etapa 1

| Ponto (v2.3.0) | Tratamento na v2.4.0-beta.1 |
|---|---|
| `INSERT OR REPLACE`/`ON CONFLICT … DO UPDATE` | o SQLite continua como cópia operacional; o cluster recebe *upsert* por `_id` determinístico via outbox (`index` com versão externa) |
| `LIKE '%termo%'` na busca do grafo | `multi_match` + `term`/`wildcard` no índice `cti-kb-objects` (volta ao SQLite se o cluster falhar) |
| transição de status lida e gravada na mesma transação (achados ativos) | permanece transacional no SQLite; o cluster recebe o estado final com versão externa (sem condição de corrida) |
| `PRAGMA table_info` + `ALTER TABLE` | mapeamento só aditivo (`PUT _mapping` no `storage-init`; conflito → aviso de reindexação) |
| auth (`BEGIN IMMEDIATE`, `COLLATE NOCASE`) | permanece no SQLite (dados transacionais) |

Pendente para depois da v2.4.0: leitura nativa no cluster pelas telas legadas (hoje leem a cópia operacional), reindexação `-v1 → -v2` automatizada, PIT (*point in time*) para paginação longa.

## Histórico — preparação feita na v2.3.0

### Camada de armazenamento já preparada na v2.3.0

Os dados **novos** da v2.3.0 passam por `cti/storage/`:

| Elemento | Papel |
|---|---|
| `cti/storage/base.py` → `StorageBackend` | fábrica de sessões por domínio de dados: `session(schema)` e `knowledge()` |
| `cti/storage/base.py` → `KnowledgeRepository` | contrato usado pelos chamadores da base STIX: `upsert_object`, `get_raw`, `find_alias`, `relate`, `sighting`, `report`, `link`, `sources_of`, `meta`, `set_meta` |
| `SQLiteBackend` | única implementação na v2.3.0 (`CTI_STORAGE_BACKEND=sqlite`, padrão) |
| `PLANNED_BACKENDS` | nomes reservados para a v2.4.0: `elasticsearch` (padrão) e `opensearch` (alternativa opcional); recusados com aviso nesta versão |
| `cti.knowledge.store.Store` | implementação SQLite do `KnowledgeRepository` |
| `cti.knowledge.store.kb()` e `cti.active_findings._run()` | obtêm o repositório/sessão pelo backend configurado |

Para a v2.4.0: criar `ElasticsearchBackend` (nome `elasticsearch`, padrão) com o mesmo contrato e mapear cada tabela abaixo para um índice; o mesmo contrato atende o OpenSearch (nome `opensearch`, opcional), pois as APIs de documentos/consulta usadas são compatíveis — diferenças (ILM × ISM, segurança, clientes) ficam isoladas no backend. A leitura de alertas do indexador do Wazuh usa um cliente separado, somente leitura. Os módulos antigos (notícias, redes sociais, takedown, postura, SpiderFoot) ainda usam `cti.db.connection()` diretamente e serão migrados aos poucos.

### Pontos específicos do SQLite (revisar no backend Elasticsearch/OpenSearch)

| Onde | Construção | Observação para a migração |
|---|---|---|
| `knowledge/store.py` (`upsert_object`, `relate`, `sighting`) | `INSERT OR REPLACE` com `COALESCE((SELECT origin …))` | trocar por *upsert* por id (`_id` = id STIX) com script de mesclagem |
| `knowledge/store.py` (`link`, aliases) | `INSERT OR IGNORE` em `kb_report_refs`/`kb_aliases` | aliases viram campo *keyword* multivalorado; refs de relatório viram documentos com `_id` composto |
| `knowledge/graph.py` (`search`) | `LIKE` com `%termo%` e `JOIN` em `kb_aliases` | substituir por consulta `match`/`wildcard` em campos analisados |
| `knowledge/graph.py` (`bundle`, `neighbors`) | `IN (…)` dinâmico e várias consultas por nó | usar `terms` + `mget` |
| `active_findings.py` | `INSERT … ON CONFLICT(target,host) DO UPDATE` (UPSERT do SQLite ≥ 3.24) | *upsert* por `_id` = alvo+host |
| `active_findings.py` (`persist`) | transição de status lida e gravada na mesma transação | no Elasticsearch/OpenSearch, usar `update_by_query` ou *bulk* com versão otimista |
| `auth.py` | `BEGIN IMMEDIATE` no *bootstrap* do primeiro administrador; `COLLATE NOCASE` | permanece em SQLite (dados transacionais) |
| `spiderfoot.py` (`migrate`) | `PRAGMA table_info` + `ALTER TABLE ADD COLUMN` | equivalente: atualização de mapeamento (só aditiva) |
| `takedown.py` (`_migrate`) | `PRAGMA table_info` + `ALTER TABLE` | idem |
| Todo o código novo | `?` como marcador de parâmetro, sem funções de data do SQLite | SQL mantido portátil onde foi simples |

Restrições conhecidas: o SQLite serializa escritas (um escritor por vez); varreduras ativas longas rodam em *threads* e gravam em lotes curtos para não bloquear o painel. Uso multiusuário intenso e varreduras agendadas simultâneas são o motivo principal da mudança de banco na v2.4.0.
