# Configuração padrão — EASY CTI v2.4.2

O instalador cria `.env` localmente a partir de `.env.example` (se ainda não existir) com:

```env
CTI_HOST=127.0.0.1
CTI_API_PORT=8091
CTI_DASHBOARD_PORT=8506
CTI_ALLOW_REMOTE=false
CTI_EXTERNAL_LOOKUPS=true
```

## Banco de dados (novo na v2.4.0)

```env
CTI_STORAGE_BACKEND=sqlite         # padrão; elasticsearch (recomendado) | opensearch (alternativa)
CTI_ES_URL=https://127.0.0.1:9200  # sem usuário/senha na URL; loopback/rede privada (outro destino só com CTI_ES_ALLOW_REMOTE_URL=true)
CTI_ES_INDEX_PREFIX=cti-
CTI_ES_VERIFY_TLS=true             # false só com aviso permanente no painel/logs
CTI_ES_CA_CERT=                    # CA do cluster (Docker de laboratório: deploy/elasticsearch/certs/ca/ca.crt)
CTI_ES_BULK_SIZE=500
CTI_ES_RAW_RETENTION_DAYS=90       # evidência bruta (ILM/ISM: hot → delete)
CTI_ES_NEWS_RETENTION_DAYS=365     # notícias, menções e vazamentos
CTI_ES_AUDIT_MIRROR=false          # espelho somente-inclusão da auditoria
```

O padrão continua **SQLite** para o CTI funcionar sem infraestrutura extra. Para usar o Elasticsearch (recomendado para os dados de inteligência): suba o cluster (`deploy/elasticsearch/`), cadastre **`ELASTICSEARCH_API_KEY`** no cofre, rode `python -m cti storage-init --to elasticsearch` e `python -m cti storage-migrate --from sqlite --to elasticsearch --dry-run` (e depois sem `--dry-run`), defina `CTI_STORAGE_BACKEND=elasticsearch` e reinicie. Tudo também pode ser feito em ⚙️ Configurações › 🗄️ Banco de dados. Usuários, sessões, cofre, configurações e auditoria ficam sempre no SQLite. Detalhes: `docs/ELASTICSEARCH.md`.

## Inferência e decaimento (etapa 2)

```env
CTI_INFERENCE_INTERVAL_MINUTES=360   # inferência + decaimento agendados (0 = desligado; também há "Executar agora")
CTI_INFERENCE_MIN_VICTIMS=2          # vítimas alegadas mínimas para inferir setor/país
CTI_DECAY_HALF_LIFE_IP_DAYS=7        # URL 7 · domínio 30 · e-mail 30 · hash 180
CTI_DECAY_EXPIRE_SCORE=20            # abaixo disso o IOC vence e sai dos feeds/exportações
```

## Feeds, servidor TAXII, CrowdStrike Falcon e Wazuh (etapa 3)

| Item | Padrão | Observação |
|---|---|---|
| Servidor TAXII 2.1 (`/taxii2/`) | **desligado** | ligar em 📤 Servidor TAXII; exige token dedicado; coleção padrão "Indicadores compartilháveis (CLEAR/GREEN)" |
| TLP compartilhado | CLEAR e GREEN | AMBER só por coleção (administrador); RED nunca |
| Feeds | nenhum cadastrado | TLP padrão AMBER, confiança 50 (teto), intervalo 360 min, agendamento desligado até o administrador ligar |
| `CTI_FEEDS_SCHEDULER` | `true` | verifica a cada 60 s os feeds ligados com intervalo > 0 |
| `CTI_EGRESS_INTERNAL_ALLOWLIST` | vazio | nenhum destino interno; liste aqui o manager/indexador do Wazuh ou um TAXII interno |
| `CTI_FEED_MAX_BYTES` / `CTI_FEED_TIMEOUT_SECONDS` / `CTI_FEED_MAX_OBJECTS` / `CTI_TAXII_MAX_PAGES` | 10 MB / 30 s / 5000 / 50 | limites por chamada/execução |
| Falcon | nuvem US-1, ação `detect`, plataformas Windows/Mac/Linux, alertas 24 h | `prevent` nunca é padrão (só por item, hashes, com confirmação) |
| Wazuh | índice `wazuh-alerts-*`, alertas 24 h, prefixo de listas `cti` | reinício do manager nunca automático; `CTI_WAZUH_VERIFY_TLS=true` |
| Fila de envio | vazia | nada é enviado sem aprovação do administrador |

## ProjectDiscovery — tlsx, uncover, asnmap, vulnx e notify (etapa 4)

| Item | Padrão | Observação |
|---|---|---|
| `CTI_TLSX_ENABLED` / `CTI_UNCOVER_ENABLED` / `CTI_ASNMAP_ENABLED` / `CTI_VULNX_ENABLED` / `CTI_NOTIFY_ENABLED` | `true` | só usados se o binário existir (PATH ou `CTI_<FERRAMENTA>_PATH`); sem binário, o card mostra "não encontrado" |
| tlsx | portas 443, aviso de vencimento 30 dias, enumeração de cifras ligada | **ATIVO**: mesmas travas do perfil ativo; contribuição no score da postura **desligada** |
| uncover | `CTI_UNCOVER_LIMIT=50`, `CTI_UNCOVER_DAILY_QUERIES=20` | só itens do escopo autorizado; resultados "visto por <motor>"; consome créditos |
| asnmap | — | **só sugere**; exige `PDCP_API_KEY` no cofre; adicionar ao escopo é ação do administrador com autorização |
| vulnx | enriquecimento da fila ligado, `CTI_VULNX_MAX_CVES=50`, cache 24 h | só com `CTI_EXTERNAL_LOOKUPS=true` e binário presente; `PDCP_API_KEY` opcional |
| notify | **desligado** (chave geral, eventos e canais desligados), 10 mensagens/hora | webhooks e senha SMTP só no cofre (`NOTIFY_*`); mensagens sem segredos nem evidência bruta |

## Login (v2.3.0)

```env
CTI_AUTH_ENABLED=true          # false só com CTI_HOST em loopback (desenvolvimento), com aviso grande no painel
CTI_AUTH_IDLE_MINUTES=30
CTI_AUTH_ABSOLUTE_HOURS=8
CTI_AUTH_MAX_FAILURES=5
CTI_AUTH_LOCKOUT_MINUTES=15
CTI_AUTH_COOKIE_SECURE=false   # true atrás de HTTPS
CTI_BOOTSTRAP_MAX_ATTEMPTS=10  # v2.4.1: tentativas de criar o 1º administrador por IP em 15 min (CTI_AUTH_LOCKOUT_MINUTES)
CTI_CLEANUP_KEEP_BACKUPS=5     # v2.4.2: cópias mantidas em data/backups/ pela limpeza de pesquisas
CTI_CLEANUP_STALE_HOURS=6      # v2.4.2: execução "em andamento" mais antiga que isso não bloqueia a limpeza
```

**Primeiro acesso (v2.4.1, obrigatório):** enquanto não houver usuários, `http://127.0.0.1:8091/` (e `/dashboard`, `/login`) abre o assistente **"Primeiro acesso — crie o administrador"** no próprio dashboard; depois, a etapa opcional **"Proteja suas chaves — inicialize o cofre"** (senha própria, diferente da de login). A API responde `401 setup_required` até lá. Os scripts de início só avisam (`--no-browser`/`-NoBrowser` para não abrir o navegador); `python -m cti user-status [--json]` mostra se o primeiro acesso está pendente e `python -m cti user-add <usuario> --admin` é a alternativa pelo terminal. Senha mínima de 12 caracteres.

## SpiderFoot, perfil ativo, ProjectDiscovery e nuclei (padrões da v2.3.0)

```env
CTI_SPIDERFOOT_ENABLED=true
CTI_SPIDERFOOT_URL=http://127.0.0.1:5001
CTI_SPIDERFOOT_ALLOW_ACTIVE=true
CTI_SPIDERFOOT_ALLOW_REMOTE_URL=false
CTI_SUBFINDER_ENABLED=true
CTI_DNSX_ENABLED=true
CTI_NAABU_ENABLED=true
CTI_HTTPX_ENABLED=true
CTI_NUCLEI_ENABLED=true
CTI_NUCLEI_SEVERITY=medium,high,critical
CTI_NUCLEI_TAGS=kev,cve,exposure,misconfig,tech
```

Mesmo ligado, **cada** varredura ativa exige: alvo no escopo autorizado com autorização válida (responsável, referência, validade), papel **admin** com o cofre liberado, confirmação explícita e o nome do alvo digitado; tudo é auditado. Tags `dos,intrusive,fuzz,bruteforce,default-login` do nuclei ficam sempre excluídas. Se SpiderFoot ou as ferramentas não estiverem instalados, o painel informa "não encontrado" e o CTI continua funcionando.

**Para desligar:** `CTI_SPIDERFOOT_ALLOW_ACTIVE=false` (bloqueia todas as varreduras ativas), `CTI_SPIDERFOOT_ENABLED=false`, `CTI_NUCLEI_ENABLED=false` ou `CTI_<FERRAMENTA>_ENABLED=false`; reinicie o CTI.

> **Atualização a partir da v2.2.0:** o instalador **não sobrescreve** um `.env` existente. Quem já tinha `CTI_SPIDERFOOT_ENABLED=false`/`CTI_SPIDERFOOT_ALLOW_ACTIVE=false` continua com esses valores até editar o arquivo; as variáveis novas ausentes assumem os padrões acima.

## Shodan

```env
CTI_SHODAN_USE_API=true                 # API paga quando a chave SHODAN_API_KEY estiver no cofre; senão InternetDB gratuito
CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY=20 # limite diário local de créditos de consulta
CTI_SHODAN_EXPLOIT_MAX_CVES=10          # v2.4.0: CVEs consultadas no Shodan Exploits por execução (cache de 24 h)
CTI_SHODAN_HONEYPOT_THRESHOLD=0.5       # v2.4.0: Honeyscore ≥ limite → "possível honeypot" (nunca confirmado)
```

## ransomware.live

```env
CTI_RANSOMWARE_MODE=auto       # v2 gratuita sem chave (uso pessoal); PRO com a chave RANSOMWARE_LIVE_API_KEY do cofre
CTI_RANSOMWARE_V2_FALLBACK=true
CTI_RANSOMWARE_COUNTRIES=BR,MX
```

Não adicione credenciais ao `.env`. Cadastre chaves no cofre criptografado do dashboard.
