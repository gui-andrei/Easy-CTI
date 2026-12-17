# CTI v2.3.0 — Base de conhecimento

Data: 15/12/2026. Pacote único Windows + Linux/Ubuntu. Atualização aditiva: bancos da v2.2.0 são migrados sem perda (ver "Atualização").

## Destaques

### 1. Base de conhecimento STIX 2.1 (`cti/knowledge/`)
- Objetos **SDO** (malware, threat-actor, intrusion-set, campaign, attack-pattern, tool, vulnerability, identity, report, note), **SCO** (ipv4-addr, ipv6-addr, domain-name, url, file com MD5/SHA-1/SHA-256, email-addr, software) e **SRO** (relationship: uses, indicates, attributed-to, targets, related-to, exploits, variant-of; sighting = IOC visto no nosso ambiente pela correlação com CrowdStrike/Wazuh).
- IDs determinísticos (UUIDv5 do STIX para SCOs), `created`/`modified`, confiança 0–100, `created_by_ref` (identidade da fonte), marcações **TLP 2.0** (CLEAR/GREEN/AMBER/AMBER+STRICT/RED, padrão **AMBER**), `external_references`, `first_seen`/`last_seen`.
- Tabelas SQLite novas (`kb_objects`, `kb_relationships`, `kb_report_refs`, `kb_aliases`, `kb_meta`) com migração aditiva; **investigações e histórico existentes migrados para observáveis + relatórios sem perda e de forma idempotente** (na inicialização ou `POST /api/knowledge/migrate`).
- Exportação de qualquer objeto ou visão como **bundle STIX 2.1** válido (validador estrutural próprio, sem dependência nova).

### 2. Autopopulação a partir dos enriquecimentos
- Cada IOC investigado gera o observável, um relatório ("Investigação <data>" e por conector) e relações **somente com evidência explícita**: família do MalwareBazaar/Hybrid Analysis/ThreatFox/URLhaus/Feodo → `malware` (`indicates`); ator/tags explícitos do ThreatFox/OTX → `threat-actor`/`intrusion-set`; CVE → `vulnerability`.
- Conjunto **MITRE ATT&CK** (bundle Enterprise em cache) importado como dados de referência (intrusion-sets, malware, tools, attack-patterns e relações `uses`), fonte MITRE.
- Situação de cada ligação: **confirmado** (2+ fontes independentes), **suspeito** (uma fonte, confiança ≥ 50), **referência MITRE**, **não verificado**.

### 3. Proveniência — "De onde veio isso?"
Todo objeto e relação aponta para ≥ 1 relatório. API `GET /api/knowledge/provenance/{id}` e painel lateral no grafo com fontes, datas e confiança.

### 4. Nova área 🕸️ Grafo de conhecimento (15ª área)
Decisão: **área própria**, logo abaixo de 🔎 Análise de IOC no menu (o fluxo de pivô merece tela inteira). Grafo interativo em JavaScript puro (SVG com layout de forças, sem CDN): busca por hash/IP/domínio/ator, expansão por clique, cores por tipo, rótulos nas arestas, legenda com filtros por tipo, confiança visível, tracejado para baixa confiança, painel de detalhes + proveniência, exportação STIX da visão atual. Botão **Ver no grafo** no resultado da Análise de IOC.

### 5. Matriz ATT&CK por ator/IOC
Na área 🧩 MITRE ATT&CK (e a partir do grafo): selecione ator/intrusion-set/malware **ou** o IOC investigado e veja a matriz Enterprise (táticas em colunas) com técnicas do caminho IOC → malware → ator → técnicas, distinguindo **evidência direta** de **via ator/malware (referência MITRE)**. Exporta JSON e **camada do ATT&CK Navigator**.

### 6. ransomware.live (PRO + v2)
- **API v2 gratuita por padrão** (sem chave; uso pessoal, 1 req/min por endpoint, vítimas com atraso — nota neutra na tela) e **API PRO** (`https://api-pro.ransomware.live`, chave gratuita em ransomware.live/my, cabeçalho `X-API-KEY`, 60 req/min, 500 mil/mês, 429 com `Retry-After`) sempre que `RANSOMWARE_LIVE_API_KEY` estiver no cofre. Se a ferramenta for usada em nome de uma empresa, valem os termos da API PRO.
- Abas novas em Vazamentos e dark web: **🏴 Grupos de ransomware** (perfil, IOCs, importar no grafo, técnicas na matriz) e **🌎 Vítimas recentes (BR/MX)** com países/setores configuráveis. Vítimas entram no grafo sempre como **não verificado**. Ver `docs/RANSOMWARE_LIVE.md`.

### 7. Login com usuário e senha
- Tela `/login` própria, inspirada em mapas de ameaças em tempo real (globo 3D pontilhado em canvas, arcos neon **rotulados como "animação ilustrativa"**, sem código/marca de terceiros, sem CDN, respeita `prefers-reduced-motion`).
- Autenticação real: usuários em SQLite (papéis **admin** e **analista**), **scrypt** com sal por usuário, senha mínima de 12 caracteres, **Criar administrador** no primeiro acesso (ou `python -m cti user-add --admin`), sessão em cookie **HttpOnly + SameSite=Strict** (token só com hash no servidor; inatividade 30 min, absoluta 8 h), **CSRF** por cabeçalho, bloqueio após 5 falhas por usuário+IP por 15 min, mensagem genérica, auditoria.
- `/dashboard` sem sessão → `/login`; `/api/*` → 401 JSON. Gestão de usuários em ⚙️ Configurações (admin). Senha do **cofre continua separada** da senha do usuário (ver `docs/SECURITY.md`).
- `CTI_AUTH_ENABLED=true` por padrão; `false` só em loopback, com aviso grande.

### 8. Takedown: "Facebook / Meta — Denúncia de marca (trademark)"
Template novo (inglês, social, Facebook/Instagram) com o texto exato do formulário de marca da Meta. Variáveis novas `{endereco}`, `{pais_titular}`, `{titular_direitos}`, `{tipo_denuncia}` (padrão "Trademark"), `{registro_marca_pais}` (padrão "Brasil (INPI)"), `{registro_marca_numero}`, `{registro_marca_link}` e `{alvo_url}` — **sem desarme** (texto colado no formulário web; só http/https), enquanto `{alvo}` continua desarmado. Botões **Copiar texto** e **Abrir formulário oficial da Meta** (`https://www.facebook.com/help/intellectual_property`); o CTI não envia nada. Migração idempotente que não sobrescreve templates editados.

### 9. Varredura ativa autorizada — SpiderFoot ativo, ProjectDiscovery e nuclei
- **Padrões novos:** `CTI_SPIDERFOOT_ENABLED=true` e `CTI_SPIDERFOOT_ALLOW_ACTIVE=true`, `CTI_NUCLEI_ENABLED=true`, `CTI_SUBFINDER/DNSX/NAABU/HTTPX_ENABLED=true`. **Travas por varredura mantidas:** alvo no escopo com autorização válida (responsável, referência, validade), papel admin + cofre, confirmação + nome do alvo digitado, auditoria. **Desligar:** `CTI_SPIDERFOOT_ALLOW_ACTIVE=false`.
- Escopo com domínios, IPs e CIDRs (> /22 exige dupla confirmação; > /16 recusado); janela de horário opcional.
- **⚡ Varrer domínio autorizado:** subfinder → dnsx (candidatos a *subdomain takeover*) → SpiderFoot ativo → naabu → httpx → nuclei → processamento, com escopo reaplicado em cada etapa, progresso por etapa e **Cancelar**.
- **nuclei** como subprocesso controlado (sem shell), JSONL, tags `dos,intrusive,fuzz,bruteforce,default-login` sempre excluídas (salvo opção por varredura com aviso), segredos redigidos, botão **Atualizar templates do nuclei**.
- **Achados ativos** (`cti/active_findings.py`): parser de banners, CVEs candidatas por CPE ("candidata — validar no ativo") × **confirmado por nuclei**, KEV (prazo, ação exigida, ransomware), EPSS, fila **Corrigir primeiro**, status novo/persistente/corrigido, **O que mudou**, inventário, **Plano de correção** (CSV/Markdown), grafo STIX. Na 🌐 External Security Posture, seção separada **Achados de varredura ativa (autorizada)**; inclusão no score desligada por padrão.
- Se SpiderFoot ou ferramentas não estiverem instalados: **"SpiderFoot não encontrado em <url> — veja docs/SPIDERFOOT.md"** / **"nuclei não encontrado"**; o CTI continua funcionando. Instalação: `--install-projectdiscovery` / `-InstallProjectDiscovery`.
- Docs: `docs/SPIDERFOOT.md`, `docs/NUCLEI.md`, `docs/PROJECTDISCOVERY.md`.

### 10. Regras YARA (`cti/yara_rules.py`)
- Botão **🧬 Gerar regra YARA** no resultado da Análise de IOC, no painel do grafo (observáveis, malware, grupo, ator, ferramenta, relatório; e **YARA da visão**), no perfil dos grupos de ransomware e geração **em lote** na nova aba **🧬 Regras YARA** da Análise de IOC.
- Hash → `import "hash"` + `hash.<algo>(0, filesize)` (com `filesize == N` quando conhecido); domínio/URL/IP/e-mail → strings literais *refanged* (`ascii wide nocase` configuráveis; URL em URL + host + caminho); família/grupo → uma regra combinando os observáveis do grafo. Escape correto, IOCs genéricos ignorados com aviso, metadados (autor, data, descrição, referência, TLP, confiança, tipo, versão), nomes `CTI_…` saneados.
- Referências **sem modificação**: nomes das regras que casaram no MalwareBazaar e regras do ransomware.live PRO `/yara/{grupo}` (com atribuição e nota de licença).
- Validação: yara-python → `yarac`/`yara` (sem shell, arquivo temporário) → verificador básico (“validação básica (YARA não instalado)”). Nunca executa regras contra arquivos do usuário.
- Biblioteca (`yara_rules`) ligada ao grafo como indicator STIX `pattern_type: yara` (`based-on` observáveis, `indicates` malware/grupo), exportação de tudo em um `.yar`. Ver `docs/YARA.md`.

### 11. Shodan REST API paga (`cti/shodan_api.py`) — passiva
- Chave `SHODAN_API_KEY` no cofre (parâmetro `key`, nunca registrada); sem chave, o InternetDB gratuito continua como alternativa.
- `/api-info` (plano, créditos de consulta/varredura, IPs monitorados) no card de Integrações e no “Testar conexão”; `/shodan/host/{ip}` (com histórico) na Análise de IOC e na postura; `/shodan/host/count` e `/search` (custo estimado e confirmação além da 1ª página); `/dns/domain` (só domínio raiz autorizado), `/dns/resolve`, `/dns/reverse`; Shodan Monitor (`/shodan/alert`) para IPs/CIDRs do escopo, só administrador.
- Etapa **passiva “shodan”** no “Varrer domínio autorizado”, antes do naabu; achados deduplicados com naabu/httpx/nuclei, selos de origem e cruzamento “confirmado” × “visto pelo Shodan mas não confirmado na varredura ativa”. CVEs do Shodan sempre “indexada — validar no ativo”.
- Limite diário local de créditos (`CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY`, padrão 20) e orçamento por varredura; ~1 req/s; erros 401/402/403/429 com mensagens claras. **`/shodan/scan` (varredura sob demanda) não é usado** — ver `docs/SHODAN.md`.

### 12. Camada de armazenamento
`cti/storage/` (`StorageBackend`, `KnowledgeRepository`, `SQLiteBackend`) para os dados novos (grafo, achados ativos, ransomware), preparando o backend `elasticsearch` (padrão da v2.4.0; `opensearch` como alternativa opcional) sem reescrever os chamadores. `CTI_STORAGE_BACKEND=sqlite` (único valor aceito nesta versão; `elasticsearch`/`opensearch` são nomes reservados e recusados com aviso).

## Endpoints novos

- **Login:** `GET /login`, `GET /api/auth/bootstrap-status`, `POST /api/auth/bootstrap`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`, `GET|POST /api/auth/users`, `POST /api/auth/users/{id}/active`, `POST /api/auth/users/{id}/password`, `GET /api/auth/audit`.
- **Conhecimento:** `GET /api/knowledge/stats`, `/objects`, `/objects/{id}`, `/objects/{id}/neighbors`, `/relationships`, `/reports`, `/reports/{id}`, `/provenance/{id}`, `/bundle/{id}`, `POST /api/knowledge/bundle`, `GET /api/knowledge/matrix`, `/matrix/navigator`, `POST /api/knowledge/attack/import`, `POST /api/knowledge/migrate`.
- **ransomware.live:** `GET /api/ransomware/status`, `POST /api/ransomware/test`, `GET /api/ransomware/groups`, `/group/{nome}`, `/victims/recent`, `/victims/search`, `/iocs/{grupo}`, `POST /api/ransomware/import/{grupo}`.
- **Shodan:** `GET /api/shodan/status`, `POST /api/shodan/test`, `POST /api/shodan/settings`, `GET /api/shodan/host/{ip}`, `GET /api/shodan/count`, `POST /api/shodan/search`, `POST /api/shodan/dns/domain`, `GET /api/shodan/dns/resolve`, `GET /api/shodan/dns/reverse`, `GET|POST /api/shodan/alerts`, `GET /api/shodan/alerts/triggers`, `DELETE /api/shodan/alerts/{id}`.
- **YARA:** `POST /api/yara/generate`, `POST /api/yara/validate`, `GET|POST /api/yara/rules`, `GET /api/yara/rules/export`, `GET|DELETE /api/yara/rules/{id}`.
- **Takedown:** `GET|POST /api/takedown/templates`, `DELETE /api/takedown/templates/{id}`, `GET|POST /api/takedown/settings`.
- **Perfil ativo:** `PUT /api/spiderfoot/scope` e `/api/active/*` (`status`, `scan`, `runs`, `runs/{id}`, `runs/{id}/cancel`, `scans/{id}/process`, `findings`, `kpis`, `diff`, `inventory`, `plan`, `findings/{id}/validate`, `settings`, `audit`, `tools`, `tools/{ferramenta}/test`, `nuclei/update-templates`).

## Atualização

1. Pare o CTI e faça backup de `data/` (cópia da pasta ou `scripts/migrate_ubuntu.sh` / `scripts\migrate_windows.ps1`, como na v2.2.0).
2. Extraia o pacote e rode o instalador; o `.env` existente **não** é sobrescrito — para adotar os novos padrões do perfil ativo, ajuste-o conforme `.env.example`.
3. Na primeira inicialização: migrações aditivas (tabelas `kb_*`, `auth_*`, `active_*`, colunas novas de escopo e takedown) e migração do histórico para a base de conhecimento.
4. Abra `/login` e use **Criar administrador** (ou `python -m cti user-add --admin`).

## Validação

Ver `RELATORIO_VALIDACAO.md`, `docs/TEST_MATRIX.md` e `docs/archive/QA_FUNCIONAL_v2.3.0.md`. Testes de ransomware.live, Shodan API, SpiderFoot, ProjectDiscovery, nuclei e da compilação YARA usam respostas/subprocessos **simulados**; a validação com APIs e binários reais está pendente no ambiente-alvo.

## Roadmap v2.4.0

1. **Elasticsearch 8.x como banco de dados principal dos dados de inteligência** (IOCs/observáveis, objetos e relações STIX, relatórios/proveniência, achados passivos e ativos, saída bruta do nuclei/httpx/naabu, notícias/menções, ransomware.live e histórico), em **instância própria do CTI**, com índices por tipo, mapeamentos explícitos e retenção por **ILM**; segurança nativa (TLS, usuários/perfis e API key, credenciais no cofre); **Docker Compose de laboratório com Elasticsearch + Kibana** e instalação nativa no Windows/Ubuntu; **SQLite local mantido** para usuários, sessões, cofre e configurações (consistência imediata; avaliar a auditoria em índice *append-only*); **migração SQLite→Elasticsearch idempotente**. **OpenSearch como alternativa opcional** pela mesma camada de armazenamento (`CTI_STORAGE_BACKEND=elasticsearch` padrão; `opensearch` como opção). **Licença:** o Elasticsearch é distribuído sob Elastic License 2.0 (ELv2), SSPL ou AGPL v3 — **gratuito para uso pessoal/interno**; revisão de licença só é necessária se o CTI for distribuído a terceiros ou oferecido como serviço.
2. Regras de inferência e decaimento de confiança.
3. TAXII 2.1: importação/servidor e sincronização entre instâncias.
4. **CrowdStrike**: (a) envio de IOCs pela API Falcon IOC Management — *detect-only* por padrão, bloqueio somente com aprovação de administrador, expiração sincronizada com o decaimento de confiança; (b) leitura de detecções/alertas para criar *sightings* STIX no grafo.
5. **Wazuh**: (a) envio de IOCs para listas CDB pela API do Wazuh; (b) **leitura** (somente leitura, cliente separado, API compatível com OpenSearch) dos alertas do indexador do Wazuh (`wazuh-alerts-*`) para criar *sightings* STIX no grafo — o indexador do Wazuh **não** é usado para gravar dados do CTI.
6. ProjectDiscovery tlsx, uncover, asnmap, cvemap (conferir o nome atual) e notify.

Detalhes, interface de armazenamento e pontos específicos do SQLite: `docs/ROADMAP.md`.
