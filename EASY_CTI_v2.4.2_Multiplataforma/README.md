# EASY CTI v2.4.2 — Linux e Windows

Plataforma local de laboratório para inteligência de ameaças, correlação de IOCs, monitoramento de exposição externa, histórico de evidências e assistência analítica por IA. A interface principal é o dashboard HTML integrado ao FastAPI; o Streamlit permanece como interface analítica complementar. Projeto pessoal; todos os exemplos são fictícios.

> **EASY CTI** é o novo nome exibido do projeto (v2.4.2): logotipo próprio em `docs/brand/`. Por compatibilidade, o pacote Python continua `cti` (`python -m cti …`), as variáveis `CTI_*`, os índices `cti-*` e os nomes dos scripts não mudaram.

## Novidades da v2.4.2 — EASY CTI e limpar pesquisas (apagar só o que foi pesquisado)

Versão de correção (*patch*), detalhes em `RELEASE_NOTES_v2.4.2.md`. Bancos da v2.4.1 continuam funcionando sem migração.

- **Novo nome exibido: EASY CTI**, com logotipo próprio (SVG embutido, sem recursos externos) na barra lateral, no login/primeiro acesso, no favicon (`/favicon.ico`), nos títulos, rodapés, Streamlit, API (`EASY CTI API`, `/health` com `product`) e mensagens dos instaladores. Arquivos em `docs/brand/` (`easy-cti-logo.svg`, `easy-cti-mark.svg`, PNG 512 px e banner 1200×630). Distribuição: `EASY_CTI_v2.4.2_Multiplataforma.zip`. Nada técnico muda: pacote `cti`, `python -m cti`, `CTI_*`, `cti-*` e nomes de scripts.
- **🔑 Configurações → ⚙️ Geral → 🧹 Limpar pesquisas** (somente administrador): apaga só o que foi **pesquisado ou coletado** — investigações e histórico, conversas com o agente de IA, notícias, redes sociais, vazamentos, postura externa, varreduras ativas, SpiderFoot, TLS, uncover, asnmap, caches (Shodan, vulnx), execuções de feeds e de inferência, mensagens do notify e envelhecimento de IOCs (todos marcados por padrão). **Opcionais**, desmarcados por padrão: grafo de conhecimento (com **"manter referência MITRE ATT&CK"**, ligado por padrão), casos de takedown e fila de envio ao Falcon/Wazuh.
- Cada categoria mostra a **contagem ao vivo**; **Simular** mostra o que seria apagado sem apagar nada; **Apagar selecionados** abre uma confirmação que exige digitar **APAGAR**. Depois, aviso com as contagens e o local do backup, e os KPIs são atualizados.
- **Mantidos:** usuários, cofre e chaves, configurações, nomes monitorados, feeds, alvos e escopo autorizado, modelos de takedown, regras YARA, TAXII.
- Segurança: **cópia automática** do banco SQLite antes de apagar (`data/backups/cti-backup-AAAAmmdd-HHMMSS.db`, ficam as 5 mais recentes — `CTI_CLEANUP_KEEP_BACKUPS`), exclusão numa **única transação**, `VACUUM` depois, **auditoria** (quem, quando, categorias e contagens — nunca o conteúdo) e recusa (409) enquanto houver coleta/varredura em andamento. Com **Elasticsearch/OpenSearch**, os documentos correspondentes saem também dos índices `cti-*` (`_delete_by_query`), com contagens por índice.
- **📚 Histórico → 🧹 Limpar histórico** leva direto ao cartão. API: `GET /api/cleanup/preview` e `POST /api/cleanup/run` (admin + CSRF, `confirm: "APAGAR"`).
- Linha de comando: `python -m cti cleanup [--simular] [--incluir-grafo] [--incluir-takedown] [--incluir-fila] [--manter-mitre|--sem-mitre] [--sem-backup] [--sim]` — substitui o script avulso `limpar_pesquisas.py` (que não fazia parte do pacote e não conhecia os índices do cluster).

```bash
python -m cti cleanup --simular                 # só mostra as contagens
python -m cti cleanup                           # resultados de pesquisas (pede "Digite APAGAR")
python -m cti cleanup --incluir-grafo           # + grafo (mantém a referência MITRE ATT&CK)
```

## Novidades da v2.4.1 — primeiro acesso no próprio dashboard

Versão de correção (*patch*), detalhes em `RELEASE_NOTES_v2.4.1.md`. Bancos da v2.4.0 continuam funcionando sem migração.

- **Criar o administrador passou a ser obrigatório e guiado no próprio painel.** Enquanto não houver nenhum usuário, abrir `http://127.0.0.1:8091/`, `/dashboard` ou `/login` mostra sempre o assistente **"Primeiro acesso — crie o administrador"** (usuário — sugestão `admin` —, senha, confirmar senha, política ao vivo e medidor de força, botão **Criar administrador e entrar**). Não há formulário de login nem caminho para o painel antes disso.
- Depois de criar, a sessão já é aberta (cookie HttpOnly/SameSite=Strict + CSRF, como no login) e vem a etapa **opcional** **"Proteja suas chaves — inicialize o cofre"**, com senha **própria, diferente da senha de login** (recusada se for igual) e **irrecuperável**; dá para **Pular por agora**. Em seguida o painel abre na 📊 Visão executiva com um aviso único (inicializar o cofre em 🔑 Configurações → Cofre, ou confirmação de cofre inicializado).
- Sem usuários, `/api/*` responde **401 com `code: "setup_required"`** e as páginas HTML redirecionam para `/login`. A criação (`POST /api/auth/bootstrap`) só funciona enquanto não houver usuários (depois: **409**), tem limite de tentativas por IP (padrão 10 em 15 min, `CTI_BOOTSTRAP_MAX_ATTEMPTS`) e é auditada ("primeiro administrador criado via painel", recusas, dados inválidos e bloqueios — nunca a senha).
- **Instaladores e scripts de início não pedem usuário nem senha.** Depois de subir os serviços, se não houver usuários, `start_ubuntu.sh`/`start_windows.cmd` avisam *"Primeiro acesso: abra http://127.0.0.1:8091/ — o próprio dashboard vai pedir para criar o usuário administrador e a senha."* e abrem o navegador quando há sessão gráfica interativa (`--no-browser` / `-NoBrowser` desligam).
- Novo comando `python -m cti user-status [--json]` (quantidade de usuários/administradores e se o primeiro acesso está pendente — sem nomes nem segredos). `python -m cti user-add <usuario> --admin` continua como **alternativa** pelo terminal (senha sem eco ou por `--password-stdin`, nunca na linha de comando).

## Novidades da v2.4.0

Entregue em 4 etapas — detalhes em `RELEASE_NOTES_v2.4.0.md`, resumo e instruções em `docs/ENTREGA_FINAL_v2.4.0.md`. Atualização aditiva: bancos da v2.3.0 continuam funcionando; o padrão continua SQLite.

**Etapa 1 — Elasticsearch, busca global, Shodan Exploits e Honeyscore**
- **Elasticsearch 8.x** como armazenamento principal recomendado dos dados de inteligência (STIX, investigações, achados passivos/ativos com evidência bruta aparada, Shodan, notícias/menções/vazamentos, ransomware.live, YARA); **OpenSearch 2.x** como alternativa. Padrão continua **SQLite** (`CTI_STORAGE_BACKEND=sqlite`); usuários, sessões, cofre, configurações e auditoria ficam sempre no SQLite. Índices com mapeamento explícito, aliases, ILM, outbox transacional com `refresh=wait_for`, ids idempotentes — `docs/ELASTICSEARCH.md`.
- **Migração** `python -m cti storage-migrate --from sqlite --to elasticsearch [--dry-run]` (idempotente, retomável, verificada, nunca apaga o SQLite) e ⚙️ Configurações › 🗄️ **Banco de dados**; **🔎 Buscar em tudo** na barra superior; **laboratório Docker** `deploy/elasticsearch/`.
- **Shodan Exploits** (selo "exploit público disponível", só metadados) e **Honeyscore** ("possível honeypot", nunca sinal de malícia) — `docs/SHODAN.md`.

**Etapa 2 — inferência explicável e decaimento de IOCs** (`docs/INFERENCIA_E_DECAIMENTO.md`)
- Regras fixas (IOC → grupo via malware, grupo/IOC → setor/país), relações **inferidas** tracejadas em roxo, confiança menor, nunca "confirmado"; **decaimento** do score por tipo (IP/URL 7 d, domínio/e-mail 30 d, hash 180 d), vencidos fora de feeds/exportações, revalorização ao serem avistados.

**Etapa 3 — TAXII 2.1, feeds, CrowdStrike Falcon e Wazuh**
- **📥 Feeds** TAXII 2.1/RSS/CSV/JSON com mapeamento de campos e proveniência; **📤 Servidor TAXII 2.1** somente leitura (desligado por padrão; TLP RED nunca) — `docs/TAXII.md`.
- **🦅 CrowdStrike Falcon** e **🛡️ Wazuh**: envio de IOCs **só pela 📮 Fila de envio** (propor → aprovar por IOC → prévia → enviar) e alertas → **👁️ Avistamentos** — `docs/CROWDSTRIKE.md`, `docs/WAZUH.md`.

**Etapa 4 — ProjectDiscovery: tlsx, uncover, asnmap, vulnx e notify** (`docs/PROJECTDISCOVERY.md`)
- **🔐 TLS e superfície** (sub-área de 🔌 Integrações): **tlsx** (ATIVO, escopo autorizado) → achados de postura TLS (vencido, autoassinado, nome divergente, TLS 1.0/1.1, cifras fracas) na fila **Corrigir primeiro**, histórico novo/persistente/corrigido e score opcional (desligado por padrão); **uncover** (Shodan, Censys, FOFA, ZoomEye, Netlas, Hunter — passivo, chaves do cofre, "visto por <motor>", nota de créditos); **asnmap** (ASN/faixas só como **sugestão** — o administrador adiciona ao escopo com autorização); **vulnx** (sucessor do cvemap: KEV/EPSS/CVSS/PoC e selo **🧪 template nuclei disponível** na fila).
- **🔔 Notificações** (notify, **desligado por padrão**): achados críticos novos, itens 🆕 de risco alto e avistamentos Falcon/Wazuh para Teams/Slack/Discord/e-mail, com eventos e canais por escolha do administrador, limite por hora, mensagens sem segredos nem evidência bruta e **Enviar teste**.
- Instalação opcional das ferramentas (só instala, nada é executado): `./install_ubuntu.sh --install-pd-extras` ou `.\install_windows.ps1 -InstallProjectDiscoveryExtras`.

Elasticsearch/OpenSearch, Shodan, TAXII remoto, feeds, Falcon, Wazuh e as ferramentas ProjectDiscovery foram validados **somente com simulação** no ambiente de construção — ver `RELATORIO_VALIDACAO.md`.

```bash
python -m cti storage-status
python -m cti storage-init --to elasticsearch
python -m cti storage-migrate --from sqlite --to elasticsearch --dry-run
```

## Novidades da v2.3.0 — Base de conhecimento STIX, grafo e ransomware.live

Detalhes completos em `RELEASE_NOTES_v2.3.0.md`.

- **Base de conhecimento STIX 2.1** (`cti/knowledge/`): SDOs, SCOs e SROs (relações e *sightings*), IDs determinísticos, confiança 0–100, TLP (padrão AMBER), referências externas; histórico existente migrado sem perda; exportação de bundles STIX 2.1 válidos. Ver `docs/KNOWLEDGE_GRAPH.md`.
- **Autopopulação sem inventar ligações:** observáveis, relatórios e relações só a partir de evidência explícita das fontes (MalwareBazaar, Hybrid Analysis, ThreatFox, URLhaus, Feodo, OTX) e do conjunto MITRE ATT&CK; situação **confirmado / suspeito / referência MITRE / não verificado**.
- **"De onde veio isso?"**: todo objeto e relação aponta para relatórios com fonte, data e confiança.
- **🕸️ Grafo de conhecimento — 15ª área** (abaixo de 🔎 Análise de IOC): busca, expansão por clique, cores por tipo, legenda com filtros, arestas tracejadas para baixa confiança, painel com proveniência e exportação STIX; **Ver no grafo** a partir da Análise de IOC.
- **Matriz ATT&CK por ator/IOC** em 🧩 MITRE ATT&CK: evidência direta × via ator/malware (referência MITRE); exporta JSON e camada do ATT&CK Navigator.
- **ransomware.live**: API v2 gratuita por padrão (uso pessoal, 1 req/min por endpoint, vítimas com atraso) e API PRO quando a chave gratuita `RANSOMWARE_LIVE_API_KEY` está no cofre (mais dados e limites maiores; termos da PRO valem se usado em nome de uma empresa): grupos, IOCs, vítimas recentes BR/MX, importação no grafo (vítimas sempre "não verificado"). Ver `docs/RANSOMWARE_LIVE.md`.
- **Login com usuário e senha** (`/login`): papéis admin/analista, scrypt, sessão HttpOnly/SameSite=Strict, CSRF, bloqueio após 5 falhas, auditoria; **Criar administrador** no primeiro acesso (v2.4.1: assistente obrigatório no painel) ou `python -m cti user-add <usuario> --admin`; gestão de usuários em ⚙️ Configurações. A senha do cofre continua separada. Ver `docs/SECURITY.md`.
- **Takedown "Facebook / Meta — Denúncia de marca (trademark)"** com `{alvo_url}` sem desarme (texto colado no formulário oficial), **Copiar texto** e **Abrir formulário oficial da Meta**; novos dados do remetente.
- **🛰️ Shodan API paga (passiva)**: com a chave `SHODAN_API_KEY` no cofre, card “Shodan (API)” na Análise de IP (serviços, CVEs **indexadas — validar no ativo**, certificado, ASN, histórico), postura externa, nova etapa passiva no “Varrer domínio autorizado” (subdomínios do domínio autorizado + hosts, mesclados com naabu/httpx/nuclei e com o cruzamento “visto pelo Shodan × confirmado”), busca com custo de créditos e confirmação, DNS e Shodan Monitor para o escopo autorizado; limite diário local de créditos. Sem chave, segue o InternetDB gratuito. `/shodan/scan` nunca é usado. Ver `docs/SHODAN.md`.
- **🧬 Regras YARA**: botão **Gerar regra YARA** no resultado da Análise de IOC, no painel do grafo (observáveis, malware, grupos, relatórios), nos grupos de ransomware e em lote; hash → `import "hash"` (+ `filesize`), rede → strings literais; IOCs genéricos ignorados; validação com yara-python/`yarac` ou verificador básico; biblioteca ligada ao grafo (indicator `pattern_type: yara`). Nunca executa regras em arquivos do usuário. Ver `docs/YARA.md`.
- **Varredura ativa autorizada:** SpiderFoot ativo, subfinder, dnsx, naabu, httpx e **nuclei** no fluxo **⚡ Varrer domínio autorizado**, com fila **Corrigir primeiro** (KEV + ransomware → KEV → EPSS → CVSS → exposições), status novo/persistente/corrigido, O que mudou, inventário e **Plano de correção**. Ver `docs/SPIDERFOOT.md`, `docs/NUCLEI.md` e `docs/PROJECTDISCOVERY.md`.

### Novos padrões (e como desligar)

```env
CTI_AUTH_ENABLED=true                # login obrigatório
CTI_SPIDERFOOT_ENABLED=true          # integração SpiderFoot ligada
CTI_SPIDERFOOT_ALLOW_ACTIVE=true     # perfil ativo permitido — ainda exige escopo autorizado válido, admin, confirmação e nome digitado
CTI_NUCLEI_ENABLED=true              # e CTI_SUBFINDER/DNSX/NAABU/HTTPX_ENABLED=true
```

**Uso pessoal da ferramenta não dispensa autorização:** ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos antes de qualquer varredura. Para desligar as varreduras ativas: `CTI_SPIDERFOOT_ALLOW_ACTIVE=false` e reinicie. Sem SpiderFoot ou ferramentas instaladas, o painel mostra "não encontrado" e o CTI funciona normalmente. Ferramentas ProjectDiscovery: `./install_ubuntu.sh --install-projectdiscovery` ou `.\install_windows.ps1 -InstallProjectDiscovery`.

### Roadmap

A v2.4.0 foi concluída em 4 etapas; decisões e ideias para a v2.5 em `docs/ROADMAP.md`.

## Novidades da v2.2.0 — SpiderFoot

Integração opcional com uma instância **externa** do [SpiderFoot 4.0](https://github.com/smicallef/spiderfoot) (OSINT, código aberto, licença MIT). O CTI não instala nem exige o SpiderFoot: ele conversa por HTTP com uma instância que você executa à parte (`python3 sf.py -l 127.0.0.1:5001` ou Docker) e importa os achados para as áreas que já existem.

- **Conector no painel 🔌 Integrações:** finalidade, estado, necessidade de chave, última execução, último resultado, limites/erros e botão **Testar conexão**.
- **Sub-área 🕷️ SpiderFoot** (dentro de Integrações): iniciar escaneamento, lista de escaneamentos com **Estado**, **Resultados**, **Correlações**, **Importar** e **Parar**, escopo autorizado e exportação JSON.
- **Perfil `passivo` (padrão):** somente módulos que não tocam a infraestrutura do alvo (Certificate Transparency, DNS, WHOIS, reputação, domínios parecidos via dnstwist, vazamentos, contas).
- **Perfil `ativo` (na v2.2.0 bloqueado por padrão; liberado por padrão na v2.3.0, com travas por varredura):** varredura de portas, banners, spider e força bruta de subdomínios só rodam com `CTI_SPIDERFOOT_ALLOW_ACTIVE=true` **e** alvo no escopo autorizado **e** confirmação de administrador na própria requisição.
- **Normalização** no modelo JSON da plataforma (`id`, `source="spiderfoot"`, `timestamp`, `type`, `content`, `classification`, `evidence`, `confidence`, `metadata`), com deduplicação por identificador estável e classificação **confirmado** (≥ 2 fontes independentes), **suspeito** (uma fonte ou sinais de risco) e **não verificado** (observações). Presença em uma única fonte nunca vira “confirmado”.
- **Importação:** domínios parecidos → 📰 Monitoramento de marca, nova aba **🕷️ Domínios parecidos (SpiderFoot)** com risco, 🆕 (linha de base igual à das redes sociais), **Marcar como oficial** e **🚫 Abrir takedown**; ativos expostos → contexto da 🌐 postura externa (sem alterar o score próprio); IOCs → 📚 histórico de investigações.
- **CLI:** `python -m cti spiderfoot-scan <alvo> [--perfil passivo]` e `python -m cti spiderfoot-import <scan_id>`.
- **Scripts auxiliares opcionais:** `scripts/spiderfoot_ubuntu.sh` e `scripts/spiderfoot_windows.ps1` instalam o SpiderFoot em pasta e ambiente virtual próprios, sempre em `127.0.0.1`. Os instaladores do CTI não dependem deles.
- Endpoints novos em `/api/spiderfoot/`: `status`, `test`, `scope` (GET/POST/DELETE), `scans` (POST/GET), `scans/{id}`, `scans/{id}/stop`, `scans/{id}/results`, `scans/{id}/correlations`, `scans/{id}/import`, `lookalikes` e `posture-context`.
- Banco SQLite com migração aditiva (tabelas `spiderfoot_*`); bancos existentes são preservados.
- **📰 Monitoramento de marca redesenhado (dashboard HTML):** área simplificada com campo “Nome ou marca”, “Período (dias)”, botões **➕ Monitorar** (adiciona e já coleta) e **↻ Coletar todos**; 4 indicadores (nomes monitorados, menções no período, risco alto, 🆕 novos) e 3 abas — **📰 Menções** (notícias, perfis, publicações e sites novos em uma única lista filtrável, com **Abrir takedown** e **Marcar como oficial** nos suspeitos), **🕷️ Domínios parecidos (SpiderFoot)** e **⚙️ Configurar** (nomes monitorados, perfis oficiais e feeds RSS/Atom). **Exportar JSON** do topo exporta a aba aberta.

### Configuração

```env
CTI_SPIDERFOOT_ENABLED=true           # v2.3.0: true por padrão
CTI_SPIDERFOOT_URL=http://127.0.0.1:5001
CTI_SPIDERFOOT_TIMEOUT=30
CTI_SPIDERFOOT_ALLOW_ACTIVE=true      # v2.3.0: true por padrão (false bloqueia todas as varreduras ativas)
CTI_SPIDERFOOT_ALLOW_REMOTE_URL=false # só localhost/rede privada por padrão
CTI_SPIDERFOOT_AUTH=digest            # usuário:senha opcional no cofre: SPIDERFOOT_CREDENTIALS
```

Guia completo, riscos e limites: `docs/SPIDERFOOT.md`. O SpiderFoot 4.0 é de 2022 (última versão estável) e deve ser tratado como componente externo, atualizado e protegido à parte.

## Novidades da v2.1.1

- Configuração operacional padrão: `CTI_HOST=127.0.0.1`, API `8091`, Streamlit `8506`, acesso remoto desativado e consultas externas habilitadas.
- Nenhuma chave de API, token, senha, banco do cofre ou arquivo `.env` é distribuído.

- Inicialização revisada para **Windows 10/11/Server** e **Ubuntu 22.04/24.04**.
- Portas padrão consolidadas em **8091** (API + dashboard HTML) e **8506** (Streamlit), sempre distintas.
- Detecção antecipada de conflito de porta, com mensagem objetiva e PID no Windows quando disponível.
- Reutilização segura de uma API CTI já ativa, evitando a falsa mensagem de falha observada quando o backend já estava funcionando.
- Falha do Streamlit não derruba mais a API nem o dashboard HTML principal.
- Tempo de espera ampliado e configurável: `-TimeoutSeconds` no Windows ou `--timeout` no Linux.
- Comandos `python -m cti doctor` e `python -m cti status` para diagnóstico e estado operacional.
- Atalho `http://127.0.0.1:8091/` redireciona para `/dashboard`.
- Cabeçalhos de segurança e `no-store` na entrega do HTML.
- Scripts de migração com backup automático de `.env` e `data/`.
- Wrappers equivalentes na raiz para instalar, iniciar, parar e consultar estado nas duas plataformas.
- Dashboard e versão da API atualizados para **2.1.1**.

## Funcionalidades principais

- Normalização de IPv4, IPv6, domínios, URLs, hashes e CVEs.
- Correlação de IOCs com eventos JSON/CSV de fontes como CrowdStrike e Wazuh.
- Integrações passivas com fontes públicas e provedores opcionais; consultas externas ficam habilitadas por padrão nesta versão; provedores que exigem credencial só funcionam após cadastro no cofre.
- Monitoramento de marca, redes sociais indexadas, vazamentos públicos, vulnerabilidades e casos de takedown.
- CISA KEV, MITRE ATT&CK, alertas oficiais e contexto de internet.
- External Security Posture com score próprio, DNS, TLS, ativos, CVEs indexadas e histórico.
- Agente de IA local por padrão e provedor OpenAI-compatible opcional.
- Cofre criptografado para credenciais; chaves nunca ficam no HTML nem no `.env`.
- Dashboard HTML completo com 15 áreas (mais a sub-área SpiderFoot dentro de Integrações), login obrigatório e dashboard Streamlit complementar.
- Base de conhecimento STIX 2.1 com grafo, proveniência e matriz ATT&CK por ator/IOC; ransomware.live PRO.
- Integração com SpiderFoot 4.0 externo e varredura ativa autorizada (ProjectDiscovery + nuclei) com travas por varredura.

## Portas padrão

| Serviço | Endereço |
|---|---|
| Login | `http://127.0.0.1:8091/login` |
| Dashboard HTML principal | `http://127.0.0.1:8091/dashboard` |
| Atalho da interface | `http://127.0.0.1:8091/` |
| Saúde da API | `http://127.0.0.1:8091/health` |
| Documentação da API | `http://127.0.0.1:8091/docs` |
| Streamlit complementar | `http://127.0.0.1:8506` |

## Instalação rápida — Ubuntu 22.04/24.04

```bash
unzip EASY_CTI_v2.4.2_Multiplataforma.zip
cd EASY_CTI_v2.4.2_Multiplataforma
chmod +x install_ubuntu.sh *_ubuntu.sh scripts/*_ubuntu.sh
./install_ubuntu.sh --validate-only
./install_ubuntu.sh
./start_ubuntu.sh
./status_ubuntu.sh
```

**Primeiro acesso:** abra `http://127.0.0.1:8091/` — o próprio dashboard vai pedir para criar o usuário administrador e a senha (e, opcionalmente, inicializar o cofre). Para parar: `./stop_ubuntu.sh`.

## Instalação rápida — Windows 10/11/Server

Instale Python 3.10+ pelo python.org e marque **Add Python to PATH**. Depois, abra o PowerShell na pasta extraída:

```powershell
.\install_windows.ps1 -ValidateOnly
.\install_windows.ps1
.\start_windows.cmd
.\status_windows.cmd
```

**Primeiro acesso:** abra `http://127.0.0.1:8091/` — o próprio dashboard vai pedir para criar o usuário administrador e a senha. Para parar: `.\stop_windows.cmd`.

## Atualização preservando os dados

Pare a versão anterior, extraia a v2.4.2 em uma pasta nova e migre `.env` e `data/` com backup automático.

**Windows:**

```powershell
.\scripts\migrate_windows.ps1 -SourcePath "C:\CTI_v2.4.0_Multiplataforma"
.\install_windows.ps1
.\start_windows.cmd
```

**Linux:**

```bash
./scripts/migrate_ubuntu.sh /opt/CTI_v2.4.0_Multiplataforma
./install_ubuntu.sh
./start_ubuntu.sh
```

O backup da pasta nova é salvo em `backups/migration-AAAAmmdd-HHMMSS`. O cofre mantém a mesma senha administrativa porque o banco é migrado junto; os usuários também são migrados, então o assistente de primeiro acesso não aparece.

## Diagnóstico

```bash
python -m cti doctor
python -m cti status
```

Dentro do ambiente virtual, use `.venv\Scripts\python.exe` no Windows ou `.venv/bin/python` no Linux. Para iniciar somente a API/HTML: `start_windows.cmd -ApiOnly` ou `./start_ubuntu.sh --api-only`.

> Abra o HTML pela rota `/dashboard`, não por `file://`. Consultas externas só são feitas quando `CTI_EXTERNAL_LOOKUPS=true`.

## Dashboard

A versão integrada fica em `docs/CTI_v2.4.2_Dashboard_Completo.html`, é entregue pela API em `/dashboard` (depois do login em `/login`; sem usuários, o assistente de primeiro acesso) e contém 15 áreas: visão executiva, IOC, **grafo de conhecimento** (nova na v2.3.0), marca, vazamentos, takedown, alertas, postura externa, correlação, IA, KEV, MITRE, histórico, integrações e configurações. O SpiderFoot aparece como sub-área de Integrações (`↳ 🕷️ SpiderFoot`), como aba em Monitoramento de marca (**Domínios parecidos**) e como botão **Contexto SpiderFoot** em External Security Posture.

## Novidades da v2.0.0 — External Security Posture

- Score de segurança de **0 a 100** com nota A–F e metodologia própria transparente.
- Pontuação calculada exclusivamente pelo próprio CTI, com metodologia transparente e sem dependência de provedor comercial de rating.
- Descoberta passiva de ativos por Certificate Transparency (`crt.sh`), sem brute force ou varredura de portas.
- Identificação de CVEs e serviços de alto risco publicamente indexados no Shodan InternetDB; toda associação exige validação no ativo.
- Análise de DNS (SPF, DMARC, CAA e presença de DS/DNSSEC) e handshake TLS (validade, protocolo, cifra e expiração).
- Histórico em SQLite, gráfico de tendência, inventário de ativos, achados priorizados e exportação JSON no dashboard.
- Monitoramento por `python -m cti posture-watch`, agendável no Windows/cron, ou daemon opcional por `CTI_POSTURE_MONITOR_INTERVAL_MINUTES`.
- Endpoints: `/api/posture/status`, `/targets`, `/scan`, `/watchlist/run`, `/latest/{domain}`, `/history` e detalhes de ativos/achados por scan.

### Configuração recomendada

```env
CTI_EXTERNAL_LOOKUPS=true
CTI_POSTURE_MONITOR_INTERVAL_MINUTES=0
CTI_POSTURE_MAX_ASSETS=50
CTI_POSTURE_TLS_ASSET_LIMIT=20
```

O valor `0` mantém o monitor interno desativado. Para produção, prefira o Agendador de Tarefas/cron com `python -m cti posture-watch`, pois há trilha operacional explícita.

## Novidades da v1.9.0 — 13 fontes novas

| Fonte | Onde aparece | Chave |
|---|---|---|
| ThreatFox (abuse.ch) | Análise de IOC (IP, domínio, URL, hash) | mesma chave do MalwareBazaar |
| URLhaus (abuse.ch) | Análise de IOC (URL, domínio, IP, hash) | mesma chave do MalwareBazaar |
| Feodo Tracker | Análise de IOC (IPs de C2 de botnets) | não |
| DShield / SANS ISC | Análise de IOC (reputação de IP) | não |
| CVE.org | Análise de IOC (CVE) | não |
| cve.now | Análise de IOC (CVE) e alertas | não |
| Cert Spotter | Monitoramento de marca (certificados novos nos domínios oficiais) | não |
| CERT.br, CTIR Gov, CISC Gov.br, CERT-EU | 📡 Alertas e contexto | não |
| IODA | 📡 Alertas e contexto (quedas de internet) | não |
| Cloudflare Radar | 📡 Alertas e contexto (quedas e ataques) | token `CLOUDFLARE_API_TOKEN` |

- Score de risco considera ThreatFox, URLhaus, Feodo Tracker, DShield e cve.now (KEV/EPSS).
- Alertas destacam os que citam as tecnologias cadastradas em **Vazamentos e dark web**.
- Endereços dos alertas podem ser trocados no `.env` (`CTI_ALERT_URL_<FONTE>`, somente HTTPS).
- Novos endpoints: `GET /api/alerts`, `GET /api/alerts/sources`, `GET /api/internet`.
- Total: 39 serviços consultados.

## Novidades da v1.8.1 — nova tela de análise de hash

- Na análise de um hash, a **inteligência de arquivo** aparece logo abaixo do score, antes dos cartões das fontes: **Hybrid Analysis** e **MalwareBazaar** lado a lado, em cartões.
- O cartão do MalwareBazaar mostra o alerta "Amostra de malware conhecida: família", arquivo, tipo e tamanho, primeiro e último registro, tags, forma de entrega e um resumo dos detalhes (fornecedores, regras YARA e assinaturas ClamAV).
- O **contexto da família** é carregado **automaticamente** na primeira exibição (sem precisar clicar), com indicadores, tags mais comuns e as 15 amostras mais recentes; o seletor permite trocar para uma das tags da amostra.

## Novidades da v1.8.0 — MalwareBazaar dentro da Análise de IOC

- A página **🦠 MalwareBazaar** foi incorporada à **🔎 Análise de IOC**, que agora tem duas abas: **🔎 Investigar IOC** e **🦠 Famílias e amostras (MalwareBazaar)** (amostras recentes e busca por família, tag ou tipo).
- Ao analisar um hash, a plataforma usa a **família identificada** (MalwareBazaar ou, se não houver, Hybrid Analysis) e as **tags** da amostra para mostrar o **contexto da família**: quantas amostras existem, a mais recente e desde quando aparece, tipos de arquivo, países de origem, tags mais comuns e as 15 amostras mais recentes com links, com exportação JSON.
- O menu passa a ter 11 páginas; quem estava na antiga página do MalwareBazaar é levado automaticamente para a Análise de IOC.

## Novidades da v1.7.1 — validação completa

- 4 testes de API novos para notícias, redes sociais, vazamentos e takedown (códigos 409, 422 e 404, cadastros e fluxo completo de takedown).
- Os 13 testes de API antigos passaram a ser executados também no ambiente de construção.
- Limpeza de imports sem uso e proteção extra nos nomes de tabela das listas de canais e tecnologias.

## Novidades da v1.7.0 — takedown e templates de e-mail

Nova página **🚫 Takedown** para pedir a remoção de perfis falsos, páginas e sites de phishing:

- **Abrir caso** pela página ou pelo botão **🚫 Abrir takedown** na lista de suspeitos das redes sociais.
- **Contatos de abuso automáticos** para sites: registrador, hospedagem, IPs e e-mails de abuso via RDAP público; canais anti-phishing (Google Safe Browsing, Microsoft, Netcraft, CERT.br, APWG). Para redes sociais, o canal oficial de denúncia de cada plataforma.
- **Templates de e-mail editáveis** na aba **✉️ Templates de e-mail**: já vêm 3 modelos (phishing em PT e EN, perfil falso em PT). Você cria, edita e exclui modelos pelo dashboard; eles ficam salvos no banco local.
- **Variáveis** nos templates: `{alvo}`, `{tipo}`, `{plataforma}`, `{empresa}`, `{marca}`, `{site_oficial}`, `{remetente}`, `{cargo}`, `{email_contato}`, `{telefone}`, `{data}`, `{primeira_deteccao}`, `{evidencias}`, `{registrador}`, `{hospedagem}`, `{ips}`, `{caso}`. Variáveis desconhecidas são recusadas ao salvar.
- **Dados do remetente** (empresa, site oficial, nome, cargo, e-mail, telefone) na aba **⚙️ Dados do remetente**.
- O e-mail é gerado com o alvo **desarmado** (`hxxps://exemplo[.]com`) e aberto no seu cliente de e-mail ou copiado; **o CTI nunca envia nada sozinho**.
- **Acompanhamento**: status (novo, enviado, aguardando resposta, removido, recusado, reaberto), anotações, histórico, verificação se o domínio ainda resolve e exportação JSON.
- Endpoints: `/api/takedown/cases`, `/api/takedown/cases/{id}` (`/status`, `/recheck`, `/email`), `/api/takedown/templates`, `/api/takedown/settings`.

## Novidades da v1.6.0 — vazamentos, dark web, Telegram e vulnerabilidades

Nova página **🕵️ Vazamentos e dark web**:

| O que procura | Fonte | Chave |
|---|---|---|
| Nome ou domínio listado como vítima em sites de extorsão de ransomware | ransomware.live (API pública) | não |
| Mensagens que citam o nome em canais públicos do Telegram cadastrados no dashboard | pré-visualização pública t.me/s/ | não |
| Pastes que citam o nome ou domínio, com destaque para credenciais | Pastebin (API de scraping) | conta PRO com IP liberado e `CTI_PASTEBIN_SCRAPING=true` |
| Código público citando o nome ou domínio (ex.: `.env` com senha) | GitHub | `GITHUB_TOKEN` |
| Vazamentos conhecidos envolvendo o nome ou os domínios oficiais | Have I Been Pwned (catálogo público) | não |
| CVEs novas das tecnologias da empresa, exploradas ativamente e probabilidade de exploração | NVD + CISA KEV + EPSS (FIRST) | NVD opcional |

- Fóruns fechados não são acessados (exigiriam contas, Tor e interação com criminosos). Endereços .onion nunca são acessados nem guardados.
- Vítima em site de extorsão é **alegação de criminosos**, não confirmação: o dashboard orienta acionar o processo de resposta a incidentes.
- Linha de base e marcação 🆕 de novos sinais; histórico local; exportação JSON.
- A coleta de todos os nomes (botão e `python -m cti news-watch`) passa a incluir vazamentos e dark web.
- Endpoints: `POST /api/underground/search`, `GET /api/underground/vulns`, `GET/POST/DELETE /api/underground/channels`, `GET/POST/DELETE /api/underground/tech`, `GET /api/underground/sources`, `GET /api/underground/history`.

## Novidades da v1.5.0 — redes sociais, perfis e páginas novas

Nova aba **🌐 Redes sociais e páginas novas** em Monitoramento de marca. Para cada nome monitorado:

| O que procura | Fontes | Chave |
|---|---|---|
| Perfis e páginas que usam o nome | Bluesky, Mastodon, Reddit (comunidades e usuários), GitHub | não |
| Canais e vídeos | YouTube Data API | `YOUTUBE_API_KEY` (gratuita no Google Cloud) |
| Perfis e páginas no Instagram, Facebook, TikTok, LinkedIn e X | Brave Search API | `BRAVE_SEARCH_API_KEY` |
| Publicações que citam o nome | Reddit e YouTube | YouTube: sim |
| Sites novos com o nome no domínio | Certificados TLS públicos (crt.sh) | não |

- Perfis, páginas e domínios que usam o nome e **não estão na lista de oficiais** viram **possível imitação**. Risco alto quando também são novos, criados no período ou têm palavras de phishing no domínio (login, pix, boleto, suporte…).
- **Linha de base:** a primeira varredura de um nome registra o que já existe; nas seguintes, o que aparece pela primeira vez é marcado como 🆕 novo.
- **Perfis oficiais:** cadastre na própria aba (URL, @perfil ou domínio) ou use **Marcar como oficial** na lista de suspeitos.
- O cadastro rápido, **Coletar este nome**, **Coletar todos** e o agendamento `python -m cti news-watch` passam a varrer notícias, redes sociais e sites novos juntos. No agendamento, as fontes com chave só funcionam com o cofre liberado (API em execução e login feito); as demais funcionam sempre.
- Endpoints: `POST /api/social/search`, `GET /api/social/sources`, `GET /api/social/history`, `GET/POST/DELETE /api/social/official`.
- Limites conhecidos: Instagram, Facebook, TikTok, LinkedIn e X não oferecem busca pública gratuita; a cobertura dessas redes depende do índice do Brave Search. A busca de publicações do Bluesky passou a exigir login, então o Bluesky é usado só para perfis.

## Novidades da v1.4.1 — cadastro de nomes direto no dashboard

- **➕ Adicionar nome para monitorar** no topo da página Monitoramento de marca: digite o nome, escolha a janela e clique em **Adicionar e monitorar**; com "Coletar agora" ligado, a primeira coleta já aparece na tela.
- Aba **👁️ Nomes monitorados**: indicadores, tabela de nomes e botões **Coletar este nome**, **Coletar todos** e **Remover**, com o resultado exibido logo abaixo.
- Aba **📡 Fontes de notícia**: cadastre feeds RSS/Atom (HTTPS) pelo dashboard; o feed é testado antes de ser salvo. Os feeds do `.env` continuam funcionando.
- Na **Pesquisa avulsa**, botão **Monitorar** para salvar o termo pesquisado.
- Endpoints novos: `POST /api/news/terms` com `collect_now`, `POST /api/news/terms/collect`, `GET/POST/DELETE /api/news/feeds`.

## Novidades da v1.4.0 — monitoramento de marca em notícias

- Nova página **📰 Monitoramento de marca**: digite um nome (empresa, marca, produto ou executivo) e a plataforma busca menções em **Google Notícias, Bing Notícias e GDELT** (cobertura global), além de feeds RSS/Atom extras definidos em `CTI_NEWS_FEEDS` (ex.: sites de segurança). Nenhuma dessas fontes exige chave de API.
- Cada notícia vira um registro JSON (título, link, veículo, data, fonte, país/idioma no GDELT) e é **classificada por risco**: vazamento, ransomware, ataque cibernético (alto); fraude/golpe e phishing (médio); jurídico/regulatório e operacional (baixo); demais, informativo.
- Deduplicação entre fontes, filtro por período (1 a 90 dias) e por menção ao termo, indicadores, gráfico de volume por dia, categorias, lista de "notícias que merecem atenção", veículos que mais citaram e exportação JSON.
- **Termos monitorados** com histórico local e marcação 🆕 do que apareceu desde a última coleta. Coleta pelo botão do dashboard ou agendada: `python -m cti news-watch` (Agendador de Tarefas do Windows ou cron do Ubuntu, usando o Python da pasta `.venv`). Busca avulsa pela linha de comando: `python -m cti news "Nome da empresa" --days 7`.
- Endpoints: `POST /api/news/search`, `GET/POST/DELETE /api/news/terms`, `POST /api/news/watchlist/run`, `GET /api/news/history`.
- Requer `CTI_EXTERNAL_LOOKUPS=true`. Somente o termo pesquisado sai da máquina.

## Novidades da v1.3.0

- Nova página **🦠 MalwareBazaar** no dashboard: amostras recentes (última hora ou últimas 100) e busca por família (signature), tag ou tipo de arquivo, com indicadores, gráficos de famílias e tipos, tabela com links, exportação JSON e botão para investigar qualquer amostra em todas as fontes.
- Análise de hash com **detalhes completos do MalwareBazaar**: inteligência de fornecedores (ANY.RUN, Triage, ReversingLabs e outros), regras YARA, assinaturas ClamAV, hashes de similaridade (imphash, TLSH, ssdeep…), assinatura de código, informações relacionadas (desarmadas) e comentários da comunidade.
- Novos endpoints `GET /api/malwarebazaar/recent` e `GET /api/malwarebazaar/search`.
- Motivos do score passam a citar regras YARA e fornecedores que classificaram a amostra.
- Continua sem baixar amostras: apenas consultas de metadados (`get_info`, `get_recent`, `get_taginfo`, `get_siginfo`, `get_file_type`).

## Novidades da v1.2.0

- Novo conector **MalwareBazaar** (abuse.ch): ao analisar um hash, a plataforma verifica se ele é uma amostra de malware conhecida e mostra família, tipo, tags e datas. Usa somente a consulta de metadados `get_info`; nenhuma amostra é baixada.
- **Hybrid Analysis** passa a contar no score de risco (veredito malicioso ou suspeito e threat score) e ganhou alternativa automática para a versão anterior da API.
- Painel **Inteligência de arquivo** na análise de hashes, com links para Hybrid Analysis e MalwareBazaar.
- Chave do MalwareBazaar: gratuita em https://auth.abuse.ch/ e cadastrada em **Configurações → MalwareBazaar (abuse.ch)**.

## Atualizando de versões anteriores

1. Pare a versão atual (`stop_windows.cmd` ou `./stop_ubuntu.sh`).
2. Extraia a v2.4.2 em uma pasta nova.
3. Execute `scripts/migrate_windows.ps1` ou `scripts/migrate_ubuntu.sh`, informando a pasta antiga. O script cria backup e copia `.env` e `data/`.
4. Execute o instalador normalmente. Ele valida a configuração, as dependências e o banco.
5. O cofre continua abrindo com a **mesma senha administrativa**.
6. Vindo de uma versão anterior à v2.3.0 (sem usuários): ao abrir `http://127.0.0.1:8091/`, o próprio dashboard pede para criar o usuário administrador e a senha (independente da senha do cofre). Vindo da v2.3.0/v2.4.0, os usuários são preservados e o login é o de sempre.

## Cofre de credenciais

Na página **🔑 Configurações** do dashboard:

1. Inicialize o cofre com uma senha administrativa de no mínimo 12 caracteres, diferente da senha de login (o assistente de primeiro acesso já oferece essa etapa, opcional).
2. Entre como administrador.
3. Selecione o conector, salve/atualize a chave e use **Testar chave salva**.
4. A interface retorna somente o estado e a máscara `••••••••`.

As chaves são criptografadas com Fernet; a chave criptográfica é derivada da senha administrativa com Scrypt. A senha-mestra não é salva. O cofre permanece bloqueado após reiniciar a API até um administrador entrar novamente. Se a senha for perdida, as chaves não poderão ser recuperadas.

## Agente de IA

O modo padrão é `local`: não envia dados externamente e produz uma síntese determinística a partir da investigação salva. Para um provedor OpenAI-compatible:

1. Configure em `.env`: `CTI_AI_MODE=openai_compatible`, `CTI_AI_EXTERNAL_ENABLED=true`, `CTI_AI_BASE_URL` e `CTI_AI_MODEL`.
2. Cadastre a chave em **Configurações → Provedor de IA compatível com OpenAI**.
3. Reinicie a plataforma e desbloqueie o cofre.

O agente não executa bloqueios, exploração, varreduras ou outras ações automáticas.

## Novidades da v1.1.0

- Nome genérico **CTI** em todo o projeto (pacote Python `cti`).
- Dashboard redesenhado e novas páginas (visão executiva, KEV, MITRE ATT&CK, chat do agente).
- Novos endpoints `GET /api/stats` e `GET /api/sources` (somente estado, nunca valores de chaves).
- Correção do instalador Windows: a detecção do Python não mistura mais a versão com o caminho do executável; suporte ao launcher `py`.
- Migração automática do banco e compatibilidade com cofres criados na v1.0.0.

## Segurança operacional

- Serviços em `127.0.0.1` por padrão.
- Não exponha as portas 8091/8506 diretamente na rede.
- Para Ubuntu remoto, use túnel SSH: `ssh -L 8506:127.0.0.1:8506 usuario@servidor`.
- Para produção, use autenticação corporativa, TLS e proxy reverso; esta entrega é de laboratório.
- Não envie arquivos corporativos a sandboxes públicas sem autorização.
- O SpiderFoot deve ficar em `127.0.0.1` (ou rede privada) e nunca exposto diretamente; o perfil ativo só deve ser usado em ativos próprios ou com autorização por escrito.
- Consulte `docs/SECURITY.md`, `docs/SPIDERFOOT.md` e `docs/TEST_MATRIX.md`.
