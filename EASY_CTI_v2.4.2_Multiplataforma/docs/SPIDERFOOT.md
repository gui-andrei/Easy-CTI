# SpiderFoot no CTI v2.3.0

> **Novo na v2.3.0:** integração **ligada por padrão** (`CTI_SPIDERFOOT_ENABLED=true`) e **perfil ativo permitido por padrão** (`CTI_SPIDERFOOT_ALLOW_ACTIVE=true`), com as travas por varredura mantidas (escopo com autorização válida, administrador, confirmação + nome do alvo digitado, auditoria). Processamento dos resultados ativos em "achados ativos" e fluxo **Varrer domínio autorizado** com ProjectDiscovery + nuclei — ver seções 10 a 13. Se o SpiderFoot não estiver instalado/acessível, o painel mostra **"SpiderFoot não encontrado em <url> — veja docs/SPIDERFOOT.md"** e o restante do CTI continua funcionando.

O CTI integra-se a uma instância **externa** do [SpiderFoot](https://github.com/smicallef/spiderfoot) 4.0 (OSINT, código aberto, licença MIT). O SpiderFoot **não** é embutido, instalado nem exigido pelos instaladores do CTI: ele roda à parte, e o CTI conversa com a interface web dele por HTTP, sempre com o cabeçalho `Accept: application/json`.

> **Componente externo e antigo.** A versão 4.0 (2022) é a última estável publicada. Trate-a como software de terceiros: mantenha-a isolada (pasta/venv próprios ou contêiner), vinculada a `127.0.0.1`, e acompanhe as correções do projeto. As dependências de 2022 podem não instalar em Python 3.12+; prefira Python 3.10/3.11 ou Docker.

## 1. Instalação e execução (opcional)

### Ubuntu

```bash
./scripts/spiderfoot_ubuntu.sh install   # clona v4.0 em ~/cti-spiderfoot/app e cria ~/cti-spiderfoot/venv
./scripts/spiderfoot_ubuntu.sh start     # python3 sf.py -l 127.0.0.1:5001
./scripts/spiderfoot_ubuntu.sh status    # testa /ping
./scripts/spiderfoot_ubuntu.sh stop
./scripts/spiderfoot_ubuntu.sh docker    # alternativa: imagem do repositório publicada só em 127.0.0.1:5001
```

Variáveis: `SPIDERFOOT_DIR`, `SPIDERFOOT_VERSION` (padrão `v4.0`) e `SPIDERFOOT_LISTEN` (somente `127.0.0.1:PORTA` ou `localhost:PORTA`).

### Windows (PowerShell)

```powershell
.\scripts\spiderfoot_windows.ps1 -Action Install   # %LOCALAPPDATA%\CTI-SpiderFoot (git ou zip da tag v4.0)
.\scripts\spiderfoot_windows.ps1 -Action Start     # sf.py -l 127.0.0.1:5001, janela oculta, log na pasta
.\scripts\spiderfoot_windows.ps1 -Action Status
.\scripts\spiderfoot_windows.ps1 -Action Stop
```

### Manual

```bash
git clone --branch v4.0 https://github.com/smicallef/spiderfoot.git
cd spiderfoot && python3 -m venv venv && venv/bin/pip install -r requirements.txt
venv/bin/python sf.py -l 127.0.0.1:5001
```

Com autenticação na interface do SpiderFoot (arquivo `~/.spiderfoot/passwd`, autenticação *digest*), cadastre `usuario:senha` no cofre do CTI como **SPIDERFOOT_CREDENTIALS** (Configurações → Gerenciar credencial). Chaves de módulos como VirusTotal, OTX ou Have I Been Pwned são configuradas **no próprio SpiderFoot**, não no CTI.

## 2. Configuração do CTI (`.env`)

| Variável | Padrão | Função |
|---|---|---|
| `CTI_SPIDERFOOT_ENABLED` | `true` (v2.3.0) | Liga a integração. Desligada, os endpoints de operação respondem 409. |
| `CTI_SPIDERFOOT_URL` | `http://127.0.0.1:5001` | Endereço da interface web do SpiderFoot. |
| `CTI_SPIDERFOOT_TIMEOUT` | `30` | Tempo limite por requisição (3–300 s). |
| `CTI_SPIDERFOOT_ALLOW_ACTIVE` | `true` (v2.3.0) | Chave geral do perfil ativo (SpiderFoot ativo, naabu, httpx, nuclei). `false` bloqueia **todas** as varreduras ativas. |
| `CTI_ACTIVE_WINDOW` | vazio | Janela de horário permitida, ex.: `22:00-06:00` (vazio = sem restrição). |
| `CTI_ACTIVE_SF_MAX_MINUTES` | `120` | Tempo máximo aguardando o SpiderFoot ativo no fluxo. |
| `CTI_ACTIVE_EPSS_THRESHOLD` | `0.5` | Limiar EPSS da prioridade 3 da fila **Corrigir primeiro**. |
| `CTI_SPIDERFOOT_ALLOW_REMOTE_URL` | `false` | Permite URL fora de localhost/rede privada (use HTTPS + autenticação). |
| `CTI_SPIDERFOOT_AUTH` | `digest` | `digest` (padrão do SpiderFoot) ou `basic` (proxy reverso). |

Política de URL: somente `http`/`https`, sem usuário/senha embutidos, sem parâmetros; por padrão o host precisa ser `localhost`, loopback ou IP privado (nomes como `spiderfoot` do Docker Compose são aceitos se resolverem para endereços privados). Redirecionamentos não são seguidos e respostas acima de 25 MB são recusadas. Consultas externas (`CTI_EXTERNAL_LOOKUPS=true`) são exigidas para **iniciar** escaneamentos, porque os módulos do SpiderFoot consultam fontes de terceiros.

## 3. Perfis de escaneamento

### `passivo` (padrão)

Somente módulos que **não interagem com a infraestrutura do alvo** — consultam índices públicos, resolvedores DNS e serviços de terceiros:

| Módulo | Finalidade |
|---|---|
| `sfp_dnsresolve`, `sfp_dnsraw` | Resolução DNS e registros públicos (MX, TXT, SPF) |
| `sfp_crt`, `sfp_certspotter` | Certificate Transparency (subdomínios e certificados) |
| `sfp_whois` | WHOIS/RDAP |
| `sfp_dnstwist` | Domínios parecidos (typosquatting) — exige o `dnstwist` instalado no ambiente do SpiderFoot; apenas consultas DNS das permutações |
| `sfp_abusech`, `sfp_threatminer`, `sfp_alienvault`, `sfp_virustotal`, `sfp_urlscan`, `sfp_phishtank`, `sfp_openphish` | Reputação e listas de phishing (os que exigem chave são ignorados pelo SpiderFoot sem ela) |
| `sfp_haveibeenpwned` | E-mails em vazamentos (chave paga no SpiderFoot) |
| `sfp_accounts` | Contas com o nome em sites públicos (consulta os sites, não o alvo) |
| `sfp_email` | Extração de e-mails dos dados coletados |

O CTI envia a lista explícita em `modulelist`, em vez do caso de uso “Passive” do SpiderFoot, para manter uma allowlist auditável. O campo opcional `modules` só aceita subconjuntos do perfil escolhido. Módulos inexistentes na instalação são ignorados pelo SpiderFoot (confira com `python3 sf.py -M`).

### `ativo` (permitido por padrão na v2.3.0, com travas por varredura)

Módulos padrão: `sfp_portscan_tcp` (portas comuns e banners), `sfp_sslcert`, `sfp_spider` (profundidade limitada), `sfp_webserver` e `sfp_webframework`. Opcionais, **somente se escolhidos**: `sfp_dnsbrute`, `sfp_dnscommonsrv`, `sfp_dnszonexfer`, `sfp_tool_nmap`, `sfp_tool_whatweb` e `sfp_tool_nuclei` (estes três exigem a ferramenta instalada no host do SpiderFoot). Os nomes seguem o SpiderFoot 4.0 e estão **pendentes de validação** com `python3 sf.py -M` na instalação real. Quando o naabu está disponível, o fluxo do CTI dispensa o `sfp_portscan_tcp` (as portas vêm do naabu).

Só é executado quando **todas** as condições são verdadeiras (`active_gate`, também usado por naabu/httpx/nuclei):

1. `CTI_SPIDERFOOT_ALLOW_ACTIVE=true` (padrão);
2. o alvo (domínio, subdomínio, IP ou CIDR) está no **escopo autorizado** com **autorização válida** (responsável, referência e validade não vencida);
3. o usuário tem papel **admin** e sessão do cofre (`X-Admin-Token`);
4. `confirm_active=true` **e** `confirm_target` igual ao nome do alvo (digitado na tela);
5. dentro da janela `CTI_ACTIVE_WINDOW`, se configurada.

Na CLI, `--confirmar-ativo` pede a senha administrativa do cofre.

Faltando qualquer uma, a API responde **403** listando o que falta, a tentativa é registrada na auditoria como **bloqueada** e nada é enviado. Use o perfil ativo somente em ativos próprios, com autorização por escrito.

**Desligar:** `CTI_SPIDERFOOT_ALLOW_ACTIVE=false` (bloqueia todas as varreduras ativas) e/ou `CTI_SPIDERFOOT_ENABLED=false` (desliga a integração); reinicie o CTI.

## 4. Escopo autorizado

Lista persistida em SQLite (`spiderfoot_scope`) com **domínios, IPs e CIDRs** e a **comprovação de autorização**: responsável, referência do documento/chamado e validade (data). Subdomínios herdam a autorização do domínio pai; IPs são cobertos pelo CIDR que os contém.

* CIDR maior que /22 (IPv4) ou /118 (IPv6) exige **dupla confirmação** do administrador; maior que /16 (ou /108), loopback, multicast e link-local são **sempre recusados**.
* Autorização vencida ou incompleta **bloqueia** varreduras ativas (o passivo continua permitido).
* Toda inclusão, alteração e remoção é auditada (quem, quando, alvo, referência).

- `GET /api/spiderfoot/scope` — lista;
- `POST /api/spiderfoot/scope` `{"domain": "empresa.com.br", "responsible": "…", "reference": "CHG-1234", "valid_until": "2027-06-30", "confirm_large": false, "confirm_large_again": false}` — exige administrador (401/403 sem sessão, 409 se já existir, 422 se inválido);
- `PUT /api/spiderfoot/scope` — atualiza responsável/referência/validade;
- `DELETE /api/spiderfoot/scope?domain=empresa.com.br` — exige administrador (404 se não existir).

## 5. API

| Método e rota | Função | Códigos relevantes |
|---|---|---|
| `GET /api/spiderfoot/status` | Estado do conector (não contata o SpiderFoot) | 200 |
| `POST /api/spiderfoot/test` | `/ping` no SpiderFoot | 200, 409 desativado/URL bloqueada, 502 inacessível/resposta inesperada |
| `POST /api/spiderfoot/scans` | Inicia escaneamento (`target`, `profile`, `term`, `name`, `modules`, `confirm_active`) | 200, 400 recusado pelo SpiderFoot, 403 perfil ativo bloqueado, 409, 422, 502 |
| `GET /api/spiderfoot/scans` | Lista local + SpiderFoot (com `remote.ok=false` se indisponível) | 200 |
| `GET /api/spiderfoot/scans/{id}` | Estado | 200, 404, 422, 502 |
| `POST /api/spiderfoot/scans/{id}/stop` | Solicita parada | 200, 404, 409 já finalizado, 502 |
| `GET /api/spiderfoot/scans/{id}/results` | Resultados normalizados (`?local=true` usa o que já foi salvo) | 200, 404, 502 |
| `GET /api/spiderfoot/scans/{id}/correlations` | Correlações por regra | 200, 404, 502 |
| `POST /api/spiderfoot/scans/{id}/import` | Importa para marca, postura e histórico (`term`, `partial`) | 200, 404, 409 em andamento, 502 |
| `GET /api/spiderfoot/lookalikes?term=` | Domínios parecidos importados | 200 |
| `GET /api/spiderfoot/posture-context?domain=` | Ativos e vulnerabilidades observados | 200, 422 |

Endpoints do SpiderFoot 4.0 usados: `/ping`, `/startscan` (`scanname`, `scantarget`, `modulelist`, `typelist`, `usecase`), `/scanstatus?id=`, `/scanlist`, `/stopscan?id=`, `/scanexportjsonmulti?ids=` (com alternativa `/scaneventresults?id=&eventType=ALL`) e `/scancorrelations?id=`.

## 6. Normalização e classificação

Cada evento vira um registro com `id` (estável), `source="spiderfoot"`, `timestamp` (UTC), `type`, `content`, `classification`, `evidence`, `confidence` (0–100) e `metadata` (módulos, tipos de evento, severidade, escaneamento, links).

| Tipo da plataforma | Eventos do SpiderFoot |
|---|---|
| `dominio_parecido` | `SIMILARDOMAIN` |
| `ioc` | `MALICIOUS_*`, `BLACKLISTED_*` |
| `ativo_exposto` | `INTERNET_NAME`, `IP_ADDRESS`, `TCP_PORT_OPEN`, `WEBSERVER_BANNER`, `SSL_CERTIFICATE_*`, provedores… |
| `vulnerabilidade` | `VULNERABILITY_*` |
| `credencial_exposta` | `EMAILADDR_COMPROMISED`, `PASSWORD_COMPROMISED`, `LEAKSITE_*`… |
| `conta`, `email`, `informativo` | contas, e-mails e demais tipos |

Eventos brutos (`RAW_*`, conteúdo de páginas, WHOIS bruto) e falsos positivos marcados no SpiderFoot são descartados e contados em `ignored`.

- **confirmado:** IOC ou credencial apontado por **duas ou mais fontes (módulos) independentes**;
- **suspeito:** uma única fonte, domínio parecido com palavras de phishing, correlação HIGH/MEDIUM;
- **não verificado:** observações (ativos, CVEs associadas, domínios parecidos sem sinais de risco).

Nenhum indicador é tratado como malicioso apenas por aparecer em uma fonte. Deduplicação: o mesmo conteúdo em módulos ou escaneamentos diferentes gera o mesmo `id`; reimportações atualizam o registro e somam as fontes.

## 7. Importação

- **Domínios parecidos → Monitoramento de marca:** entram em `social_items` como sites da plataforma “SpiderFoot (domínio parecido)”, para o nome monitorado (`term`, padrão: rótulo registrável do domínio). A primeira importação de um nome forma a **linha de base**; nas seguintes, o que é inédito recebe 🆕. Domínios já conhecidos por outra fonte (ex.: crt.sh) não são duplicados. Risco: **alto** com palavras de phishing ou quando novo; **médio** nos demais; **informativo** se oficial. **Marcar como oficial** usa `POST /api/social/official`; **Abrir takedown** usa `POST /api/takedown/cases` (contatos RDAP, templates e acompanhamento existentes).
- **Ativos expostos e vulnerabilidades → postura externa:** ficam como contexto (`/api/spiderfoot/posture-context`, botão **Contexto SpiderFoot**). Não alteram o score próprio de 0–100.
- **IOCs → histórico:** registrados em `investigations` com veredito `alto` (confirmado) ou `médio` (suspeito) e a evidência do SpiderFoot; reimportações não duplicam.

## 8. CLI

```bash
python -m cti spiderfoot-scan empresa.com.br                 # perfil passivo
python -m cti spiderfoot-scan empresa.com.br --marca "Empresa"
python -m cti spiderfoot-scan app.empresa.com.br --perfil ativo --confirmar-ativo   # pede a senha do cofre
python -m cti spiderfoot-import 1A2B3C4D [--marca "Empresa"] [--parcial]
```

Códigos de saída: 0 sucesso, 2 entrada inválida, 3 bloqueado (perfil ativo), 4 desativado/conflito, 5 não encontrado, 6 falha no SpiderFoot.

## 9. Riscos e limites

- O SpiderFoot executa consultas a terceiros em nome da organização; módulos com chave consomem cotas das contas configuradas nele.
- Escaneamentos ativos geram tráfego visível ao alvo e podem violar contratos ou leis se feitos sem autorização.
- A instância do SpiderFoot guarda os próprios resultados em `~/.spiderfoot`; proteja e limpe esses dados conforme a política de retenção.
- A política de URL resolve o nome no momento da chamada; para ambientes sensíveis, use IP literal.
- Nas telas do SpiderFoot, domínios suspeitos aparecem como texto, nunca como link clicável.
- Validação: os testes automatizados usam respostas simuladas do contrato HTTP do SpiderFoot 4.0. A validação contra uma instância real deve ser feita no ambiente-alvo (ver `RELATORIO_VALIDACAO.md`).


## 10. Como ativar o perfil ativo (passo a passo)

1. **`.env`**: confira `CTI_SPIDERFOOT_ENABLED=true` e `CTI_SPIDERFOOT_ALLOW_ACTIVE=true` (padrões da v2.3.0) e, se quiser, `CTI_ACTIVE_WINDOW=22:00-06:00`.
2. **Reinicie** o CTI (`stop_*`/`start_*`) e, se for usar, o SpiderFoot (`scripts/spiderfoot_* start`). Ferramentas ProjectDiscovery/nuclei: `--install-projectdiscovery` (ver `docs/PROJECTDISCOVERY.md`).
3. Entre como **administrador** e libere o cofre (Configurações).
4. **Integrações › SpiderFoot › Perfil ativo › Escopo autorizado**: inclua o domínio/IP/CIDR **seu ou da sua organização** com responsável, referência do documento ou chamado de autorização e validade.
5. Avise SOC/NOC e equipes de EDR/IDS/WAF (janela, origem da varredura, alvos).
6. **⚡ Varrer domínio autorizado**: escolha o alvo do escopo, revise módulos, ferramentas, opções do nuclei e o **impacto estimado**, marque "Confirmo que o alvo é meu ou da minha organização e a varredura está autorizada", digite o nome do alvo e inicie. Acompanhe a etapa atual e os contadores; **Cancelar** interrompe o subprocesso em andamento.
7. **External Security Posture › Achados de varredura ativa (autorizada)**: revise a fila **Corrigir primeiro**, **O que mudou** e o inventário; exporte o **Plano de correção** ou abra o chamado para a equipe de infraestrutura.

## 11. Processamento dos resultados ativos (`cti/active_findings.py`)

* **Eventos tratados:** `TCP_PORT_OPEN`, `TCP_PORT_OPEN_BANNER`, `WEBSERVER_BANNER`, `WEBSERVER_TECHNOLOGY`, `SOFTWARE_USED`, `SSL_CERTIFICATE_*`, `VULNERABILITY_CVE_*`, `OPERATING_SYSTEM`, além das saídas de naabu, httpx, dnsx e nuclei.
* **Banner → produto/versão:** parser por expressões regulares (Apache, nginx, OpenResty, OpenSSH, Dropbear, IIS, Exim, vsftpd, ProFTPD, OpenSSL, PHP, Tomcat, Jetty, lighttpd, Squid, MySQL, MariaDB…).
* **CVEs candidatas:** busca no NVD por CPE (`cpe:2.3:a:<fornecedor>:<produto>:<versão>`) quando há mapeamento; rotuladas **"candidata — validar no ativo"**. Resultados do nuclei com CVE são **"confirmado por nuclei (template X)"**.
* **Enriquecimento:** CISA KEV (`dueDate`, `requiredAction`, `knownRansomwareCampaignUse`), EPSS (pontuação e percentil), CVSS.
* **Fila "Corrigir primeiro" (ordem padrão):** 1) CVE no KEV com uso conhecido por ransomware; 2) demais KEV; 3) EPSS ≥ limiar (0,5); 4) CVSS ≥ 7; 5) serviços expostos de risco sem CVE (RDP, SMB, Telnet, bancos de dados, Docker, Redis, Elasticsearch, painéis administrativos), versões sem suporte, candidatos a subdomain takeover e certificados vencidos; 6) demais. Dentro de cada nível, achados confirmados pelo nuclei vêm antes dos de banner.
* **Risco:** crítico para KEV e exposições críticas (bancos, RDP/SMB/Telnet, painéis administrativos); alto para EPSS alto, CVSS ≥ 7, versão sem suporte e takeover; médio/baixo nos demais.
* **Histórico:** deduplicação por ativo+porta+evidência; `first_seen`/`last_seen`; status **novo → persistente → corrigido** (corrigido = não visto na última varredura autorizada que cobriu aquele tipo de evidência); **O que mudou** entre as duas últimas varreduras.
* **Postura:** seção própria, separada dos dados passivos; inclusão no score **desligada por padrão** (Configurações do perfil ativo): pesos crítico 15, alto 8, médio 3, teto 40, somente achados **validados**.
* **Grafo STIX:** `ipv4-addr`/`domain-name`, `software` e `vulnerability` com relações `related-to`, relatório "SpiderFoot ativo <data>" / "nuclei <data>".
* **Nunca há ação automática:** o CTI exporta o plano/chamado (JSON, CSV, Markdown) para a equipe de infraestrutura.

## 12. API do perfil ativo

| Método e rota | Função |
|---|---|
| `GET /api/active/status` | Estado: chave geral, SpiderFoot (sonda), ferramentas, escopo, janela |
| `POST /api/active/scan` | Varrer domínio autorizado (admin + cofre + confirmações) — 403 se faltar trava |
| `GET /api/active/runs`, `GET /api/active/runs/{id}`, `POST /api/active/runs/{id}/cancel` | Execuções, progresso por etapa e cancelamento |
| `POST /api/active/scans/{scan_id}/process` | Processa um escaneamento ativo do SpiderFoot já concluído |
| `GET /api/active/findings`, `/kpis`, `/diff`, `/inventory` | Achados (filtros, ordenação por prioridade), indicadores, o que mudou e inventário |
| `GET /api/active/plan?format=csv\|md\|json` | Plano de correção / chamado |
| `POST /api/active/findings/{id}/validate` | Marca achado como validado (admin) |
| `GET/POST /api/active/settings` | Limiar EPSS, inclusão no score (admin) |
| `GET /api/active/audit` | Auditoria (admin) |
| `GET /api/active/tools`, `POST /api/active/tools/{tool}/test`, `POST /api/active/nuclei/update-templates` | Ferramentas, `-version` e atualização de templates (admin, auditado) |

## 13. Cuidados legais e operacionais

> **Uso pessoal da ferramenta não dispensa autorização:** ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos antes de qualquer varredura.

* **Somente ativos próprios ou da sua organização**, com autorização **por escrito** registrada no escopo; autorização vencida bloqueia.
* Avise **SOC/NOC, EDR, IDS/IPS e WAF** antes de varrer para evitar abertura de incidente falso; informe origem, janela e alvos.
* Provedores de nuvem e CDNs têm políticas próprias de teste — confira antes; o naabu usa `-exclude-cdn`.
* Prefira janelas fora do horário comercial (`CTI_ACTIVE_WINDOW`) e mantenha os limites de taxa padrão.
* Varreduras de terceiros sem autorização podem violar contratos e leis (ex.: art. 154-A do Código Penal).
* Validação: os testes do perfil ativo usam **resultados simulados** (rotulados); a execução contra SpiderFoot e binários reais está pendente no ambiente-alvo.
