# ProjectDiscovery no CTI (v2.3.0 + v2.4.0)

subfinder, dnsx, naabu, httpx e nuclei (v2.3.0) e **tlsx, uncover, asnmap, vulnx e notify (v2.4.0)** — ProjectDiscovery, licença MIT — são executados pelo CTI como subprocessos controlados — lista de argumentos (sem shell), ambiente mínimo (PATH/HOME), tempo limite, **cancelamento** e diretório de trabalho em `data/active`.

## Pipeline

| Etapa | Ferramenta | Tipo | Alvos | Resultado |
|---|---|---|---|---|
| 1 | subfinder | passivo | somente domínios raiz autorizados | subdomínios (hosts fora do escopo são listados como **fora do escopo** e nunca varridos) |
| 2 | dnsx | resolução DNS | hosts autorizados | A/AAAA/CNAME; CNAME para SaaS sem recurso (NXDOMAIN/sem endereço) → **candidato a subdomain takeover — validar** |
| 2b | Shodan (API paga, se configurada) | **passivo** | domínio raiz autorizado e IPs autorizados | subdomínios (`/dns/domain`, 1 crédito) e dados indexados por IP; mesclados com naabu/httpx/nuclei (“visto pelo Shodan” × “confirmado”) — ver `docs/SHODAN.md` |
| 3 | SpiderFoot ativo | ativo (opcional) | alvo autorizado | banners, TLS, frameworks; a varredura de portas dele só é usada se o naabu faltar |
| 4 | naabu | ativo | hosts autorizados (e IPs/CIDRs do escopo) | portas TCP abertas (`-scan-type c`, sem privilégios; `-exclude-cdn`; top 100 portas por padrão) |
| 5 | httpx | ativo | portas web e hosts autorizados | status, título, tecnologia, servidor, TLS, CDN; **só alvos vivos** seguem para o nuclei |
| 6 | nuclei | ativo | URLs vivas autorizadas | validação por template (ver `docs/NUCLEI.md`) |
| 7 | enriquecimento | — | CVEs | CISA KEV (prazo, ação exigida, uso por ransomware), EPSS, CVEs candidatas no NVD por CPE |
| 8 | processamento | — | — | fila **Corrigir primeiro**, status, diferença entre varreduras, inventário da postura e grafo STIX |

A trava de escopo é reaplicada **em cada etapa**: só segue o que está coberto por item do escopo com autorização válida. IPs resolvidos a partir de hosts autorizados são varridos pelo nome autorizado; IPs soltos só se estiverem no escopo (IP/CIDR).

Se uma ferramenta faltar, o pipeline segue sem ela (o detalhe da varredura informa "<ferramenta> não encontrado"): sem naabu → portas do SpiderFoot; sem httpx → nuclei recebe `https://` dos hosts autorizados; sem nuclei → só candidatas por banner.

## Configuração

```env
CTI_SUBFINDER_ENABLED=true   CTI_SUBFINDER_PATH=   CTI_SUBFINDER_TIMEOUT_MINUTES=10
CTI_DNSX_ENABLED=true        CTI_DNSX_PATH=        CTI_DNSX_RATE_LIMIT=100
CTI_NAABU_ENABLED=true       CTI_NAABU_PATH=       CTI_NAABU_RATE_LIMIT=300   CTI_NAABU_TOP_PORTS=100
CTI_HTTPX_ENABLED=true       CTI_HTTPX_PATH=       CTI_HTTPX_RATE_LIMIT=50
CTI_NUCLEI_ENABLED=true      CTI_NUCLEI_PATH=      CTI_NUCLEI_RATE_LIMIT=50
CTI_ACTIVE_WINDOW=           # ex.: 22:00-06:00 (horário local); vazio = sem restrição
CTI_ACTIVE_EPSS_THRESHOLD=0.5
```

Chaves de provedores do subfinder (opcional): cofre → `SUBFINDER_PROVIDER_CONFIG` com o conteúdo do `provider-config.yaml`; o CTI grava um arquivo temporário em `data/active` só durante a execução e o apaga em seguida.

## Instalação (sem executar varreduras)

* Ubuntu: `./install_ubuntu.sh --install-projectdiscovery` (as 10 ferramentas) ou `--install-pd-extras` (só tlsx, uncover, asnmap, vulnx e notify); avulso: `scripts/projectdiscovery_ubuntu.sh install|status [ferramenta ...]`.
* Windows: `.\install_windows.ps1 -InstallProjectDiscovery` (as 10) ou `-InstallProjectDiscoveryExtras` (só as 5 da v2.4.0); avulso: `scripts\projectdiscovery_windows.ps1 -Action Install|Status [-Tools tlsx,uncover,asnmap,vulnx,notify]` (naabu exige Npcap no Windows).
* O vulnx é baixado do repositório `projectdiscovery/vulnx` (o antigo cvemap foi renomeado).
* Os scripts baixam as releases oficiais do GitHub e conferem o SHA-256 publicado; instalam para o usuário atual.

## Interface

* **Integrações**: card "⚡ ProjectDiscovery e nuclei" (estado, caminho, padrões, **Testar** = `<ferramenta> -version`, **Atualizar templates do nuclei**).
* **Integrações › SpiderFoot**: "⚡ Varrer domínio autorizado" — alvo do escopo, opções, impacto estimado, confirmação + nome do alvo digitado, progresso por etapa (etapa atual, contadores, **Cancelar**) e auditoria.
* **External Security Posture**: "⚡ Achados de varredura ativa (autorizada)" — indicadores, fila **Corrigir primeiro**, O que mudou, Inventário, exportações JSON e **Plano de correção** (CSV/Markdown).

## Formatos e versões — validação pendente

Opções e campos JSON seguem a documentação pública das ferramentas (subfinder `-oJ` com `host`; dnsx `-json` com `a`/`aaaa`/`cname`/`status_code`; naabu `-json` com `port` numérico ou objeto `{Port, TLS}`; httpx `-json` com `url`, `status_code`, `title`, `webserver`, `tech`, `tls`). Os testes usam **saídas simuladas**; a execução com os binários reais está pendente (ver `RELATORIO_VALIDACAO.md`).

## Cuidados

> **Uso pessoal da ferramenta não dispensa autorização:** ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos antes de qualquer varredura.

Somente ativos próprios e autorizados por escrito; avise SOC/NOC/EDR/IDS/WAF; respeite as políticas de teste dos provedores de nuvem; prefira janelas fora do horário. O CTI nunca corrige, bloqueia ou envia nada automaticamente.


---

# v2.4.0 (etapa 4) — tlsx, uncover, asnmap, vulnx e notify

Mesmo padrão de `cti/pdtools.py`: lista de argumentos (sem shell), ambiente mínimo, tempo limite, diretório `data/active`, executável no PATH ou em `CTI_<FERRAMENTA>_PATH`, `CTI_<FERRAMENTA>_ENABLED`, versão detectada (`-version`; vulnx: `vulnx version --disable-update-check`), saídas JSON/JSONL lidas com tolerância a linhas inválidas, auditoria de cada execução e estado **"<ferramenta> não encontrado"** explicado no card quando o binário falta.

**Segredos:** sempre do cofre. Arquivos de configuração com chaves (provider-config do uncover e do notify) são gravados numa pasta temporária própria (`data/active/.s_*`, 0700) com arquivo 0600 e **apagados ao terminar, mesmo em erro**. A chave da ProjectDiscovery Cloud (`PDCP_API_KEY`) vai só na variável de ambiente do processo. Nenhuma chave aparece na linha de comando, em logs, erros, auditoria ou respostas da API.

| Ferramenta | Tipo | Onde no painel | Endpoints |
|---|---|---|---|
| tlsx | **ATIVO** (handshakes TLS) | 🔌 Integrações › 🔐 TLS e superfície › Postura TLS | `GET /api/tlsx/status`, `POST /api/tlsx/scan`, `GET /api/tlsx/runs`, `GET /api/tlsx/runs/{id}`, `GET /api/tlsx/findings`, `GET /api/tlsx/hosts`, `GET|POST /api/tlsx/settings` |
| uncover | passivo (créditos dos motores) | › Buscadores (uncover) | `GET /api/uncover/status`, `POST /api/uncover/search`, `GET /api/uncover/results` |
| asnmap | passivo — **só sugere escopo** | › ASN e faixas (asnmap) | `GET /api/asnmap/status`, `POST /api/asnmap/lookup`, `GET /api/asnmap/suggestions`, `POST /api/asnmap/suggestions/{id}/accept`, `POST /api/asnmap/suggestions/{id}/dismiss` |
| vulnx | consulta externa por CVE | › CVE (vulnx) e fila **Corrigir primeiro** | `GET /api/vulnx/status`, `GET /api/vulnx/cve/{cve}`, `POST /api/vulnx/settings` |
| notify | saída de alertas — **desligado por padrão** | 🔌 Integrações › 🔔 Notificações | `GET /api/notify/status`, `POST /api/notify/settings`, `POST /api/notify/test`, `GET /api/notify/messages` |
| (todas) | — | cards em 🔌 Integrações | `GET /api/pd/overview`, `POST /api/active/tools/{ferramenta}/test` |

Linha de comando: `python -m cti pd-status [--versao] [--json]` — estado, caminho e (opcional) versão das 10 ferramentas, sem contatar alvos.

Permissões: leituras para analista e administrador; toda ação (`POST`) só para administrador. `tlsx/scan` e `asnmap/.../accept` exigem também a sessão do cofre (`X-Admin-Token`).

## tlsx — postura TLS

* **Travas:** as mesmas do perfil ativo (`spiderfoot.active_gate`): `CTI_SPIDERFOOT_ALLOW_ACTIVE`, alvo coberto pelo escopo com autorização válida, administrador + cofre, confirmação explícita, **nome do alvo digitado** e janela (`CTI_ACTIVE_WINDOW`). Bloqueios ficam na auditoria.
* **Hosts:** o alvo, os hosts do inventário da varredura ativa e os hosts com achados TLS anteriores — cada um conferido contra o escopo (`_authorized`); respostas do tlsx para hosts fora do escopo são descartadas.
* **Comando:** `tlsx -l <lista> -p <portas> -json -silent -nc -san -cn -so -tv -cipher -ex -ss -mm -ve [-ce -ct insecure,weak] -c <n> -timeout 10 -retry 1 -disable-update-check`.
* **Achados** (tabela de achados ativos, evidência `tlsx` — entram na fila **Corrigir primeiro**): certificado vencido (crítico) ou vencendo em ≤ N dias (alto ≤ 7, médio), autoassinado (alto), nome do host divergente (alto), cadeia não confiável (médio), revogado (crítico), protocolos legados SSL 3.0 (crítico) / TLS 1.0–1.1 (alto), cifras inseguras (alto) / fracas (médio) — cada um com recomendação.
* **Histórico:** deduplicação pelo id do achado; **novo → persistente → corrigido**, mas "corrigido" só nos hosts que **responderam** nesta execução (host fora do ar mantém os achados anteriores). Diferença por execução em `GET /api/tlsx/findings?target=…`.
* **Score:** contribuição opcional no score da postura (administrador; **desligada por padrão**): crítico 10, alto 5, médio 2, teto 20 — `tls_adjustment`/`score_with_tls` em `GET /api/posture/latest/{domínio}`.
* Configuração: portas (padrão 443), dias de aviso (30), enumeração de cifras (ligada).

## uncover — buscadores de internet (passivo)

* Motores: Shodan (`SHODAN_API_KEY`), Censys (`UNCOVER_CENSYS_CREDENTIALS`, `api_id:api_secret`), FOFA (`UNCOVER_FOFA_CREDENTIALS`, `e-mail:chave`), ZoomEye, Netlas e Hunter (`UNCOVER_*_API_KEY`). Sem chave → o motor é pulado (informado).
* **Alvos:** somente itens do escopo com **autorização válida** (domínio raiz, IP, CIDR) ou um **ASN** cujas faixas (sugeridas pelo asnmap) já estejam no escopo autorizado. Exige `CTI_EXTERNAL_LOOKUPS=true`.
* Consulta por motor (`-shodan 'hostname:"exemplo-marca.com"'`, `-censys 'dns.names: …'`, `-fofa 'domain="…"'`…) + `-pc <provider-config temporário> -json -silent -nc -l <limite> -timeout 30`.
* **Resultados:** "**visto por <motor>**" — dados indexados por terceiros, **nunca confirmados**; resultados cujo host/IP não está no escopo são descartados (contados). Deduplicados por alvo+motor+IP+porta+host (primeira/última vez, vezes visto).
* **Créditos/cota:** cada consulta consome créditos do motor (varia por plano). Limites locais: `CTI_UNCOVER_LIMIT` (resultados por consulta, padrão 50) e `CTI_UNCOVER_DAILY_QUERIES` (consultas por motor por dia, padrão 20) — contagem local, estimativa.

## asnmap — sugerir escopo (nunca adicionar sozinho)

* Consulta por domínio (`-d`), IP (`-i`), ASN (`-a`, ex.: AS64500) ou organização (`-org`); `-json -silent`. As versões atuais exigem `PDCP_API_KEY` (gratuita, cofre).
* Mostra ASN, nome, país, faixa, tamanho (nº de endereços) e se a faixa **já está no escopo**. Faixas maiores que /16 (IPv4) são marcadas como grandes demais; maiores que /22 pedem dupla confirmação — mesmas regras do escopo.
* **Adicionar ao escopo…** é ação explícita do administrador (cofre aberto) com **registro de autorização** (responsável, referência, validade); o CTI audita "faixa adicionada ao escopo pelo administrador". **Descartar** só marca a sugestão.

## vulnx — inteligência por CVE (o cvemap foi renomeado)

* O antigo **cvemap foi renomeado para vulnx** (v2.0.0 do projeto) e a **API antiga do cvemap foi descontinuada em 01/08/2025** — o CTI usa só o vulnx (`go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx@latest` ou releases de `projectdiscovery/vulnx`).
* Comando: `vulnx --json --silent --disable-update-check id CVE-1,CVE-2,…` (até 100 por execução; o CTI usa no máximo `CTI_VULNX_MAX_CVES`, padrão 50). `PDCP_API_KEY` é opcional (limites de taxa maiores). Respeita `CTI_EXTERNAL_LOOKUPS`; cache local de 24 h.
* Campos usados (tolerante a variações): `cve_id`, `severity`, `cvss_score`, `epss_score`, `epss_percentile`, `is_kev`/`kev[]` (uso por ransomware), `is_poc`/`pocs[]` (somente fonte, link e data — **nunca código**), `is_template`, `is_remote`, `is_patch_available`.
* **Fila "Corrigir primeiro":** selo **🧪 template nuclei disponível** e linha de explicação ("vulnx: KEV sim · EPSS 0,94 · CVSS 7,5 · PoC pública sim · template nuclei sim — validar com a versão instalada"). O vulnx **complementa** CISA KEV/FIRST EPSS: EPSS/CVSS só são preenchidos se faltarem; PoC pública conta como "exploit público" (fonte "vulnx (PoC pública)"). Liga/desliga em › CVE (vulnx).

## notify — alertas (desligado por padrão)

* **Nada é enviado** até o administrador ligar a **chave geral**, escolher **eventos** e **canais** (tudo desligado por padrão):
  * `critical_finding` — achado **crítico novo** na varredura ativa ou no tlsx (persistentes não notificam de novo);
  * `brand_high` — item **🆕 de risco alto** no monitoramento de marca (notícias), redes sociais ou vazamentos;
  * `sighting` — IOC conhecido **avistado** pelo CrowdStrike Falcon ou pelo Wazuh.
* Canais: Teams (`NOTIFY_TEAMS_WEBHOOK`), Slack (`NOTIFY_SLACK_WEBHOOK`), Discord (`NOTIFY_DISCORD_WEBHOOK`) e e-mail (`NOTIFY_SMTP_CREDENTIALS` = `usuário:senha`; servidor, porta, remetente e destinatários nas configurações). Webhooks passam pela política de saída (`cti/egress.py`: só HTTPS, sem credenciais na URL, sem IP interno literal).
* Comando: `notify -provider-config <temporário> -data <mensagem temporária> -bulk -provider teams,slack -silent -char-limit 3500 -rl 1`.
* **Mensagens:** título, ativo:porta, severidade e rótulo do evento — **nunca segredos, nunca evidência bruta**; URLs perdem query string/fragmento; texto passa por redação; itens **TLP:RED** viram apenas "N item(ns) TLP:RED — consulte o painel". Lote de até 10 itens por mensagem.
* **Limite de taxa:** mensagens por hora (padrão 10; excedente fica "suprimido (limite)"); **deduplicação** por evento+item (o mesmo item nunca é notificado duas vezes).
* **Enviar teste** (administrador): mensagem curta sem dados sensíveis para os canais escolhidos; histórico com situação (enviado, erro, não enviado, suprimido) e prévia do texto; auditoria de cada envio e teste. Notificação nunca interrompe coleta ou varredura (falhas são só registradas).

## Formatos e versões — validação pendente (etapa 4)

As opções e campos acima foram conferidos na documentação pública de cada ferramenta e exercitados **somente com subprocesso simulado** (`tests/fake_pd4.py`, `tests/test_pd_extra.py`). **Validar com a versão instalada** — em especial: sintaxe das consultas de cada motor do uncover, chaves do provider-config do notify (SMTP), campos JSON do tlsx (`version_enum`, `cipher_enum`) e do vulnx.
