# Entrega final — CTI v2.3.0 ("base de conhecimento")

Data: 15/12/2026. Projeto pessoal, sem vínculo com empregador ou empresa real: todos os exemplos são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com e faixas de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## 1. Funcionalidades implementadas

| Área | O que foi entregue | Documentação |
|---|---|---|
| Base de conhecimento STIX 2.1 | SDOs, SCOs, SROs e *sightings*; IDs determinísticos; TLP (padrão AMBER); migração sem perda do histórico; exportação de bundles válidos | `docs/KNOWLEDGE_GRAPH.md` |
| Autopopulação e proveniência | ligações só com evidência explícita ou do ATT&CK; confirmado/suspeito/referência MITRE/não verificado; "De onde veio isso?" | `docs/KNOWLEDGE_GRAPH.md` |
| 🕸️ Grafo de conhecimento (15ª área) | busca, expansão, filtros, confiança, proveniência, exportação STIX, "Ver no grafo" na Análise de IOC | idem |
| Matriz ATT&CK por ator/IOC | evidência direta × via ator/malware; JSON e camada do Navigator | idem |
| ransomware.live | v2 gratuita por padrão (uso pessoal) e PRO com chave; grupos, IOCs, vítimas BR/MX, importação no grafo, regras YARA de referência (PRO) | `docs/RANSOMWARE_LIVE.md` |
| Login | usuários admin/analista, scrypt, sessão HttpOnly/SameSite=Strict, CSRF, bloqueio, auditoria, gestão de usuários, tela de login com globo animado (animação ilustrativa) | `docs/SECURITY.md` |
| Takedown Meta | template "Facebook / Meta — Denúncia de marca (trademark)", `{alvo_url}` sem desarme, Copiar texto e formulário oficial | `README.md` |
| Varredura ativa autorizada | SpiderFoot ativo, subfinder, dnsx, naabu, httpx e nuclei com travas por varredura; achados ativos, fila "Corrigir primeiro", O que mudou, inventário, plano de correção | `docs/SPIDERFOOT.md`, `docs/NUCLEI.md`, `docs/PROJECTDISCOVERY.md` |
| Shodan API paga (passiva) | card na Análise de IP, postura, etapa passiva no fluxo ativo, busca com créditos e confirmação, DNS, Shodan Monitor no escopo; InternetDB sem chave | `docs/SHODAN.md` |
| Regras YARA | geração por IOC, objeto do grafo, grupo e lote; validação (yara-python/yarac/básica); biblioteca ligada ao grafo | `docs/YARA.md` |
| Armazenamento | camada `cti/storage` (SQLite hoje; Elasticsearch previsto) | `docs/ROADMAP.md` |

## 2. Testes

| Execução | Resultado |
|---|---|
| Linha de base v2.2.0 (mesmo harness) | 209 testes; 208 aprovados; 1 falha ambiental |
| Suíte v2.3.0 — pasta de trabalho | 297 testes; **296 aprovados**; 1 falha ambiental |
| Suíte v2.3.0 — cópia extraída do ZIP | 297 testes; **296 aprovados**; 1 falha ambiental |

**Reprovado (ambiental, conhecido):** `test_v211_runtime.py::test_runtime_doctor_without_port_probe` — o `doctor` exige uvicorn/streamlit instalados, ausentes neste ambiente sem rede. Nenhuma outra falha.

Testes novos (respostas/subprocessos simulados e rotulados): `test_knowledge.py` (20), `test_active.py` (14), `test_yara.py` (12), `test_ransomware_live.py` (12), `test_auth.py` (12), `test_shodan.py` (9), além de casos novos em `test_html_dashboard.py`, `test_spiderfoot.py` e outros. Também aprovados: smoke HTTP na cópia extraída (19/19), páginas do Streamlit com interface simulada (20/20), `compileall`, `bash -n` (11 scripts) e sintaxe JavaScript.

## 3. QA funcional no navegador

Três execuções no Chromium headless, clicando em **todos** os botões, filtros e exportações de todas as 15 áreas, da sub-área SpiderFoot e das abas: servidor real (login real, banco fictício) com consultas externas desligadas — **174 cliques**; servidor real com consultas ligadas e fontes/ferramentas simuladas (ransomware.live, Shodan API, SpiderFoot, ProjectDiscovery, nuclei) — **181 cliques**; prévia estática — **184 cliques**. Resultado: **0 falhas, 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366 e 1920 px**; login, senha errada, sessão, logout e CSRF (403) conferidos.

| Área | Real (consultas desligadas) | Real (consultas ligadas + simuladores) | Prévia | Resultado |
|---|---|---|---|---|
| 📊 Visão executiva | visitada (topo testado à parte) | visitada | visitada | ✅ aprovado |
| 🔎 Análise de IOC | 19 cliques · 0 falha · 2 esperado(s) | 19 cliques · 0 falha · 2 esperado(s) | 21 cliques · 0 falha | ✅ aprovado |
| 🕸️ Grafo de conhecimento | 30 cliques · 0 falha · 1 esperado(s) | 31 cliques · 0 falha · 1 esperado(s) | 31 cliques · 0 falha | ✅ aprovado |
| 📰 Monitoramento de marca | 15 cliques · 0 falha · 2 esperado(s) | 15 cliques · 0 falha · 1 esperado(s) | 19 cliques · 0 falha | ✅ aprovado |
| 🕵️ Vazamentos e dark web | 19 cliques · 0 falha · 3 esperado(s) | 19 cliques · 0 falha · 1 esperado(s) | 19 cliques · 0 falha | ✅ aprovado |
| 🚫 Takedown | 9 cliques · 0 falha | 9 cliques · 0 falha | 9 cliques · 0 falha | ✅ aprovado |
| 🚨 Alertas e internet | 1 cliques · 0 falha · 1 esperado(s) | 1 cliques · 0 falha | 1 cliques · 0 falha | ✅ aprovado |
| 🌐 External Security Posture | 16 cliques · 0 falha · 1 esperado(s) | 16 cliques · 0 falha | 15 cliques · 0 falha | ✅ aprovado |
| 🔗 Correlação | 2 cliques · 0 falha | 2 cliques · 0 falha | 2 cliques · 0 falha | ✅ aprovado |
| 🤖 Agente de IA | 1 cliques · 0 falha | 1 cliques · 0 falha | 1 cliques · 0 falha | ✅ aprovado |
| 🛡️ CISA KEV | 1 cliques · 0 falha · 1 esperado(s) | 1 cliques · 0 falha · 1 esperado(s) | 1 cliques · 0 falha | ✅ aprovado |
| 🧩 MITRE ATT&CK | 4 cliques · 0 falha · 1 esperado(s) | 4 cliques · 0 falha · 1 esperado(s) | 4 cliques · 0 falha | ✅ aprovado |
| 📚 Histórico | 1 cliques · 0 falha | 1 cliques · 0 falha | 1 cliques · 0 falha | ✅ aprovado |
| 🔌 Integrações | 23 cliques · 0 falha · 10 esperado(s) | 24 cliques · 0 falha | 24 cliques · 0 falha | ✅ aprovado |
| ↳ 🕷️ SpiderFoot / perfil ativo | 20 cliques · 0 falha · 2 esperado(s) | 25 cliques · 0 falha · 1 esperado(s) | 23 cliques · 0 falha | ✅ aprovado |
| ⚙️ Configurações | 13 cliques · 0 falha · 2 esperado(s) | 13 cliques · 0 falha · 2 esperado(s) | 13 cliques · 0 falha | ✅ aprovado |

"Esperado" = códigos justificados um a um (ex.: 409 com consultas externas desligadas, 502 SpiderFoot sem rede, 423 MalwareBazaar sem chave).

Detalhes por área, botão e endpoint: `docs/archive/QA_FUNCIONAL_v2.3.0.md`.

## 4. Falhas encontradas e correções

| # | Onde | Falha | Correção |
|---|---|---|---|
| 1 | ⚙️ Configurações › Usuários | “Redefinir senha”/“Desativar” no **próprio** usuário encerrava a sessão em uso | botões ocultos para o próprio usuário (“você — use Alterar minha senha”) |
| 2 | 🌐 Postura › Achados ativos | fila “Corrigir primeiro” com 13 colunas: textos espremidos e colunas cortadas | colunas consolidadas (prioridade + severidade; KEV + ransomware; recomendação sob o achado; coluna Grafo só quando há ligação) |
| 3 | 🕸️ Grafo › Relações na visão | hash longo estourava o painel lateral (127 px além da área) | grade com `minmax(0,1fr)` e reticências |
| 4 | 🧭 MITRE › Matriz | nome longo do objeto vazava do cartão | reticências + dica com o nome completo |
| 5 | 🕸️ Grafo › Detalhes | chip do tipo sobreposto ao título | espaçamento corrigido |
| 6 | Achados ativos (teste intermitente) | varreduras iniciadas no mesmo segundo ordenadas errado em “O que mudou” | início da execução com microssegundos |
| 7 | 🕷️ SpiderFoot | textos herdados da v2.2.0 (“perfil ativo bloqueado…”, “domínios”) | atualizados para os novos padrões (escopo com domínios, IPs e CIDRs) |
| 8 | Prévia | login travava o Chromium sem GPU ao repintar o painel por baixo; faixa laranja; rotas faltantes (status do takedown, regra YARA → grafo) | painel fora da renderização até entrar; chip discreto “Prévia · dados ilustrativos”; rotas incluídas |
| 9 | Streamlit › SpiderFoot | perfil ativo sem campo para digitar o nome do alvo (a API exige) | campo de confirmação adicionado |
| 10 | Tela de login | legenda “arco · arco · arco” sem sentido | “trajetórias decorativas (cores sem significado)” |
| 11 | 🌐 Postura › Achados ativos (Shodan) | porta indexada pelo Shodan no domínio raiz aparecia como “visto pelo Shodan mas não confirmado” embora o naabu tivesse observado a mesma porta no mesmo IP com outro nome | cruzamento também por IP:porta; serviço com porta observada recebe “porta observada na varredura ativa; produto/versão indexados — validar” (teste novo) |
| 12 | 🔌 Integrações › Shodan | campo único “nomes ou IPs” enviaria IPs para “Resolver nomes” e nomes para “DNS reverso” (erro 400) | cada botão usa só os valores do seu tipo |
| 13 | Prévia › Shodan Monitor | “Remover” alerta sem rota simulada (404 da prévia) | rota ilustrativa incluída |
| 14 | 🌐 Postura › Achados ativos (Shodan) | CVE indexada pelo Shodan e inferida do banner mostrava “confirmado: indexado pelo Shodan e observado na varredura ativa” ao lado de “candidata — validar no ativo” | para CVEs só o nuclei confirma: “indexada pelo Shodan e inferida do banner — validar no ativo” ou “confirmado por nuclei; também indexada pelo Shodan” (teste novo) |
| 15 | 🔎 Análise de IOC › Shodan (API) | validade do certificado exibida crua (`20270310120000Z`); lista de notas do card centralizada | data formatada (dd/mm/aaaa); alinhamento corrigido |

Depois das correções, as três execuções acima foram refeitas do zero (bancos semeados novamente): **0 falhas, 0 erros JavaScript, 0 estouros horizontais**.

Nenhuma falha ficou aberta.

## 5. Integrações

| Situação | Integrações |
|---|---|
| **Funcionais sem credencial** (dependem de internet; validadas aqui só com respostas simuladas) | CISA KEV, MITRE ATT&CK, EPSS, NVD (sem chave), ThreatFox/URLhaus/Feodo (alguns exigem chave abuse.ch), DShield, CVE.org, cve.now, Shodan InternetDB, alertas CERT.br/CTIR, notícias (Google/Bing/GDELT), Mastodon, crt.sh/Cert Spotter, **ransomware.live v2** |
| **Pendentes de credencial** (cadastrar no cofre) | **Shodan API paga**, VirusTotal, AbuseIPDB, OTX, URLScan, Hybrid Analysis, MalwareBazaar/abuse.ch, **ransomware.live PRO**, YouTube, Brave Search, GitHub, Cloudflare Radar, Have I Been Pwned (no SpiderFoot), provedores do subfinder, provedor de IA externo |
| **Componentes externos opcionais** (instalar à parte) | SpiderFoot 4.0, subfinder, dnsx, naabu, httpx, nuclei, YARA (yara-python ou `yarac`) |

## 6. O que é simulado nesta entrega

* Respostas do ransomware.live (PRO e v2), Shodan API, SpiderFoot, subfinder/dnsx/naabu/httpx/nuclei e da compilação YARA — nos testes e no servidor de validação do harness (todos rotulados como simulados).
* uvicorn, FastAPI, pydantic, pytest e Streamlit foram substituídos por *shims* compatíveis do harness (sem rede e sem `pip` no ambiente de construção).
* A **prévia** (`CTI_v2.3.0_Dashboard_Preview.html`) usa respostas gravadas do servidor de validação com banco **fictício**; nada nela é dado real.

## 7. Como executar

**Ubuntu 22.04/24.04**

```bash
chmod +x install_ubuntu.sh *_ubuntu.sh scripts/*_ubuntu.sh
./install_ubuntu.sh                          # opcional: --install-projectdiscovery
./start_ubuntu.sh
# abra http://127.0.0.1:8091/login → "Criar administrador" (ou: python -m cti user-add --admin)
```

**Windows 10/11/Server (PowerShell)**

```powershell
.\install_windows.ps1                        # opcional: -InstallProjectDiscovery
.\start_windows.cmd
# abra http://127.0.0.1:8091/login → "Criar administrador"
```

Depois: libere o cofre em ⚙️ Configurações, cadastre as chaves que tiver, e — para varreduras ativas — registre o escopo com a autorização formal (responsável, referência, validade). Uso pessoal não dispensa autorização: ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos. Para desligar as varreduras ativas: `CTI_SPIDERFOOT_ALLOW_ACTIVE=false`.

Testes no ambiente-alvo:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## 8. Não testado no ambiente de construção

* APIs externas reais (sem rede), inclusive ransomware.live PRO/v2 (nomes de campos da PRO) e a Shodan API paga (formato exato das respostas e consumo de créditos por plano).
* SpiderFoot, subfinder, dnsx, naabu, httpx, nuclei e YARA reais (opções/formatos JSON e nomes de módulos a confirmar com as versões instaladas).
* uvicorn/FastAPI/Streamlit reais, PowerShell/Windows real e os downloads dos instaladores.
* O teste `test_runtime_doctor_without_port_probe` falha aqui apenas porque uvicorn/streamlit não estão instalados (falha ambiental conhecida desde a v2.1.1).

## 9. Roadmap v2.4.0

1. **Elasticsearch 8.x** como banco principal dos dados de inteligência, em instância própria (Docker Compose de laboratório com Elasticsearch + Kibana; TLS, usuários/perfis e API key no cofre; ILM; migração SQLite→Elasticsearch idempotente); SQLite mantido para usuários, sessões, cofre e configurações; **OpenSearch** como alternativa opcional pela mesma camada. Licença: ELv2/SSPL/AGPL — gratuito para uso pessoal/interno; revisão só se o CTI for distribuído ou oferecido como serviço.
2. Regras de inferência e decaimento de confiança.
3. TAXII 2.1 (importação, servidor e sincronização).
4. CrowdStrike: envio de IOCs (Falcon IOC Management, *detect-only*, bloqueio só com aprovação, expiração ligada ao decaimento) e leitura de detecções como *sightings*.
5. Wazuh: listas CDB pela API e leitura (somente leitura, cliente separado) dos alertas do indexador (`wazuh-alerts-*`) como *sightings*.
6. ProjectDiscovery tlsx, uncover, asnmap, cvemap (conferir o nome atual) e notify.

Detalhes: `docs/ROADMAP.md`.

## 10. Arquivos entregues

| Arquivo | Caminho |
|---|---|
| Pacote (ZIP) | `/mnt/workspace/working/cti230/CTI_v2.3.0_Multiplataforma.zip` |
| Somas SHA-256 (ZIP e prévia) | `/mnt/workspace/working/cti230/CTI_v2.3.0_SHA256SUMS.txt` (e `SHA256SUMS` dentro do pacote) |
| Prévia estática | `/mnt/workspace/working/cti230/CTI_v2.3.0_Dashboard_Preview.html` |
| Tour de capturas (1440 px, ordem do menu) | `/mnt/workspace/working/cti230/shots/tour/` |
| Folha de contato | `/mnt/workspace/working/cti230/shots/v230_00_todas_as_telas.png` |
| Capturas temáticas | `/mnt/workspace/working/cti230/shots/v230_*.png` |
| Relatório de validação | `RELATORIO_VALIDACAO.md` (raiz do pacote) |
| QA funcional | `docs/archive/QA_FUNCIONAL_v2.3.0.md` |
| Esta entrega | `docs/archive/ENTREGA_FINAL_v2.3.0.md` |
