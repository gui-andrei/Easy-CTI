# QA funcional — CTI v2.4.0-beta.1

Roteiro automatizado (`_harness/qa240.mjs` + `qa_page.js`, Chromium headless, fora do pacote) que entra com login real, visita **todas as 15 áreas, a sub-área SpiderFoot e todas as abas**, preenche os campos com dados fictícios e **clica em cada botão, filtro e exportação ao menos uma vez**, registrando as chamadas de API e o resultado. Também mede estouro horizontal em 1366 e 1920 px e testa logout, sessão, CSRF e redirecionamento.

Dados: banco semeado com dados **fictícios** (exemplo-marca.com, faixas de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, "Grupo Exemplo", grupos de ransomware fictícios); ransomware.live, Shodan API (inclusive Exploits e Honeyscore), SpiderFoot, ProjectDiscovery e nuclei **simulados** no servidor do harness; no 2º servidor o backend é o Elasticsearch **simulado em memória** (tests/fake_es.py), populado pela migração real a partir do banco semeado. Nenhum cluster real foi usado.

## Resumo

| Execução | Cliques | ok | erro esperado | falha | erros JS | console.error | estouro horizontal (1366/1920) |
|---|---|---|---|---|---|---|---|
| Servidor real — backend SQLite, consultas externas desligadas | 175 | 125 | 50 | 0 | 0 | 0 | nenhum (44 telas) |
| Servidor real — backend Elasticsearch SIMULADO, consultas ligadas, fontes/ferramentas simuladas | 194 | 181 | 13 | 0 | 0 | 0 | nenhum (44 telas) |
| Prévia estática (file://) | 194 | 194 | 0 | 0 | 0 | 0 | nenhum (44 telas) |

Códigos esperados: **409** consultas externas desligadas (ou recurso que exige estado/chave), **502** SpiderFoot/fonte sem rede, **400** cofre já inicializado / senha atual errada de propósito / chave sem validação por falta de rede, **422** validação, **403** trava (CSRF, papel, perfil ativo), **423** chave do MalwareBazaar não cadastrada, **401** senha errada no login e chamadas depois de sair. Nenhum outro 4xx/5xx foi aceito.


## Novidades da etapa 1 exercitadas

| Tela / controle | O que foi verificado | Resultado |
|---|---|---|
| ⚙️ Configurações › 🗄️ Banco de dados | aba, **↻ Atualizar status**, **Testar conexão**, **Inicializar índices**, **Sincronizar agora**, **1. Ensaio (dry-run)**, confirmação + **2. Migrar do SQLite** com barra de progresso e verificação | servidor Elasticsearch simulado: todos 200 (cluster VERDE, 21 índices, migração verificada); servidor SQLite: 502 "Elasticsearch inacessível…" (não há cluster) e 409 em "Sincronizar agora" — esperados e explicados na tela |
| Barra superior › **Buscar em tudo** | busca, filtro por tipo (facetas), **Carregar mais** (`search_after`), **Abrir** (navega para a área), termo curto (aviso) | backend de cluster: ok; backend SQLite: caixa desabilitada com explicação |
| 🔎 Análise de IOC | card **🍯 Honeyscore** (IP 203.0.113.45, 0,83 → "possível honeypot", sem alterar o risco) e card **💥 Exploits públicos** (CVE-2021-41773: ExploitDB e Metasploit, só metadados) | ok (capturas `shots/v240_honeyscore.png`, `shots/v240_exploits.png`) |
| 🌐 Postura › Achados ativos | selo "exploit público disponível" na fila **Corrigir primeiro** e texto da nova ordem | ok |
| 🔌 Integrações › Shodan | **Buscar exploits (1 crédito; cache)** e **Honeyscore** | ok (SQLite com consultas desligadas: exploits do cache local; Honeyscore 409 — esperado) |

## Falhas encontradas na etapa 1 e correções

| # | Onde | Falha | Correção |
|---|---|---|---|
| 1 | 🗄️ Banco de dados | textos centralizados e selo "busca global ativa" sobreposto (contêineres mantinham a classe de estado vazio) | classe removida ao renderizar; lista chave/valor alinhada à esquerda |
| 2 | 🗄️ Banco de dados › Índices | coluna de aliases cortada; "● VERDE" quebrando linha | selos "leitura"/"escrita" (nome completo na dica) e saúde sem quebra |
| 3 | Buscar em tudo | facetas com nomes técnicos das tabelas | rótulos em português (Objetos STIX, Achados ativos, Notícias…) |
| 4 | Card de exploits | link escuro sobre fundo escuro e caminho longo do Metasploit estourando a coluna | cor de link do painel e reticências com o endereço completo na dica |
| 5 | Prévia | "Carregar mais" repetia a mesma página gravada | cursor por deslocamento na prévia |
| 6 | Testes (encontrado pela suíte) | `ipaddress.is_private` trata faixas de documentação (203.0.113.0/24) como privadas — URL pública do cluster seria aceita | lista explícita de redes locais (loopback, RFC 1918, CGNAT, link-local, ULA) |
| 7 | Testes (encontrado pela suíte) | banco legado: linhas anteriores à sincronização nunca chegavam ao cluster sem migração | registro "dados anteriores à sincronização" + aviso "migração recomendada" no painel/CLI |
| 8 | Pacote | o relatório herdado da v2.3.0 continha o termo proibido na própria linha da verificação | linha reescrita; verificação passa a usar SHA-256 dos termos |

Observação do harness (não é falha do produto): três execuções do Chromium headless em paralelo travaram por disputa de recursos; as execuções finais foram feitas em sequência.

## Servidor real — backend SQLite, consultas externas desligadas

| Verificação | Resultado |
|---|---|
| /dashboard sem sessão redireciona para | /login |
| senha errada (mensagem genérica) | /login Usuário ou senha inválidos |
| login correto | /dashboard  |
| sessão do cofre | cofre: login |
| busca global (Buscar em tudo): resultados · filtro · search_after · abrir · termo curto | desabilitada (backend SQLite): Buscar em tudo — requer Elasticsearch/OpenSearch |
| Atualizar/Exportar do topo | ok |
| POST sem X-CSRF-Token (status) | 403 |
| salvar URL da API | recarregando |
| após recarregar (sessão mantida) | /dashboard admin.cti |
| encerrar sessão do cofre | sessão do cofre encerrada |
| API após sair (status) | 401 |
| /dashboard após sair | opaqueredirect 0 |

### 📊 Visão executiva

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| (sem botões próprios — atualizar/exportar do topo testados à parte) | — | ok | |

### 🔎 Análise de IOC

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| 🔎 Análise | GET /api/yara/rules → 200 | ok |  |
| 🧬 Regras YARA | GET /api/yara/rules → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| Modal YARA · regra únicauma regra por IOC | POST /api/yara/generate → 200 | ok |  |
| Modal YARA · ↻ Regenerar | POST /api/yara/generate → 200 | ok |  |
| Modal YARA · ✔ Validar | POST /api/yara/validate → 200 | ok |  |
| Modal YARA · 📋 Copiar | — (ação local) | ok |  |
| Modal YARA · ⬇ Baixar .yar | — (ação local) | ok |  |
| Modal YARA · 💾 Salvar na biblioteca | POST /api/yara/rules → 200<br>GET /api/yara/rules → 200 | ok |  |
| ↻ Carregar | GET /api/yara/rules → 200 | ok |  |
| ⬇ Exportar tudo (.yar) | GET /api/yara/rules/export → 200 | ok |  |
| Analisar IOC | POST /api/ioc/analyze → 200 | ok |  |
| 🕸️ Ver no grafo | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200<br>GET /api/knowledge/provenance/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200 | ok |  |
| 🧭 Ver técnicas na matriz | GET /api/knowledge/matrix → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| Pesquisar | GET /api/malwarebazaar/search → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Amostras recentes | GET /api/malwarebazaar/recent → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| filtro/opção bazaarKind | — (ação local) | ok |  |
| filtro/opção yaraLibKind | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: HTTP 409: Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.”

### 🕸️ Grafo de conhecimento

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Buscar | GET /api/knowledge/objects → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c/neighbors → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200<br>GET /api/knowledge/provenance/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200 | ok |  |
| ⬇ Exportar STIX (visão atual) | POST /api/knowledge/bundle → 200 | ok |  |
| 🧬 YARA da visão | POST /api/yara/generate → 200 | ok |  |
| Limpar | — (ação local) | ok |  |
| G9001 Grupo ExemploGrupo (intrusion set) · 7 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c/neighbors → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200<br>GET /api/knowledge/provenance/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200 | ok |  |
| 8.8.8.8IP · 2 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200<br>GET /api/knowledge/provenance/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200 | ok |  |
| exemplo-marca.comDomínio · 5 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--8512ea53-bfb7-5f78-be8a-f9311419be9f/neighbors → 200<br>GET /api/knowledge/provenance/domain-name--8512ea53-bfb7-5f78-be8a-f9311419be9f → 200<br>GET /api/knowledge/objects/domain-name--8512ea53-bfb7-5f78-be8a-f9311419be9f → 200 | ok |  |
| https://login.exemplo-falso.com/conta/entrarURL · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/url--135ab8a1-51a3-567b-890a-9c637725847b/neighbors → 200<br>GET /api/knowledge/objects/url--135ab8a1-51a3-567b-890a-9c637725847b → 200<br>GET /api/knowledge/provenance/url--135ab8a1-51a3-567b-890a-9c637725847b → 200 | ok |  |
| evil-exemplo-ficticio.netDomínio · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--12c95ec0-477f-56ea-bbed-83caa7b802af/neighbors → 200<br>GET /api/knowledge/objects/domain-name--12c95ec0-477f-56ea-bbed-83caa7b802af → 200<br>GET /api/knowledge/provenance/domain-name--12c95ec0-477f-56ea-bbed-83caa7b802af → 200 | ok |  |
| 198.51.100.23IP · 0 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--cec0294c-86c8-52cc-8448-ba43593736df/neighbors → 200<br>GET /api/knowledge/provenance/ipv4-addr--cec0294c-86c8-52cc-8448-ba43593736df → 200<br>GET /api/knowledge/objects/ipv4-addr--cec0294c-86c8-52cc-8448-ba43593736df → 200 | ok |  |
| c2-exemplo.netDomínio · 4 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--e85f4ff2-31fe-5c6e-b4fc-7a5a9a915ee1/neighbors → 200<br>GET /api/knowledge/objects/domain-name--e85f4ff2-31fe-5c6e-b4fc-7a5a9a915ee1 → 200<br>GET /api/knowledge/provenance/domain-name--e85f4ff2-31fe-5c6e-b4fc-7a5a9a915ee1 → 200 | ok |  |
| 203.0.113.45IP · 5 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--cb9d70c5-d244-531c-9efb-bcae57adc793/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--cb9d70c5-d244-531c-9efb-bcae57adc793 → 200<br>GET /api/knowledge/provenance/ipv4-addr--cb9d70c5-d244-531c-9efb-bcae57adc793 → 200 | ok |  |
| 9f2b5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/file--9284d06e-878c-5bd8-9c06-d420ab9c6b15/neighbors → 200<br>GET /api/knowledge/objects/file--9284d06e-878c-5bd8-9c06-d420ab9c6b15 → 200<br>GET /api/knowledge/provenance/file--9284d06e-878c-5bd8-9c06-d420ab9c6b15 → 200 | ok |  |
| CVE-2023-38408Vulnerabilidade · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/vulnerability--ec331542-778e-5e46-be3b-1f8e422c954e/neighbors → 200<br>GET /api/knowledge/objects/vulnerability--ec331542-778e-5e46-be3b-1f8e422c954e → 200<br>GET /api/knowledge/provenance/vulnerability--ec331542-778e-5e46-be3b-1f8e422c954e → 200 | ok |  |
| vpn.exemplo-marca.comDomínio · 6 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--3667a3ab-ba64-595a-9469-365d14267c28/neighbors → 200<br>GET /api/knowledge/provenance/domain-name--3667a3ab-ba64-595a-9469-365d14267c28 → 200<br>GET /api/knowledge/objects/domain-name--3667a3ab-ba64-595a-9469-365d14267c28 → 200 | ok |  |
| CVE-2019-6110Vulnerabilidade · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/vulnerability--bdef11b1-3cbd-504a-9aca-a03666529270/neighbors → 200<br>GET /api/knowledge/objects/vulnerability--bdef11b1-3cbd-504a-9aca-a03666529270 → 200<br>GET /api/knowledge/provenance/vulnerability--bdef11b1-3cbd-504a-9aca-a03666529270 → 200 | ok |  |
| www.exemplo-marca.comDomínio · 8 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f/neighbors → 200<br>GET /api/knowledge/objects/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200<br>GET /api/knowledge/provenance/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200 | ok |  |
| painel.exemplo-marca.comDomínio · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--62964e03-e147-5043-a05e-58333d8f7c8e/neighbors → 200<br>GET /api/knowledge/objects/domain-name--62964e03-e147-5043-a05e-58333d8f7c8e → 200<br>GET /api/knowledge/provenance/domain-name--62964e03-e147-5043-a05e-58333d8f7c8e → 200 | ok |  |
| mq.exemplo-marca.comDomínio · 2 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7/neighbors → 200<br>GET /api/knowledge/objects/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7 → 200<br>GET /api/knowledge/provenance/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7 → 200 | ok |  |
| ＋ | — (ação local) | ok |  |
| － | — (ação local) | ok |  |
| ⤢ | — (ação local) | ok |  |
| Expandir vizinhos | GET /api/knowledge/objects/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7/neighbors → 200<br>GET /api/knowledge/objects/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7 → 200<br>GET /api/knowledge/provenance/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7 → 200 | ok |  |
| 🧭 Ver técnicas na matriz | GET /api/knowledge/matrix → 200 | ok |  |
| ⬇ STIX | GET /api/knowledge/bundle/domain-name--2fec03b8-f19a-5d3b-bdfd-8d72d02bcbe7 → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| Ocultar | — (ação local) | ok |  |
| Importar MITRE ATT&CK | POST /api/knowledge/attack/import → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Reprocessar histórico | POST /api/knowledge/migrate → 200<br>GET /api/knowledge/stats → 200 | ok |  |
| filtro/opção kgType | — (ação local) | ok |  |
| filtro/opção kgMinConf | — (ação local) | ok |  |

### 📰 Monitoramento de marca

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ➕ Monitorar | POST /api/news/terms → 409<br>GET /api/news/history → 200<br>GET /api/social/history → 200<br>GET /api/news/terms → 200<br>GET /api/social/official → 200<br>GET /api/takedown/cases → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Coletar todos | POST /api/news/watchlist/run → 200<br>GET /api/news/terms → 200<br>GET /api/news/history → 200<br>GET /api/social/history → 200<br>GET /api/social/official → 200<br>GET /api/news/feeds → 200 | ok |  |
| 📰 Menções | — (ação local) | ok |  |
| 🕷️ Domínios parecidos (SpiderFoot) | GET /api/spiderfoot/lookalikes → 200 | ok |  |
| ⚙️ Configurar | — (ação local) | ok |  |
| Remover | DELETE /api/news/terms → 200<br>GET /api/news/terms → 200 | ok |  |
| Adicionar oficial | — (ação local) | ok |  |
| Testar e adicionar | POST /api/news/feeds → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Limpar filtros | — (ação local) | ok |  |
| 🚫 Caso #1 · novo | GET /api/takedown/cases → 200<br>GET /api/takedown/templates → 200<br>GET /api/takedown/settings → 200 | ok |  |
| Carregar domínios parecidos | GET /api/spiderfoot/lookalikes → 200 | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| 🕷️ Escaneamentos | GET /api/spiderfoot/status → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scans → 200<br>GET /api/active/runs → 200<br>GET /api/active/tools → 200<br>GET /api/active/status → 200 | ok |  |
| filtro/opção brandDays | — (ação local) | ok |  |
| filtro/opção bmFRisk | — (ação local) | ok |  |

### 🕵️ Vazamentos e dark web

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| 🔎 Busca por nome | — (ação local) | ok |  |
| 🏴 Grupos de ransomware | GET /api/ransomware/groups → 409<br>GET /api/ransomware/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| 🌎 Vítimas recentes (BR/MX) | GET /api/ransomware/victims/recent → 409<br>GET /api/ransomware/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Carregar vítimas | GET /api/ransomware/victims/recent → 409<br>GET /api/ransomware/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Buscar vítima | GET /api/ransomware/victims/search → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Pesquisar | POST /api/underground/search → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Atualizar CVEs | GET /api/underground/vulns → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Carregar grupos | GET /api/ransomware/groups → 409<br>GET /api/ransomware/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar conexão | POST /api/ransomware/test → 409<br>GET /api/ransomware/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |

Mensagens exibidas na área: “Falha: HTTP 409: Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.” · “Falha: HTTP 409: Cadastre RANSOMWARE_LIVE_API_KEY no cofre (chave gratuita em ransomware.live/my) e desbloqueie o cofre.” · “Falha: HTTP 409: Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false).”

### 🚫 Takedown

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/takedown/cases → 200 | ok |  |
| Abrir caso | POST /api/takedown/cases → 200<br>GET /api/takedown/cases → 200<br>GET /api/takedown/cases/2/email → 200 | ok |  |
| ✉️ Gerar texto | GET /api/takedown/cases/1/email → 200 | ok |  |
| 📋 Copiar texto | — (ação local) | ok |  |
| 📤 Marcar como enviado | POST /api/takedown/cases/1/status → 200<br>GET /api/takedown/cases → 200 | ok |  |
| Salvar | POST /api/takedown/settings → 200<br>GET /api/takedown/settings → 200<br>GET /api/takedown/cases/1/email → 200 | ok |  |
| filtro/opção tdKind | — (ação local) | ok |  |
| filtro/opção tdPlatform | — (ação local) | ok |  |
| filtro/opção tdTpl | — (ação local) | ok |  |

### 🚨 Alertas e internet

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar dados | GET /api/alerts → 409<br>GET /api/internet → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |

Mensagens exibidas na área: “Falha: HTTP 409: Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true no .env e reinicie.”

### 🌐 External Security Posture

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Analisar postura | GET /api/active/settings → 200<br>POST /api/posture/scan → 409<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/findings → 200<br>GET /api/active/findings → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Executar monitoramento | POST /api/posture/watchlist/run → 200<br>GET /api/active/kpis → 200 | ok |  |
| 🕷️ Contexto SpiderFoot | GET /api/spiderfoot/posture-context → 200 | ok |  |
| ↻ Corrigir primeiro | GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| O que mudou | GET /api/active/diff → 200 | ok |  |
| Inventário | GET /api/active/inventory → 200 | ok |  |
| ⬇ JSON | — (ação local) | ok |  |
| ⬇ Plano de correção (CSV) | GET /api/active/plan → 200 | ok |  |
| ⬇ Plano de correção (Markdown) | GET /api/active/plan → 200 | ok |  |
| Salvar | POST /api/active/settings → 200<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| Marcar validado | POST /api/active/findings/08d2974931f57090779e2a3a/validate → 200<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| Remover validação | POST /api/active/findings/08d2974931f57090779e2a3a/validate → 200<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| filtro/opção afTarget | — (ação local) | ok |  |
| filtro/opção afStatus | — (ação local) | ok |  |
| filtro/opção afSeverity | — (ação local) | ok |  |
| filtro/opção afEvidence | — (ação local) | ok |  |

### 🔗 Correlação

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Correlacionar JSON | POST /api/correlate → 200 | ok |  |
| Enviar arquivo | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: Selecione um arquivo JSON ou CSV.”

### 🤖 Agente de IA

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Enviar | POST /api/agent/chat → 200 | ok |  |

### 🛡️ CISA KEV

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar catálogo | GET /api/kev → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |

Mensagens exibidas na área: “Falha: HTTP 409: Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true.”

### 🧩 MITRE ATT&CK

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar catálogo | GET /api/mitre → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Montar matriz | GET /api/knowledge/matrix → 200 | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| ⬇ Camada do ATT&CK Navigator | GET /api/knowledge/matrix/navigator → 200 | ok |  |

Mensagens exibidas na área: “Falha: HTTP 409: Consultas externas desativadas. Defina CTI_EXTERNAL_LOOKUPS=true.”

### 📚 Histórico

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/investigations → 200 | ok |  |

### 🔌 Integrações

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/sources → 200 | ok |  |
| Testar conexão | POST /api/spiderfoot/test → 502<br>GET /api/spiderfoot/status → 200 | erro esperado | esperado: SpiderFoot não está rodando no ambiente de validação |
| Abrir área SpiderFoot | GET /api/spiderfoot/status → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scans → 200<br>GET /api/active/tools → 200<br>GET /api/active/runs → 200<br>GET /api/active/status → 200 | ok |  |
| Testar conexão | POST /api/ransomware/test → 409<br>GET /api/ransomware/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Abrir Vazamentos e dark web | GET /api/ransomware/status → 200 | ok |  |
| Testar conexão | POST /api/shodan/test → 409<br>GET /api/shodan/status → 200 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Salvar | POST /api/shodan/settings → 200<br>GET /api/shodan/status → 200 | ok |  |
| Descobrir (1 crédito) | POST /api/shodan/dns/domain → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Resolver nomes | GET /api/shodan/dns/resolve → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| DNS reverso | GET /api/shodan/dns/reverse → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Criar alerta | POST /api/shodan/alerts → 403 | erro esperado | esperado: trava de segurança (CSRF, papel ou trava do perfil ativo) |
| ↻ Listar alertas | GET /api/shodan/alerts → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Contar (sem créditos) | GET /api/shodan/count → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Pesquisar | POST /api/shodan/search → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Buscar exploits (1 crédito; cache) | GET /api/shodan/exploits/CVE-2021-41773 → 200<br>GET /api/shodan/status → 200 | ok |  |
| Honeyscore | GET /api/shodan/honeyscore/203.0.113.45 → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Recarregar | GET /api/active/tools → 200 | ok |  |
| Varrer domínio autorizado | GET /api/spiderfoot/status → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scans → 200<br>GET /api/active/tools → 200<br>GET /api/active/runs → 200<br>GET /api/active/status → 200 | ok |  |
| Testar (subfinder -version) | POST /api/active/tools/subfinder/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (dnsx -version) | POST /api/active/tools/dnsx/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (naabu -version) | POST /api/active/tools/naabu/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (httpx -version) | POST /api/active/tools/httpx/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (nuclei -version) | POST /api/active/tools/nuclei/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Atualizar templates do nuclei | POST /api/active/nuclei/update-templates → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| filtro/opção shPage | — (ação local) | ok |  |

Mensagens exibidas na área: “Último erro (16/12/2026, 03:18:13): SpiderFoot inacessível em http://127.0.0.1:5001 (ConnectionError). Confirme se ele está em execução.” · “Falha: HTTP 502: SpiderFoot inacessível em http://127.0.0.1:5001 (ConnectionError). Confirme se ele está em execução.” · “Falha: HTTP 409: Cadastre RANSOMWARE_LIVE_API_KEY no cofre (chave gratuita em ransomware.live/my) e desbloqueie o cofre.” · “Falha: HTTP 409: Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false).” · “Falha: HTTP 409: Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false).” · “Falha: HTTP 409: Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false).”

### ↳ 🕷️ SpiderFoot / perfil ativo

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Testar conexão | POST /api/spiderfoot/test → 502<br>GET /api/spiderfoot/status → 200 | erro esperado | esperado: SpiderFoot não está rodando no ambiente de validação |
| ⬇ Exportar JSON | GET /api/active/runs → 200 | ok |  |
| Iniciar escaneamento | POST /api/spiderfoot/scans → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Adicionar ao escopo | POST /api/spiderfoot/scope → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Varreduras | GET /api/active/runs → 200 | ok |  |
| Auditoria | GET /api/active/audit → 200 | ok |  |
| ⚡ Iniciar varredura ativa | POST /api/active/scan → 200<br>GET /api/active/runs → 200 | ok |  |
| Cancelar | POST /api/active/runs/dc39dab4cf9b412f/cancel → 422 | erro esperado | esperado: validação de entrada ou feed/fonte que não pôde ser validado sem rede |
| Ver achados | GET /api/posture/status → 200<br>GET /api/posture/history → 200<br>GET /api/posture/targets → 200<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| Registrar/renovar autorização | PUT /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/active/status → 200 | ok |  |
| Remover | DELETE /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/status → 200<br>GET /api/active/runs → 200 | ok |  |
| Testar (subfinder -version) | POST /api/active/tools/subfinder/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (dnsx -version) | POST /api/active/tools/dnsx/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (naabu -version) | POST /api/active/tools/naabu/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (httpx -version) | POST /api/active/tools/httpx/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Testar (nuclei -version) | POST /api/active/tools/nuclei/test → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| Atualizar templates do nuclei | POST /api/active/nuclei/update-templates → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Recarregar | GET /api/spiderfoot/scans → 200 | ok |  |
| filtro/opção sfProfile | — (ação local) | ok |  |
| filtro/opção actTarget | — (ação local) | ok |  |

Mensagens exibidas na área: “Consultas externas desativadas: novos escaneamentos ficam bloqueados.” · “Perfil ativo interage diretamente com o alvo (portas, banners, spider, força bruta de subdomínios). Requisitos: ✅ CTI_SPIDERFOOT_ALLOW_ACTIV” · “⚠️ Tags perigosas liberadas nesta varredura: podem derrubar serviços, gerar bloqueios ou bloquear contas. Use somente com janela de manutenç” · “SpiderFoot indisponível; exibindo apenas o histórico local. SpiderFoot inacessível em http://127.0.0.1:5001 (ConnectionError). Confirme se e” · “Falha: HTTP 409: Consultas externas desativadas (CTI_EXTERNAL_LOOKUPS=false); o SpiderFoot consultaria fontes externas em nome do CTI.”

### ⚙️ Configurações

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ⚙️ Geral | — (ação local) | ok |  |
| 🗄️ Banco de dados | GET /api/storage/status → 200 | ok |  |
| ↻ Atualizar status | GET /api/storage/status → 200 | ok |  |
| Testar conexão | POST /api/storage/test → 502 | erro esperado | esperado: no servidor com backend SQLite não há cluster Elasticsearch em 127.0.0.1:9200 (mensagem “inacessível” em pt-BR) |
| Inicializar índices | POST /api/storage/init → 502 | erro esperado | esperado: no servidor com backend SQLite não há cluster Elasticsearch em 127.0.0.1:9200 (mensagem “inacessível” em pt-BR) |
| Sincronizar agora | POST /api/storage/flush → 409 | erro esperado | esperado: backend SQLite não tem fila de sincronização |
| 1. Ensaio (dry-run) | POST /api/storage/migrate → 200 | ok |  |
| 2. Migrar do SQLite | POST /api/storage/migrate → 200<br>GET /api/storage/migrate/status → 200<br>GET /api/storage/status → 200 | ok |  |
| Entrar | POST /api/admin/login → 200<br>GET /health → 200<br>GET /api/admin/vault/status → 200<br>GET /api/sources → 200<br>GET /api/admin/secrets → 200<br>GET /api/sources → 200 | ok |  |
| Inicializar | POST /api/admin/vault/initialize → 400 | erro esperado | esperado: cofre já inicializado (botão clicado de novo) |
| Salvar | PUT /api/admin/secrets/VT_API_KEY → 200<br>GET /health → 200<br>GET /api/admin/vault/status → 200<br>GET /api/sources → 200<br>GET /api/admin/secrets → 200<br>GET /api/sources → 200 | ok |  |
| Testar salva | — (ação local) | ok |  |
| Excluir | DELETE /api/admin/secrets/VT_API_KEY → 200<br>GET /health → 200<br>GET /api/admin/vault/status → 200<br>GET /api/sources → 200<br>GET /api/admin/secrets → 200<br>GET /api/sources → 200 | ok |  |
| Alterar senha | POST /api/auth/password → 400 | erro esperado | esperado: senha atual incorreta digitada de propósito |
| Criar usuário | POST /api/auth/users → 422 | erro esperado | esperado: validação de entrada ou feed/fonte que não pôde ser validado sem rede |
| Auditoria de acesso | GET /api/auth/audit → 200 | ok |  |
| Desativar | POST /api/auth/users/2/active → 200<br>GET /api/auth/users → 200 | ok |  |
| Ativar | POST /api/auth/users/2/active → 200<br>GET /api/auth/users → 200 | ok |  |
| Redefinir senha | POST /api/auth/users/2/password → 200<br>GET /api/auth/users → 200 | ok |  |
| filtro/opção secretName | — (ação local) | ok |  |
| filtro/opção usrRole | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: HTTP 400: Credencial rejeitada, serviço indisponível ou configuração incompleta” · “Cluster inacessível. Elasticsearch inacessível em https://127.0.0.1:9200 (ConnectionError). Confira se o cluster está no ar (docs/ELASTICSEA” · “Falha: HTTP 409: Backend atual é o SQLite: não há fila de sincronização. Defina CTI_STORAGE_BACKEND=elasticsearch.” · “Falha: Elasticsearch inacessível em https://127.0.0.1:9200 (ConnectionError). Confira se o cluster está no ar (docs/ELASTICSEARCH.md).”

## Servidor real — backend Elasticsearch SIMULADO, consultas ligadas, fontes/ferramentas simuladas

| Verificação | Resultado |
|---|---|
| /dashboard sem sessão redireciona para | /login |
| senha errada (mensagem genérica) | /login Usuário ou senha inválidos |
| login correto | /dashboard  |
| sessão do cofre | cofre: login |
| busca global (Buscar em tudo): resultados · filtro · search_after · abrir · termo curto | resultados 20 · filtro 20 · carregou 40 · abriu spiderfoot · curto: Digite pelo menos 2 caracteres. |
| Atualizar/Exportar do topo | ok |
| POST sem X-CSRF-Token (status) | 403 |
| salvar URL da API | recarregando |
| após recarregar (sessão mantida) | /dashboard admin.cti |
| encerrar sessão do cofre | sessão do cofre encerrada |
| API após sair (status) | 401 |
| /dashboard após sair | opaqueredirect 0 |

### 📊 Visão executiva

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| (sem botões próprios — atualizar/exportar do topo testados à parte) | — | ok | |

### 🔎 Análise de IOC

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| 🔎 Análise | GET /api/yara/rules → 200 | ok |  |
| 🧬 Regras YARA | GET /api/yara/rules → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| Modal YARA · regra únicauma regra por IOC | POST /api/yara/generate → 200 | ok |  |
| Modal YARA · ↻ Regenerar | POST /api/yara/generate → 200 | ok |  |
| Modal YARA · ✔ Validar | POST /api/yara/validate → 200 | ok |  |
| Modal YARA · 📋 Copiar | — (ação local) | ok |  |
| Modal YARA · ⬇ Baixar .yar | — (ação local) | ok |  |
| Modal YARA · 💾 Salvar na biblioteca | POST /api/yara/rules → 200<br>GET /api/yara/rules → 200 | ok |  |
| ↻ Carregar | GET /api/yara/rules → 200 | ok |  |
| ⬇ Exportar tudo (.yar) | GET /api/yara/rules/export → 200 | ok |  |
| ⟳ Processando… | — (ação local) | ok |  |
| Pesquisar | GET /api/malwarebazaar/search → 423<br>POST /api/ioc/analyze → 200 | erro esperado | esperado: chave da fonte não cadastrada no cofre (MalwareBazaar exige chave) |
| 🕸️ Ver no grafo | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200<br>GET /api/knowledge/provenance/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200 | ok |  |
| 🧭 Ver técnicas na matriz | GET /api/knowledge/matrix → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| Amostras recentes | GET /api/malwarebazaar/recent → 423 | erro esperado | esperado: chave da fonte não cadastrada no cofre (MalwareBazaar exige chave) |
| filtro/opção bazaarKind | — (ação local) | ok |  |
| filtro/opção yaraLibKind | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: HTTP 423: Chave do MalwareBazaar não configurada ou cofre bloqueado. Entre em Configurações.”

### 🕸️ Grafo de conhecimento

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Buscar | GET /api/knowledge/objects → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c/neighbors → 200<br>GET /api/knowledge/provenance/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200 | ok |  |
| ⬇ Exportar STIX (visão atual) | POST /api/knowledge/bundle → 200 | ok |  |
| 🧬 YARA da visão | POST /api/yara/generate → 200 | ok |  |
| Limpar | — (ação local) | ok |  |
| G9001 Grupo ExemploGrupo (intrusion set) · 7 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c/neighbors → 200<br>GET /api/knowledge/provenance/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200<br>GET /api/knowledge/objects/intrusion-set--17eccb87-693b-51be-8fb6-e0c9582b687c → 200 | ok |  |
| 8.8.8.8IP · 2 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200<br>GET /api/knowledge/provenance/ipv4-addr--2f689bf9-0ff2-545f-aa61-e495eb8cecc7 → 200 | ok |  |
| 203.0.113.45IP · 5 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--cb9d70c5-d244-531c-9efb-bcae57adc793/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--cb9d70c5-d244-531c-9efb-bcae57adc793 → 200<br>GET /api/knowledge/provenance/ipv4-addr--cb9d70c5-d244-531c-9efb-bcae57adc793 → 200 | ok |  |
| 9f2b5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/file--9284d06e-878c-5bd8-9c06-d420ab9c6b15/neighbors → 200<br>GET /api/knowledge/provenance/file--9284d06e-878c-5bd8-9c06-d420ab9c6b15 → 200<br>GET /api/knowledge/objects/file--9284d06e-878c-5bd8-9c06-d420ab9c6b15 → 200 | ok |  |
| exfil-exemplo.orgDomínio · 2 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--a2fbedb8-82b8-5b2f-9766-755414005ee9/neighbors → 200<br>GET /api/knowledge/objects/domain-name--a2fbedb8-82b8-5b2f-9766-755414005ee9 → 200<br>GET /api/knowledge/provenance/domain-name--a2fbedb8-82b8-5b2f-9766-755414005ee9 → 200 | ok |  |
| c2-exemplo.netDomínio · 4 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--e85f4ff2-31fe-5c6e-b4fc-7a5a9a915ee1/neighbors → 200<br>GET /api/knowledge/provenance/domain-name--e85f4ff2-31fe-5c6e-b4fc-7a5a9a915ee1 → 200<br>GET /api/knowledge/objects/domain-name--e85f4ff2-31fe-5c6e-b4fc-7a5a9a915ee1 → 200 | ok |  |
| 198.51.100.77IP · 2 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--efb3cb24-5b02-57b0-adb6-64563650dafa/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--efb3cb24-5b02-57b0-adb6-64563650dafa → 200<br>GET /api/knowledge/provenance/ipv4-addr--efb3cb24-5b02-57b0-adb6-64563650dafa → 200 | ok |  |
| 203.0.113.10IP · 6 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--570130c0-7daf-5d1e-992f-58b53b447312/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--570130c0-7daf-5d1e-992f-58b53b447312 → 200<br>GET /api/knowledge/provenance/ipv4-addr--570130c0-7daf-5d1e-992f-58b53b447312 → 200 | ok |  |
| https://login.exemplo-falso.com/conta/entrarURL · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/url--135ab8a1-51a3-567b-890a-9c637725847b/neighbors → 200<br>GET /api/knowledge/objects/url--135ab8a1-51a3-567b-890a-9c637725847b → 200<br>GET /api/knowledge/provenance/url--135ab8a1-51a3-567b-890a-9c637725847b → 200 | ok |  |
| evil-exemplo-ficticio.netDomínio · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--12c95ec0-477f-56ea-bbed-83caa7b802af/neighbors → 200<br>GET /api/knowledge/objects/domain-name--12c95ec0-477f-56ea-bbed-83caa7b802af → 200<br>GET /api/knowledge/provenance/domain-name--12c95ec0-477f-56ea-bbed-83caa7b802af → 200 | ok |  |
| 198.51.100.23IP · 0 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/ipv4-addr--cec0294c-86c8-52cc-8448-ba43593736df/neighbors → 200<br>GET /api/knowledge/objects/ipv4-addr--cec0294c-86c8-52cc-8448-ba43593736df → 200<br>GET /api/knowledge/provenance/ipv4-addr--cec0294c-86c8-52cc-8448-ba43593736df → 200 | ok |  |
| CVE-2023-38408Vulnerabilidade · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/vulnerability--ec331542-778e-5e46-be3b-1f8e422c954e/neighbors → 200<br>GET /api/knowledge/objects/vulnerability--ec331542-778e-5e46-be3b-1f8e422c954e → 200<br>GET /api/knowledge/provenance/vulnerability--ec331542-778e-5e46-be3b-1f8e422c954e → 200 | ok |  |
| vpn.exemplo-marca.comDomínio · 6 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--3667a3ab-ba64-595a-9469-365d14267c28/neighbors → 200<br>GET /api/knowledge/objects/domain-name--3667a3ab-ba64-595a-9469-365d14267c28 → 200<br>GET /api/knowledge/provenance/domain-name--3667a3ab-ba64-595a-9469-365d14267c28 → 200 | ok |  |
| CVE-2019-6110Vulnerabilidade · 1 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/vulnerability--bdef11b1-3cbd-504a-9aca-a03666529270/neighbors → 200<br>GET /api/knowledge/objects/vulnerability--bdef11b1-3cbd-504a-9aca-a03666529270 → 200<br>GET /api/knowledge/provenance/vulnerability--bdef11b1-3cbd-504a-9aca-a03666529270 → 200 | ok |  |
| www.exemplo-marca.comDomínio · 8 rel. | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f/neighbors → 200<br>GET /api/knowledge/objects/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200<br>GET /api/knowledge/provenance/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200 | ok |  |
| ＋ | — (ação local) | ok |  |
| － | — (ação local) | ok |  |
| ⤢ | — (ação local) | ok |  |
| Expandir vizinhos | GET /api/knowledge/objects/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f/neighbors → 200<br>GET /api/knowledge/objects/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200<br>GET /api/knowledge/provenance/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200 | ok |  |
| 🧭 Ver técnicas na matriz | GET /api/knowledge/matrix → 200 | ok |  |
| ⬇ STIX | GET /api/knowledge/bundle/domain-name--ddf65804-fee4-5bb7-a4ff-e9b0a55d301f → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| Ocultar | — (ação local) | ok |  |
| Importar MITRE ATT&CK | POST /api/knowledge/attack/import → 502 | erro esperado | esperado: fonte externa sem rede no ambiente de validação |
| Reprocessar histórico | POST /api/knowledge/migrate → 200<br>GET /api/knowledge/stats → 200 | ok |  |
| filtro/opção kgType | — (ação local) | ok |  |
| filtro/opção kgMinConf | — (ação local) | ok |  |

### 📰 Monitoramento de marca

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ⟳ Processando… | — (ação local) | ok |  |
| ↻ Coletar todos | — (ação local) | ok |  |
| 📰 Menções | — (ação local) | ok |  |
| 🕷️ Domínios parecidos (SpiderFoot) | GET /api/spiderfoot/lookalikes → 200 | ok |  |
| ⚙️ Configurar | — (ação local) | ok |  |
| Adicionar oficial | POST /api/news/terms → 200<br>GET /api/news/history → 200<br>GET /api/social/history → 200<br>GET /api/takedown/cases → 200<br>GET /api/social/official → 200<br>GET /api/news/terms → 200 | ok |  |
| Limpar filtros | — (ação local) | ok |  |
| ⟳ Processando… | — (ação local) | ok |  |
| Marcar como oficial | POST /api/social/official → 200<br>GET /api/social/official → 200<br>GET /api/social/history → 200 | ok |  |
| Carregar domínios parecidos | GET /api/spiderfoot/lookalikes → 200 | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| 🕷️ Escaneamentos | GET /api/spiderfoot/status → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scans → 200<br>GET /api/active/tools → 200<br>GET /api/active/runs → 200<br>GET /api/active/status → 200 | ok |  |
| Marcar como oficial | POST /api/social/official → 200<br>GET /api/spiderfoot/lookalikes → 200 | ok |  |
| Remover | DELETE /api/news/terms → 200<br>GET /api/news/terms → 200 | ok |  |
| Remover | DELETE /api/social/official → 200<br>GET /api/social/official → 200 | ok |  |
| Testar e adicionar | POST /api/news/feeds → 422 | erro esperado | esperado: validação de entrada ou feed/fonte que não pôde ser validado sem rede |
| filtro/opção brandDays | — (ação local) | ok |  |
| filtro/opção bmFRisk | — (ação local) | ok |  |

### 🕵️ Vazamentos e dark web

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| 🔎 Busca por nome | — (ação local) | ok |  |
| 🏴 Grupos de ransomware | GET /api/ransomware/groups → 200<br>GET /api/ransomware/status → 200 | ok |  |
| 🌎 Vítimas recentes (BR/MX) | GET /api/ransomware/victims/recent → 200<br>GET /api/ransomware/status → 200 | ok |  |
| ↻ Carregar vítimas | GET /api/ransomware/victims/recent → 200<br>GET /api/ransomware/status → 200 | ok |  |
| Buscar vítima | GET /api/ransomware/victims/search → 200 | ok |  |
| 🕸️ Grupo no grafo | GET /api/knowledge/objects → 200<br>GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540/neighbors → 200<br>GET /api/knowledge/objects/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540 → 200<br>GET /api/knowledge/provenance/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540 → 200 | ok |  |
| 🧭 Técnicas | GET /api/knowledge/objects → 200<br>GET /api/knowledge/matrix → 200 | ok |  |
| ⟳ Processando… | — (ação local) | ok |  |
| Atualizar CVEs | GET /api/underground/vulns → 422<br>POST /api/underground/search → 200 | erro esperado | esperado: validação de entrada ou feed/fonte que não pôde ser validado sem rede |
| ↻ Carregar grupos | GET /api/ransomware/groups → 200<br>GET /api/ransomware/status → 200 | ok |  |
| Testar conexão | POST /api/ransomware/test → 200<br>GET /api/ransomware/status → 200 | ok |  |
| Perfil | GET /api/ransomware/group/grupoexemplo → 200 | ok |  |
| IOCs | GET /api/ransomware/iocs/grupoexemplo → 200 | ok |  |
| Importar no grafo | POST /api/ransomware/import/grupoexemplo → 200 | ok |  |
| 🕸️ Ver no grafo | GET /api/knowledge/objects → 200<br>GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540/neighbors → 200<br>GET /api/knowledge/objects/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540 → 200<br>GET /api/knowledge/provenance/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540 → 200 | ok |  |
| 🧭 Ver técnicas na matriz | GET /api/knowledge/objects → 200<br>GET /api/knowledge/matrix → 200 | ok |  |
| 🧬 Gerar regra YARA | POST /api/yara/generate → 200 | ok |  |
| 🕸️ Ver no grafo | GET /api/knowledge/stats → 200<br>GET /api/knowledge/objects/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540/neighbors → 200<br>GET /api/knowledge/objects/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540 → 200<br>GET /api/knowledge/provenance/intrusion-set--5efd17ae-e27b-5965-a5bd-09711c678540 → 200 | ok |  |
| 🧭 Ver técnicas na matriz | GET /api/knowledge/matrix → 200 | ok |  |

Mensagens exibidas na área: “Alegação de criminosos publicada em site de vazamento — não confirma comprometimento.”

### 🚫 Takedown

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/takedown/cases → 200 | ok |  |
| Abrir caso | POST /api/takedown/cases → 200<br>GET /api/takedown/cases → 200<br>GET /api/takedown/cases/2/email → 200 | ok |  |
| ✉️ Gerar texto | GET /api/takedown/cases/3/email → 200 | ok |  |
| 📋 Copiar texto | — (ação local) | ok |  |
| 📤 Marcar como enviado | POST /api/takedown/cases/3/status → 200<br>GET /api/takedown/cases → 200 | ok |  |
| Salvar | POST /api/takedown/settings → 200<br>GET /api/takedown/settings → 200<br>GET /api/takedown/cases/3/email → 200 | ok |  |
| filtro/opção tdKind | — (ação local) | ok |  |
| filtro/opção tdPlatform | — (ação local) | ok |  |
| filtro/opção tdTpl | — (ação local) | ok |  |

### 🚨 Alertas e internet

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ⟳ Processando… | GET /api/internet → 200 | ok |  |

### 🌐 External Security Posture

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ⟳ Processando… | GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/findings → 200<br>GET /api/active/findings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| ⟳ Processando… | POST /api/posture/scan → 200<br>GET /api/alerts → 200 | ok |  |
| 🕷️ Contexto SpiderFoot | GET /api/spiderfoot/posture-context → 200<br>POST /api/posture/watchlist/run → 200 | ok |  |
| ↻ Corrigir primeiro | GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| O que mudou | GET /api/active/diff → 200 | ok |  |
| Inventário | GET /api/active/inventory → 200 | ok |  |
| ⬇ JSON | — (ação local) | ok |  |
| ⬇ Plano de correção (CSV) | GET /api/active/plan → 200 | ok |  |
| ⬇ Plano de correção (Markdown) | GET /api/active/plan → 200 | ok |  |
| Salvar | POST /api/active/settings → 200<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| Marcar validado | POST /api/active/findings/08d2974931f57090779e2a3a/validate → 200<br>GET /api/active/settings → 200<br>GET /api/active/findings → 200<br>GET /api/active/kpis → 200 | ok |  |
| Remover validação | POST /api/active/findings/08d2974931f57090779e2a3a/validate → 200<br>GET /api/active/findings → 200<br>GET /api/active/settings → 200<br>GET /api/active/kpis → 200 | ok |  |
| filtro/opção afTarget | — (ação local) | ok |  |
| filtro/opção afStatus | — (ação local) | ok |  |
| filtro/opção afSeverity | — (ação local) | ok |  |
| filtro/opção afEvidence | — (ação local) | ok |  |

### 🔗 Correlação

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Correlacionar JSON | POST /api/correlate → 200 | ok |  |
| Enviar arquivo | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: Selecione um arquivo JSON ou CSV.”

### 🤖 Agente de IA

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Enviar | POST /api/agent/chat → 200 | ok |  |

### 🛡️ CISA KEV

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar catálogo | GET /api/kev → 502 | erro esperado | esperado: fonte externa sem rede no ambiente de validação |

Mensagens exibidas na área: “Falha: HTTP 502: Falha ao consultar feed público”

### 🧩 MITRE ATT&CK

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar catálogo | GET /api/mitre → 502 | erro esperado | esperado: fonte externa sem rede no ambiente de validação |
| Montar matriz | GET /api/knowledge/matrix → 200 | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| ⬇ Camada do ATT&CK Navigator | GET /api/knowledge/matrix/navigator → 200 | ok |  |

Mensagens exibidas na área: “Falha: HTTP 502: Falha ao consultar feed público”

### 📚 Histórico

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/investigations → 200 | ok |  |

### 🔌 Integrações

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/sources → 200 | ok |  |
| Testar conexão | POST /api/spiderfoot/test → 200<br>GET /api/spiderfoot/status → 200 | ok |  |
| Abrir área SpiderFoot | GET /api/spiderfoot/status → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scans → 200<br>GET /api/active/tools → 200<br>GET /api/active/runs → 200<br>GET /api/active/status → 200 | ok |  |
| Testar conexão | POST /api/ransomware/test → 200<br>GET /api/ransomware/status → 200 | ok |  |
| Abrir Vazamentos e dark web | GET /api/ransomware/status → 200 | ok |  |
| Testar conexão | POST /api/shodan/test → 200<br>GET /api/shodan/status → 200 | ok |  |
| Salvar | POST /api/shodan/settings → 200<br>GET /api/shodan/status → 200 | ok |  |
| Descobrir (1 crédito) | POST /api/shodan/dns/domain → 200<br>GET /api/shodan/status → 200 | ok |  |
| Resolver nomes | GET /api/shodan/dns/resolve → 200 | ok |  |
| DNS reverso | GET /api/shodan/dns/reverse → 200 | ok |  |
| Criar alerta | POST /api/shodan/alerts → 403 | erro esperado | esperado: trava de segurança (CSRF, papel ou trava do perfil ativo) |
| ↻ Listar alertas | GET /api/shodan/alerts → 200<br>GET /api/shodan/alerts/triggers → 200 | ok |  |
| Remover | DELETE /api/shodan/alerts/SIMUL4D0 → 200<br>GET /api/shodan/alerts → 200<br>GET /api/shodan/alerts/triggers → 200 | ok |  |
| Contar (sem créditos) | GET /api/shodan/count → 200 | ok |  |
| Pesquisar | POST /api/shodan/search → 200<br>GET /api/shodan/status → 200 | ok |  |
| Buscar exploits (1 crédito; cache) | GET /api/shodan/exploits/CVE-2021-41773 → 200<br>GET /api/shodan/status → 200 | ok |  |
| Honeyscore | GET /api/shodan/honeyscore/203.0.113.45 → 200 | ok |  |
| ↻ Recarregar | GET /api/active/tools → 200 | ok |  |
| Varrer domínio autorizado | GET /api/spiderfoot/status → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scans → 200<br>GET /api/active/runs → 200<br>GET /api/active/tools → 200<br>GET /api/active/status → 200 | ok |  |
| Testar (subfinder -version) | POST /api/active/tools/subfinder/test → 200 | ok |  |
| Testar (dnsx -version) | POST /api/active/tools/dnsx/test → 200 | ok |  |
| Testar (naabu -version) | POST /api/active/tools/naabu/test → 200 | ok |  |
| Testar (httpx -version) | POST /api/active/tools/httpx/test → 200 | ok |  |
| Testar (nuclei -version) | POST /api/active/tools/nuclei/test → 200 | ok |  |
| Atualizar templates do nuclei | POST /api/active/nuclei/update-templates → 200 | ok |  |
| filtro/opção shPage | — (ação local) | ok |  |

Mensagens exibidas na área: “Último erro: /victims/search: ConnectionError” · “Último erro: /shodan/host/{ip} · HTTP 404”

### ↳ 🕷️ SpiderFoot / perfil ativo

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Testar conexão | POST /api/spiderfoot/test → 200<br>GET /api/spiderfoot/status → 200 | ok |  |
| ⬇ Exportar JSON | GET /api/active/runs → 200 | ok |  |
| Iniciar escaneamento | POST /api/spiderfoot/scans → 200<br>GET /api/spiderfoot/scans → 200 | ok |  |
| Adicionar ao escopo | POST /api/spiderfoot/scope → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| ↻ Varreduras | GET /api/active/runs → 200 | ok |  |
| Auditoria | GET /api/active/audit → 200 | ok |  |
| ⚡ Iniciar varredura ativa | POST /api/active/scan → 200<br>GET /api/active/runs → 200 | ok |  |
| Cancelar | POST /api/active/runs/68b06f26c2a24372/cancel → 200<br>GET /api/active/runs → 200 | ok |  |
| Ver achados | GET /api/posture/status → 200<br>GET /api/posture/targets → 200<br>GET /api/posture/history → 200<br>GET /api/active/findings → 200<br>GET /api/active/settings → 200<br>GET /api/active/kpis → 200 | ok |  |
| Registrar/renovar autorização | PUT /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/active/status → 200 | ok |  |
| Remover | DELETE /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/scope → 200<br>GET /api/spiderfoot/status → 200<br>GET /api/active/runs → 200 | ok |  |
| Testar (subfinder -version) | POST /api/active/tools/subfinder/test → 200 | ok |  |
| Testar (dnsx -version) | POST /api/active/tools/dnsx/test → 200 | ok |  |
| Testar (naabu -version) | POST /api/active/tools/naabu/test → 200 | ok |  |
| Testar (httpx -version) | POST /api/active/tools/httpx/test → 200 | ok |  |
| Testar (nuclei -version) | POST /api/active/tools/nuclei/test → 200 | ok |  |
| Atualizar templates do nuclei | POST /api/active/nuclei/update-templates → 200 | ok |  |
| ↻ Recarregar | GET /api/spiderfoot/scans → 200 | ok |  |
| Estado | GET /api/spiderfoot/scans/SFSCAN01 → 200 | ok |  |
| Resultados | GET /api/spiderfoot/scans/SFSCAN01/results → 200 | ok |  |
| Correlações | GET /api/spiderfoot/scans/SFSCAN01/correlations → 200 | ok |  |
| Importar | POST /api/spiderfoot/scans/SFSCAN01/import → 200<br>GET /api/spiderfoot/scans → 200 | ok |  |
| Parar | POST /api/spiderfoot/scans/SFSCAN01/stop → 409 | erro esperado | esperado: consultas externas desligadas (CTI_EXTERNAL_LOOKUPS=false) ou recurso que exige a API PRO/estado prévio |
| filtro/opção sfProfile | — (ação local) | ok |  |
| filtro/opção actTarget | — (ação local) | ok |  |

Mensagens exibidas na área: “Perfil ativo interage diretamente com o alvo (portas, banners, spider, força bruta de subdomínios). Requisitos: ✅ CTI_SPIDERFOOT_ALLOW_ACTIV” · “⚠️ Tags perigosas liberadas nesta varredura: podem derrubar serviços, gerar bloqueios ou bloquear contas. Use somente com janela de manutenç” · “Falha: HTTP 409: Scan SFSCAN01 has already finished.”

### ⚙️ Configurações

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ⚙️ Geral | — (ação local) | ok |  |
| 🗄️ Banco de dados | GET /api/storage/status → 200<br>GET /api/storage/kpis → 200 | ok |  |
| ↻ Atualizar status | GET /api/storage/status → 200<br>GET /api/storage/kpis → 200 | ok |  |
| Testar conexão | POST /api/storage/test → 200<br>GET /api/storage/status → 200<br>GET /api/storage/kpis → 200 | ok |  |
| Inicializar índices | POST /api/storage/init → 200<br>GET /api/storage/status → 200<br>GET /api/storage/kpis → 200 | ok |  |
| Sincronizar agora | POST /api/storage/flush → 200<br>GET /api/storage/status → 200<br>GET /api/storage/kpis → 200 | ok |  |
| 1. Ensaio (dry-run) | POST /api/storage/migrate → 200 | ok |  |
| 2. Migrar do SQLite | POST /api/storage/migrate → 200<br>GET /api/storage/migrate/status → 200<br>GET /api/storage/migrate/status → 200<br>GET /api/storage/migrate/status → 200<br>GET /api/storage/migrate/status → 200<br>GET /api/storage/migrate/status → 200 | ok |  |
| Entrar | POST /api/admin/login → 200<br>GET /health → 200<br>GET /api/admin/vault/status → 200<br>GET /api/sources → 200<br>GET /api/admin/secrets → 200<br>GET /api/sources → 200 | ok |  |
| Inicializar | POST /api/admin/vault/initialize → 400 | erro esperado | esperado: cofre já inicializado (botão clicado de novo) |
| Salvar | PUT /api/admin/secrets/VT_API_KEY → 200<br>GET /api/admin/vault/status → 200<br>GET /health → 200<br>GET /api/sources → 200<br>GET /api/admin/secrets → 200<br>GET /api/sources → 200 | ok |  |
| Testar salva | — (ação local) | ok |  |
| Excluir | DELETE /api/admin/secrets/VT_API_KEY → 200<br>GET /health → 200<br>GET /api/admin/vault/status → 200<br>GET /api/sources → 200<br>GET /api/admin/secrets → 200<br>GET /api/sources → 200 | ok |  |
| Alterar senha | POST /api/auth/password → 400 | erro esperado | esperado: senha atual incorreta digitada de propósito |
| Criar usuário | POST /api/auth/users → 422 | erro esperado | esperado: validação de entrada ou feed/fonte que não pôde ser validado sem rede |
| Auditoria de acesso | GET /api/auth/audit → 200 | ok |  |
| Desativar | POST /api/auth/users/2/active → 200<br>GET /api/auth/users → 200 | ok |  |
| Ativar | POST /api/auth/users/2/active → 200<br>GET /api/auth/users → 200 | ok |  |
| Redefinir senha | POST /api/auth/users/2/password → 200<br>GET /api/auth/users → 200 | ok |  |
| filtro/opção secretName | — (ação local) | ok |  |
| filtro/opção usrRole | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: HTTP 400: Credencial rejeitada, serviço indisponível ou configuração incompleta”

## Prévia estática (file://)

| Verificação | Resultado |
|---|---|
| tela de login da prévia entra com qualquer usuário | True |
| busca global (Buscar em tudo): resultados · filtro · search_after · abrir · termo curto | resultados 20 · filtro 11 · carregou 40 · abriu graph · curto: Digite pelo menos 2 caracteres. |
| Atualizar/Exportar do topo | ok |

### 📊 Visão executiva

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| (sem botões próprios — atualizar/exportar do topo testados à parte) | — | ok | |

### 🔎 Análise de IOC

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| 🔎 Análise | — (ação local) | ok |  |
| 🧬 Regras YARA | — (ação local) | ok |  |
| 🧬 Gerar regra YARA | — (ação local) | ok |  |
| Modal YARA · regra únicauma regra por IOC | — (ação local) | ok |  |
| Modal YARA · ↻ Regenerar | — (ação local) | ok |  |
| Modal YARA · ✔ Validar | — (ação local) | ok |  |
| Modal YARA · 📋 Copiar | — (ação local) | ok |  |
| Modal YARA · ⬇ Baixar .yar | — (ação local) | ok |  |
| Modal YARA · 💾 Salvar na biblioteca | — (ação local) | ok |  |
| ↻ Carregar | — (ação local) | ok |  |
| ⬇ Exportar tudo (.yar) | — (ação local) | ok |  |
| Ver/editar | — (ação local) | ok |  |
| ⬇ .yar | — (ação local) | ok |  |
| 🕸️ Grafo | — (ação local) | ok |  |
| Excluir | — (ação local) | ok |  |
| Analisar IOC | POST /api/ioc/analyze → 200 | ok |  |
| 🧬 Gerar regra YARA | — (ação local) | ok |  |
| Pesquisar | GET /api/malwarebazaar/search → 200 | ok |  |
| Amostras recentes | GET /api/malwarebazaar/recent → 200 | ok |  |
| filtro/opção bazaarKind | — (ação local) | ok |  |
| filtro/opção yaraLibKind | — (ação local) | ok |  |

### 🕸️ Grafo de conhecimento

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Buscar | — (ação local) | ok |  |
| ⬇ Exportar STIX (visão atual) | — (ação local) | ok |  |
| 🧬 YARA da visão | — (ação local) | ok |  |
| Limpar | — (ação local) | ok |  |
| G9001 Grupo ExemploGrupo (intrusion set) · 7 rel. | — (ação local) | ok |  |
| 8.8.8.8IP · 0 rel. | — (ação local) | ok |  |
| https://login.exemplo-falso.com/conta/entrarURL · 1 rel. | — (ação local) | ok |  |
| evil-exemplo-ficticio.netDomínio · 1 rel. | — (ação local) | ok |  |
| 203.0.113.10IP · 6 rel. | — (ação local) | ok |  |
| 203.0.113.45IP · 5 rel. | — (ação local) | ok |  |
| 198.51.100.23IP · 0 rel. | — (ação local) | ok |  |
| c2-exemplo.netDomínio · 4 rel. | — (ação local) | ok |  |
| 9f2b5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c5e7c | — (ação local) | ok |  |
| CVE-2023-38408Vulnerabilidade · 1 rel. | — (ação local) | ok |  |
| vpn.exemplo-marca.comDomínio · 6 rel. | — (ação local) | ok |  |
| CVE-2019-6110Vulnerabilidade · 1 rel. | — (ação local) | ok |  |
| www.exemplo-marca.comDomínio · 8 rel. | — (ação local) | ok |  |
| painel.exemplo-marca.comDomínio · 1 rel. | — (ação local) | ok |  |
| mq.exemplo-marca.comDomínio · 2 rel. | — (ação local) | ok |  |
| ＋ | — (ação local) | ok |  |
| － | — (ação local) | ok |  |
| ⤢ | — (ação local) | ok |  |
| Expandir vizinhos | — (ação local) | ok |  |
| 🧭 Ver técnicas na matriz | — (ação local) | ok |  |
| ⬇ STIX | — (ação local) | ok |  |
| 🧬 Gerar regra YARA | — (ação local) | ok |  |
| Ocultar | — (ação local) | ok |  |
| Importar MITRE ATT&CK | — (ação local) | ok |  |
| Reprocessar histórico | — (ação local) | ok |  |
| filtro/opção kgType | — (ação local) | ok |  |
| filtro/opção kgMinConf | — (ação local) | ok |  |

### 📰 Monitoramento de marca

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ➕ Monitorar | POST /api/news/terms → 200<br>GET /api/news/terms → 200<br>GET /api/news/feeds → 200<br>GET /api/social/history → 200<br>GET /api/news/history → 200<br>GET /api/social/official → 200 | ok |  |
| ↻ Coletar todos | POST /api/news/watchlist/run → 200<br>GET /api/news/terms → 200<br>GET /api/news/feeds → 200<br>GET /api/social/history → 200<br>GET /api/news/history → 200<br>GET /api/social/official → 200 | ok |  |
| 📰 Menções | — (ação local) | ok |  |
| 🕷️ Domínios parecidos (SpiderFoot) | GET /api/spiderfoot/lookalikes → 200 | ok |  |
| ⚙️ Configurar | — (ação local) | ok |  |
| Remover | DELETE /api/news/terms → 200<br>GET /api/news/terms → 200 | ok |  |
| Adicionar oficial | POST /api/social/official → 200<br>GET /api/social/official → 200<br>GET /api/social/history → 200 | ok |  |
| Remover | DELETE /api/social/official → 200 | ok |  |
| Remover | GET /api/social/official → 200<br>DELETE /api/social/official → 200<br>GET /api/social/official → 200 | ok |  |
| Testar e adicionar | POST /api/news/feeds → 200<br>GET /api/news/terms → 200<br>GET /api/news/feeds → 200 | ok |  |
| Remover | DELETE /api/news/feeds → 200<br>GET /api/news/feeds → 200<br>GET /api/news/terms → 200 | ok |  |
| Carregar domínios parecidos | GET /api/spiderfoot/lookalikes → 200 | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| 🕷️ Escaneamentos | — (ação local) | ok |  |
| Marcar como oficial | POST /api/social/official → 200<br>GET /api/spiderfoot/lookalikes → 200 | ok |  |
| 🚫 Abrir takedown | — (ação local) | ok |  |
| filtro/opção brandDays | — (ação local) | ok |  |
| filtro/opção bmFTerm | — (ação local) | ok |  |
| filtro/opção bmFRisk | — (ação local) | ok |  |

### 🕵️ Vazamentos e dark web

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| 🔎 Busca por nome | — (ação local) | ok |  |
| 🏴 Grupos de ransomware | — (ação local) | ok |  |
| 🌎 Vítimas recentes (BR/MX) | — (ação local) | ok |  |
| ↻ Carregar vítimas | — (ação local) | ok |  |
| Buscar vítima | — (ação local) | ok |  |
| 🕸️ Grupo no grafo | — (ação local) | ok |  |
| 🧭 Técnicas | — (ação local) | ok |  |
| Pesquisar | POST /api/underground/search → 200 | ok |  |
| Atualizar CVEs | GET /api/underground/vulns → 200 | ok |  |
| ↻ Carregar grupos | — (ação local) | ok |  |
| Testar conexão | — (ação local) | ok |  |
| Perfil | — (ação local) | ok |  |
| IOCs | — (ação local) | ok |  |
| Importar no grafo | — (ação local) | ok |  |
| 🕸️ Ver no grafo | — (ação local) | ok |  |
| 🧭 Ver técnicas na matriz | — (ação local) | ok |  |
| 🧬 Gerar regra YARA | — (ação local) | ok |  |
| 🕸️ Ver no grafo | — (ação local) | ok |  |
| 🧭 Ver técnicas na matriz | — (ação local) | ok |  |

Mensagens exibidas na área: “Alegação de criminosos publicada em site de vazamento — não confirma comprometimento.”

### 🚫 Takedown

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | — (ação local) | ok |  |
| Abrir caso | — (ação local) | ok |  |
| ✉️ Gerar texto | — (ação local) | ok |  |
| 📋 Copiar texto | — (ação local) | ok |  |
| 📤 Marcar como enviado | — (ação local) | ok |  |
| Salvar | — (ação local) | ok |  |
| filtro/opção tdKind | — (ação local) | ok |  |
| filtro/opção tdPlatform | — (ação local) | ok |  |
| filtro/opção tdTpl | — (ação local) | ok |  |

### 🚨 Alertas e internet

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar dados | GET /api/internet → 200<br>GET /api/alerts → 200 | ok |  |

### 🌐 External Security Posture

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Analisar postura | POST /api/posture/scan → 200 | ok |  |
| Executar monitoramento | POST /api/posture/watchlist/run → 200 | ok |  |
| 🕷️ Contexto SpiderFoot | GET /api/spiderfoot/posture-context → 200 | ok |  |
| ↻ Corrigir primeiro | — (ação local) | ok |  |
| O que mudou | — (ação local) | ok |  |
| Inventário | — (ação local) | ok |  |
| ⬇ JSON | — (ação local) | ok |  |
| ⬇ Plano de correção (CSV) | — (ação local) | ok |  |
| ⬇ Plano de correção (Markdown) | — (ação local) | ok |  |
| Salvar | — (ação local) | ok |  |
| Marcar validado | — (ação local) | ok |  |
| filtro/opção afTarget | — (ação local) | ok |  |
| filtro/opção afStatus | — (ação local) | ok |  |
| filtro/opção afSeverity | — (ação local) | ok |  |
| filtro/opção afEvidence | — (ação local) | ok |  |

### 🔗 Correlação

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Correlacionar JSON | POST /api/correlate → 200 | ok |  |
| Enviar arquivo | — (ação local) | ok |  |

Mensagens exibidas na área: “Falha: Selecione um arquivo JSON ou CSV.”

### 🤖 Agente de IA

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Enviar | POST /api/agent/chat → 200 | ok |  |

### 🛡️ CISA KEV

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar catálogo | GET /api/kev → 200 | ok |  |

### 🧩 MITRE ATT&CK

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Atualizar catálogo | GET /api/mitre → 200 | ok |  |
| Montar matriz | — (ação local) | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| ⬇ Camada do ATT&CK Navigator | — (ação local) | ok |  |

### 📚 Histórico

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | GET /api/investigations → 200 | ok |  |

### 🔌 Integrações

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ↻ Recarregar | — (ação local) | ok |  |
| Testar conexão | POST /api/spiderfoot/test → 200 | ok |  |
| Abrir área SpiderFoot | — (ação local) | ok |  |
| Testar conexão | — (ação local) | ok |  |
| Abrir Vazamentos e dark web | — (ação local) | ok |  |
| Testar conexão | — (ação local) | ok |  |
| Salvar | — (ação local) | ok |  |
| Descobrir (1 crédito) | — (ação local) | ok |  |
| Resolver nomes | — (ação local) | ok |  |
| DNS reverso | — (ação local) | ok |  |
| Criar alerta | — (ação local) | ok |  |
| ↻ Listar alertas | — (ação local) | ok |  |
| Remover | — (ação local) | ok |  |
| Contar (sem créditos) | — (ação local) | ok |  |
| Pesquisar | — (ação local) | ok |  |
| Buscar exploits (1 crédito; cache) | — (ação local) | ok |  |
| Honeyscore | — (ação local) | ok |  |
| ↻ Recarregar | — (ação local) | ok |  |
| Varrer domínio autorizado | — (ação local) | ok |  |
| Testar (subfinder -version) | — (ação local) | ok |  |
| Testar (dnsx -version) | — (ação local) | ok |  |
| Testar (naabu -version) | — (ação local) | ok |  |
| Testar (httpx -version) | — (ação local) | ok |  |
| Testar (nuclei -version) | — (ação local) | ok |  |
| Atualizar templates do nuclei | — (ação local) | ok |  |
| filtro/opção shPage | — (ação local) | ok |  |

### ↳ 🕷️ SpiderFoot / perfil ativo

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| Testar conexão | POST /api/spiderfoot/test → 200 | ok |  |
| ⬇ Exportar JSON | — (ação local) | ok |  |
| Iniciar escaneamento | — (ação local) | ok |  |
| Adicionar ao escopo | — (ação local) | ok |  |
| Registrar/renovar autorização | — (ação local) | ok |  |
| Remover | — (ação local) | ok |  |
| ↻ Varreduras | — (ação local) | ok |  |
| Auditoria | — (ação local) | ok |  |
| Ver achados | GET /api/posture/history → 200<br>GET /api/posture/targets → 200<br>GET /api/posture/status → 200 | ok |  |
| Testar (subfinder -version) | — (ação local) | ok |  |
| Testar (dnsx -version) | — (ação local) | ok |  |
| Testar (naabu -version) | — (ação local) | ok |  |
| Testar (httpx -version) | — (ação local) | ok |  |
| Testar (nuclei -version) | — (ação local) | ok |  |
| Atualizar templates do nuclei | — (ação local) | ok |  |
| ↻ Recarregar | — (ação local) | ok |  |
| Estado | — (ação local) | ok |  |
| Resultados | — (ação local) | ok |  |
| Correlações | — (ação local) | ok |  |
| Importar | — (ação local) | ok |  |
| Parar | — (ação local) | ok |  |
| filtro/opção sfProfile | — (ação local) | ok |  |
| filtro/opção actTarget | — (ação local) | ok |  |

Mensagens exibidas na área: “Perfil ativo interage diretamente com o alvo (portas, banners, spider, força bruta de subdomínios). Requisitos: ✅ CTI_SPIDERFOOT_ALLOW_ACTIV” · “⚠️ Tags perigosas liberadas nesta varredura: podem derrubar serviços, gerar bloqueios ou bloquear contas. Use somente com janela de manutenç” · “Falha: HTTP 409: Scan SFSCAN01 has already finished.”

### ⚙️ Configurações

| Botão / controle | Endpoints chamados | Resultado | Observação |
|---|---|---|---|
| ⚙️ Geral | — (ação local) | ok |  |
| 🗄️ Banco de dados | — (ação local) | ok |  |
| ↻ Atualizar status | — (ação local) | ok |  |
| Testar conexão | — (ação local) | ok |  |
| Inicializar índices | — (ação local) | ok |  |
| Sincronizar agora | — (ação local) | ok |  |
| 1. Ensaio (dry-run) | — (ação local) | ok |  |
| 2. Migrar do SQLite | — (ação local) | ok |  |
| Entrar | POST /api/admin/login → 200 | ok |  |
| Inicializar | GET /api/admin/vault/status → 200<br>POST /api/admin/vault/initialize → 200<br>GET /api/admin/secrets → 200<br>GET /api/admin/vault/status → 200<br>GET /api/admin/secrets → 200 | ok |  |
| Salvar | PUT /api/admin/secrets/VT_API_KEY → 200<br>GET /api/admin/vault/status → 200 | ok |  |
| Testar salva | GET /api/admin/secrets → 200<br>POST /api/admin/secrets/VT_API_KEY/test → 200<br>GET /api/admin/vault/status → 200 | ok |  |
| Excluir | DELETE /api/admin/secrets/VT_API_KEY → 200<br>GET /api/admin/secrets → 200<br>GET /api/admin/vault/status → 200 | ok |  |
| Alterar senha | GET /api/admin/secrets → 200 | ok |  |
| Criar usuário | — (ação local) | ok |  |
| Auditoria de acesso | — (ação local) | ok |  |
| Desativar | — (ação local) | ok |  |
| Redefinir senha | — (ação local) | ok |  |
| Ativar | — (ação local) | ok |  |
| filtro/opção secretName | — (ação local) | ok |  |
| filtro/opção usrRole | — (ação local) | ok |  |

## Não testado aqui

- APIs externas reais (VirusTotal, OTX, AbuseIPDB, Shodan API paga, ransomware.live PRO/v2, NVD, KEV/EPSS online etc.; o Shodan foi exercitado com API simulada no servidor “consultas ligadas”) — sem rede no ambiente de construção.
- SpiderFoot, subfinder, dnsx, naabu, httpx, nuclei e yara/yarac reais — simulados; validar no ambiente-alvo com ativos próprios autorizados.
- uvicorn e Streamlit reais (o harness usa substitutos compatíveis), PowerShell/Windows real e downloads dos instaladores.
- Downloads de arquivos foram bloqueados no navegador de teste; o conteúdo exportado é verificado pelos testes automatizados.
