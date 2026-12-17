# Shodan no CTI (v2.3.0; Exploits e Honeyscore na v2.4.0)

O CTI usa o Shodan de forma **passiva**: lê o que o Shodan **já indexou**. Há dois modos:

| Modo | Quando | O que traz |
|---|---|---|
| **Shodan API (paga)** — `https://api.shodan.io` | chave `SHODAN_API_KEY` no cofre (liberado) e opção “usar API paga quando disponível” ligada | banners completos (porta, transporte, produto, versão, CPE, CVEs indexadas, certificado TLS, título/servidor HTTP), hostnames, organização, ISP, ASN, localização, última atualização, histórico; busca, DNS e Shodan Monitor |
| **Shodan InternetDB (gratuito)** | sem chave, cofre bloqueado ou opção desligada | portas, CVEs, hostnames, CPEs e tags (resumo) |

## Configuração

1. Cofre → **Gerenciar credencial → SHODAN_API_KEY** → Salvar → **Testar salva** (usa `/api-info`).
2. **Integrações → 🛰️ Shodan**: estado, plano, créditos de consulta/varredura, IPs monitorados, **Testar conexão**, opção “usar API paga quando disponível”, limite diário de créditos e créditos por varredura.

```env
CTI_SHODAN_USE_API=true                 # usar a API paga quando a chave estiver no cofre
CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY=20 # limite LOCAL de créditos de consulta por dia
CTI_SHODAN_SCAN_QUERY_CREDITS=2         # créditos de consulta por "Varrer domínio autorizado"
CTI_SHODAN_MAX_HOSTS_PER_SCAN=50        # IPs consultados por varredura
```

A chave vai apenas como parâmetro `key` da requisição; **nunca** aparece em logs, mensagens de erro, auditoria ou respostas da API do CTI (redação automática).

## Planos e créditos

Os preços e limites atuais dos planos **não foram verificados nesta entrega** — consulte a página oficial de preços do Shodan (https://account.shodan.io/billing e https://www.shodan.io/pricing). O cartão mostra os créditos reais retornados por `/api-info`.

| Endpoint | Uso no CTI | Créditos de consulta |
|---|---|---|
| `GET /api-info` | Testar conexão / cartão | não consome |
| `GET /shodan/host/{ip}` (`history`, `minify`) | Análise de IOC (IP), postura, etapa Shodan do fluxo | não consome |
| `GET /shodan/host/count` | “Contar (sem créditos)” | não consome |
| `GET /shodan/host/search` | “Pesquisar” | **1 por página** quando a consulta tem filtro (`porta:`, `hostname:`…) ou a página é > 1 — o CTI mostra o custo estimado e pede confirmação |
| `GET /dns/domain/{domínio}` | descoberta de subdomínios (somente domínio raiz **autorizado**) | **1 por consulta** |
| `GET /dns/resolve`, `GET /dns/reverse` | resolver nomes / DNS reverso | não consome |
| `GET/POST/DELETE /shodan/alert` | Shodan Monitor para IPs/CIDRs do **escopo autorizado** (administrador) | conta no limite de IPs monitorados do plano |

O CTI aplica um **limite diário local** de créditos (`CTI_SHODAN_MAX_QUERY_CREDITS_PER_DAY`, padrão 20) e recusa (HTTP 409) antes de chamar o Shodan quando o limite seria ultrapassado.

### Por que não usamos `/shodan/scan`

A varredura sob demanda faz o **Shodan varrer ativamente** o alvo e consome **créditos de varredura**. Isso foge do modelo passivo deste conector e das travas de autorização do CTI (varreduras ativas são feitas apenas pelo fluxo “Varrer domínio autorizado”, com escopo, autorização, administrador e confirmação). Por isso o CTI **nunca** chama `/shodan/scan` (há uma trava no código e um teste).

## Onde aparece

1. **Análise de IOC (IP)**: card “🛰️ Shodan (API)” com serviços, CVEs (botão para analisar cada CVE com NVD/KEV/EPSS), certificado, organização/ASN, última atualização e **Histórico**. No score, CVEs do Shodan contam como **“indexadas — validar no ativo”** (nunca confirmadas).
2. **External Security Posture**: com a chave, a coleta por IP usa a API paga (senão o InternetDB).
3. **Varrer domínio autorizado**: nova etapa **passiva “shodan”** antes do naabu — `/dns/domain` do domínio raiz autorizado (1 crédito, dentro do orçamento por varredura) e `/shodan/host` dos IPs autorizados. Os achados são mesclados com naabu/httpx/nuclei (mesma chave de deduplicação) e mostram a origem (selos Shodan/naabu/httpx/nuclei/banner) e o cruzamento: **“confirmado: indexado pelo Shodan e observado na varredura ativa”** ou **“visto pelo Shodan mas não confirmado na varredura ativa”**. Para **CVEs**, só o nuclei confirma: CVE indexada pelo Shodan e inferida do banner continua “validar no ativo”; uma porta observada ativamente com produto/versão vindos do Shodan aparece como “porta observada…; produto/versão indexados — validar no ativo”.
4. **Grafo**: observáveis, `software` e `vulnerability` ligados ao IP com relatório “Shodan <data>” (confiança baixa; CVEs “indexada — validar no ativo”).

Consultas passivas de host são permitidas em qualquer investigação de IOC; descoberta de subdomínios e alertas do Monitor ficam limitados ao **escopo autorizado** com autorização válida.

## v2.4.0 — Exploits públicos (Shodan Exploits API) e Honeyscore

**Exploits API** (`https://exploits.shodan.io/api`, mesma chave `SHODAN_API_KEY`; caminhos conforme a documentação REST do Shodan — **validar com a conta/plano em uso**):

| Endpoint | Uso no CTI | Créditos |
|---|---|---|
| `GET /search?query=cve:CVE-AAAA-NNNN` | metadados de exploits públicos de uma CVE | o CTI conta **1 crédito de consulta por busca nova** no limite local (estimativa conservadora — confira no seu plano) |
| `GET /count?query=…&facets=source` | totais por fonte, sem resultados | não contado |

* **Somente metadados**: fonte (ExploitDB, Metasploit, GitHub, Packet Storm…, conforme o retorno), id, data, descrição curta (≤ 200 caracteres), tipo/plataforma/porta e **link** (ExploitDB → `exploit-db.com/exploits/<id>`, Metasploit → `rapid7.com/db/modules/<módulo>/`, URL `https://` devolvida pela fonte). O campo **`code`** da resposta é **descartado no parser**: o CTI **nunca baixa, guarda nem exibe código de exploit**.
* **Cache** em `shodan_cache` (`CTI_SHODAN_EXPLOIT_CACHE_HOURS`, padrão 24 h; também indexado no Elasticsearch quando ativo) e no máximo `CTI_SHODAN_EXPLOIT_MAX_CVES` (10) buscas novas por execução; o **limite diário local de créditos** continua valendo (a consulta para ao atingi-lo, com aviso).
* **Onde aparece:** selo **💥 exploit público disponível** (fonte, data, link) no card da Análise de IOC (CVE pesquisada ou CVEs indexadas do IP), na fila **Corrigir primeiro** dos achados ativos e na consulta manual do card do Shodan em 🔌 Integrações (`GET /api/shodan/exploits/{cve}`).
* **Nova ordem da fila "Corrigir primeiro":** 1) KEV + uso por ransomware → 2) KEV → **3) exploit público + EPSS alto** → 4) EPSS alto → 5) CVSS crítico/alto → 6) serviço exposto de risco → 7) demais. Dentro do mesmo nível, achados com exploit público vêm antes. A recomendação do achado cita as fontes do exploit.
* Na Análise de IOC, uma **CVE** com exploit público soma 10 pontos (urgência de correção); para IPs, exploits de CVEs **indexadas** entram só na explicação. Exploit público **não** indica exploração no seu ambiente.

**Honeyscore** (`GET https://api.shodan.io/labs/honeyscore/{ip}`, `GET /api/shodan/honeyscore/{ip}`): probabilidade de 0 a 1 de o IP ser um honeypot. Com score ≥ `CTI_SHODAN_HONEYPOT_THRESHOLD` (padrão **0,5**) a Análise de IOC mostra o card **🍯 possível honeypot** — **nunca confirmado** e **nunca usado como sinal de malícia** (não altera o risco; entra só na explicação, para o analista tratar banners/portas do IP com cautela). Cache: `CTI_SHODAN_HONEYSCORE_CACHE_HOURS` (24 h). Não consome créditos de consulta no limite local.

```env
CTI_SHODAN_EXPLOIT_CREDITS=1            # créditos contados por busca nova de exploits
CTI_SHODAN_EXPLOIT_CACHE_HOURS=24
CTI_SHODAN_EXPLOIT_MAX_CVES=10
CTI_SHODAN_HONEYSCORE_CACHE_HOURS=24
CTI_SHODAN_HONEYPOT_THRESHOLD=0.5
```

## Erros (mensagens em português)

| HTTP do Shodan | Mensagem no CTI | Código na API do CTI |
|---|---|---|
| 401 | Chave da API do Shodan inválida | 400 |
| 402 (ou 403 por créditos) | Sem créditos de consulta suficientes no plano Shodan | 402 |
| 403 | O plano Shodan atual não permite este recurso | 403 |
| 404 | Sem informações no Shodan para este alvo | 404 |
| 429 | Limite de requisições do Shodan atingido; tente novamente em instantes | 429 |

O CTI espaça as chamadas (~1 requisição por segundo).

## Validação

`tests/test_shodan.py` usa **HTTP simulado** (rotulado): chave nunca exposta, `/api-info`, parser tolerante de host, paginação e confirmação de créditos, 401/402/403/429, alternativa InternetDB sem chave, escopo de `/dns/domain` e alertas, ausência de `/shodan/scan`, deduplicação com naabu, códigos HTTP e contrato do dashboard. A validação com uma chave real está pendente no ambiente-alvo.

`tests/test_shodan_exploits.py` (v2.4.0, **HTTP simulado**): somente metadados (o `code` nunca é guardado/devolvido nem chega ao Elasticsearch), links por fonte, cache/TTL, limite de créditos e de CVEs por execução, 401/402/403/404/429 sem vazar a chave, limites do Honeyscore, nova ordem da fila e integração na Análise de IOC e no enriquecimento dos achados.
