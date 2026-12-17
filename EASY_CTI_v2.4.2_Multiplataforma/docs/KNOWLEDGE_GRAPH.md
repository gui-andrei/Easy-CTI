# Base de conhecimento STIX 2.1 e grafo (v2.3.0)

## Modelo

| Categoria | Tipos |
|---|---|
| SDOs | `malware`, `threat-actor`, `intrusion-set`, `campaign`, `attack-pattern`, `tool`, `vulnerability`, `identity`, `report`, `note`, `indicator` |
| SCOs | `ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `file` (MD5/SHA-1/SHA-256), `email-addr`, `software` |
| SROs | `relationship` (`uses`, `indicates`, `attributed-to`, `targets`, `related-to`, `exploits`, `variant-of`, `based-on`) e `sighting` |

Propriedades comuns: `spec_version: "2.1"`, `created`/`modified` (UTC, milissegundos), `confidence` 0–100, `created_by_ref` (identidade da fonte), `object_marking_refs` (TLP 2.0), `external_references`, `first_seen`/`last_seen` (ou `start_time`/`stop_time` nas relações).

### Identificadores

* **SCOs**: UUIDv5 no namespace oficial do STIX 2.1 (`00abedb4-aa42-466c-9c01-fed23315a9b7`) sobre o JSON canônico das propriedades de contribuição (`value`; em `file`, um único hash na ordem MD5 > SHA-1 > SHA-256, como a biblioteca `stix2`; em `software`, `name`/`cpe`/`vendor`/`version`). Um mesmo IOC sempre gera o mesmo id. Se novos hashes de um arquivo forem descobertos depois, o id original é mantido e os hashes ficam como apelidos de busca.
* **SDOs/SROs/relatórios**: UUIDv5 num namespace próprio do CTI sobre uma chave estável (tipo + nome normalizado, ou origem + id). A especificação recomenda (SHOULD) UUIDv4; o UUIDv5 é válido e permite deduplicar importações repetidas.
* **Objetos do MITRE ATT&CK** mantêm os ids originais da MITRE.

### Marcações TLP 2.0

Ids canônicos da OASIS (`cti-stix-common-objects`): CLEAR `94868c89…`, GREEN `bab4a63c…`, AMBER `55d920b0…`, AMBER+STRICT `939a9414…`, RED `e828b379…`. Padrão: **TLP:AMBER** (`CTI_KB_DEFAULT_TLP`). Dados públicos do ATT&CK entram como TLP:CLEAR.

### Tabelas (migração aditiva, nada é apagado)

`kb_objects`, `kb_aliases`, `kb_relationships`, `kb_report_refs` (proveniência) e `kb_meta`. Acesso pela camada `cti/storage` (veja `docs/ROADMAP.md`).

## Autopopulação (sem inventar ligações)

| Fonte | Campo explícito | Resultado |
|---|---|---|
| MalwareBazaar | `signature` | observável `indicates` malware (confiança 70) |
| Hybrid Analysis | `vx_family` | `indicates` malware (60) |
| ThreatFox | `malware_printable` | `indicates` malware (confiança informada pela fonte) |
| URLhaus | `signature` | `indicates` malware (60) |
| Feodo Tracker | `malware` | `indicates` malware (80) |
| OTX (pulses) | `adversary`, `malware_families`, `attack_ids` | `indicates` intrusion-set / malware / técnica (40) |
| Correlação (CrowdStrike/Wazuh) | IOC encontrado nos eventos | `indicator` + `based-on` + `sighting` com `where_sighted_refs` = ambiente |
| ransomware.live | perfil, IOCs, técnicas/ferramentas, vítimas | intrusion-set; `uses`; `indicates`; vítimas como `identity` + `targets` **não verificado** |
| MITRE ATT&CK | bundle oficial | intrusion-sets, malware, tools, campaigns, técnicas e `uses`/`attributed-to` |
| Varredura ativa autorizada | portas, serviços, CVEs | `domain-name` → `ipv4-addr`, `software` e `vulnerability` via `related-to` |

**Nunca** geram ligações: tags livres (ThreatFox/OTX), rótulos de antivírus (VirusTotal) e semelhança de nomes. Uma família só é unificada com um objeto do ATT&CK quando o nome ou um alias é **idêntico** (sem distinção de maiúsculas). Hashes de uma amostra do MalwareBazaar só são agregados ao observável quando um deles é o próprio IOC investigado.

## Proveniência — "De onde veio isso?"

Todo objeto e toda relação ficam ligados a ≥ 1 relatório (`kb_report_refs`), com confiança e evidência textual. A API `GET /api/knowledge/provenance/{id}` e o painel lateral do grafo mostram relatórios, fontes, datas, confiança, links HTTPS e a situação.

## Situação (regras de confiança)

| Situação | Regra |
|---|---|
| **confirmado** | ≥ 2 fontes independentes (grupos distintos: abuse.ch conta uma vez, mesmo com MalwareBazaar + ThreatFox + URLhaus) |
| **suspeito** | 1 fonte independente com confiança ≥ 50 |
| **referência MITRE** | somente o dataset do ATT&CK (não é evidência do seu ambiente) |
| **não verificado** | confiança baixa ou alegação de criminosos (vítimas de sites de vazamento — sempre) |

No grafo: cor da aresta pela situação, espessura pela confiança e **tracejado** para confiança < 50 ou não verificado.

## Matriz ATT&CK por ator/IOC

`GET /api/knowledge/matrix?object_id=…|ioc=…`: técnicas **diretas** (ligadas ao próprio objeto por uma fonte) e **via ator/malware** (técnicas de referência do malware/ator alcançado pelo caminho IOC → malware → ator, com um salto ator↔software). Exportações: JSON e camada do ATT&CK Navigator (formato 4.5; vermelho = direta, laranja = via).

## Migração do histórico

Na inicialização da API (e por `POST /api/knowledge/migrate`, administrador) as investigações existentes viram observáveis, relatórios "Investigação #N" e relações explícitas. Incremental (marca d'água em `kb_meta`) e idempotente; a tabela `investigations` não é alterada.

## Exportação STIX

`POST /api/knowledge/bundle` (visão atual do grafo) e `GET /api/knowledge/bundle/{id}`: bundle 2.1 com objetos, relações, relatórios (com `object_refs` restritos à visão), identidades e definições de marcação TLP. Validado por um validador estrutural próprio (`cti/knowledge/stix.py`) — a biblioteca `stix2` não é dependência.

## Interface

* Área **🕸️ Grafo de conhecimento** (15ª área do dashboard HTML, logo após a Análise de IOC): busca, expansão por clique, cores por tipo, filtros na legenda, rótulos de relação, painel lateral com detalhes e proveniência, exportação STIX da visão.
* **Ver no grafo** na Análise de IOC e no ransomware.live; **Ver técnicas na matriz** no grafo e no ransomware.live.
* Streamlit: página **🕸️ Base de conhecimento** (tabelas: busca, relações, proveniência e técnicas).

## Limites

* Sem inferência, decaimento, TAXII ou sincronização (v2.4.0 — `docs/ROADMAP.md`).
* O dataset do ATT&CK precisa ser importado (botão **Importar MITRE ATT&CK**, cache local de 7 dias) para a matriz completa.
* SQLite serializa escritas; para uso multiusuário intenso, ver o roadmap (Elasticsearch na v2.4.0).

## Limpar o grafo (v2.4.2)

Em **🔑 Configurações → 🧹 Limpar pesquisas**, a categoria opcional **Grafo de conhecimento** apaga objetos, relações,
aliases, proveniência (relatórios) e inferências. Com **"manter referência MITRE ATT&CK"** (padrão) ficam os objetos com
`origin = mitre` ou `created_by_ref` = identidade da MITRE (técnicas, grupos, softwares, táticas, o relatório "MITRE ATT&CK
Enterprise"), a própria identidade da MITRE, as relações `origin = mitre` entre eles, seus aliases e a proveniência do
relatório do ATT&CK. Sem a opção, o grafo sai inteiro (inclusive a marca da importação) e **Importar MITRE ATT&CK**
(Grafo → Administração da base) recarrega o catálogo. Pelo terminal: `python -m cti cleanup --incluir-grafo [--sem-mitre]`.
