# Inferência explicável e decaimento de IOCs — CTI v2.4.0

## 1. Inferência

O motor (`cti/knowledge/inference.py`) cria relações **inferidas** a partir de relações **explícitas** da base STIX (vindas de fontes: MalwareBazaar, OTX, ThreatFox, ransomware.live, ATT&CK…). Regras fixas e documentadas — sem aprendizado de máquina, sem "caixa-preta".

### Regras

| Regra | Condição (somente arestas explícitas) | Resultado | Confiança |
|---|---|---|---|
| `ioc-grupo-via-malware` — IOC → grupo via malware | observável X `indicates` malware M **e** grupo/ator G `uses` M (ou M `attributed-to` G) | X `related-to` G | min(confiança das 2 arestas) × 0,6 (`CTI_INFERENCE_CONFIDENCE_FACTOR`), no máximo 60 |
| `grupo-setor-pais` — grupo → setor/país pelas vítimas | G `targets` vítimas (identidades do ransomware.live, **alegações**) do mesmo setor ou país, em ≥ N vítimas (`CTI_INFERENCE_MIN_VICTIMS`, padrão 2) | G `targets` identidade-classe "Setor: …" / "País: …" | 30 |
| `ioc-setor-pais` — IOC → setor/país via grupo | X ligado explicitamente a G (`indicates`/`related-to`) ou X `indicates` malware usado por G, **e** G alega ≥ N vítimas do setor/país | X `related-to` "Setor: …"/"País: …" | 25 |

### Garantias

* **Sem encadeamento:** relações inferidas nunca são entrada de outra regra.
* **Nunca "confirmado":** a situação de toda relação inferida é **inferido** (mesmo que as arestas de origem tenham várias fontes). No grafo, aparecem **tracejadas em roxo**; no bundle STIX levam `x_cti_inferred: true`, `x_cti_rule` e `x_cti_source_edges`.
* **Evidência vence:** se já existe a mesma relação explícita (mesma origem, tipo e destino), a regra não grava nada (contado como "explícitas puladas").
* **Retração:** cada execução recalcula tudo; inferências cuja base sumiu, ou cuja regra foi desligada, são removidas (com a proveniência).
* **Proveniência ("De onde veio isso?"):** relatório "Inferência — <regra>" da identidade "CTI — motor de inferência" + tabela `kb_inferences` com a regra, a explicação e as arestas de origem. O painel lateral do grafo mostra a regra e cada aresta de origem com a sua situação.
* Setor/país vêm de **alegações de criminosos** (sites de vazamento): contexto de alvo, nunca evidência de ataque.

### Operação

* 🕸️ Grafo de conhecimento › **🧠 Regras de inferência**: liga/desliga por regra (administrador), **Executar agora**, inferências por regra, últimas execuções.
* Agendamento: `CTI_INFERENCE_INTERVAL_MINUTES` (padrão 360; 0 desliga) — executa a inferência e recalcula o decaimento.
* API: `GET /api/inference/rules`, `POST /api/inference/rules/{regra}` (`{"enabled": false}`), `POST /api/inference/run`, `GET /api/inference/runs`, `GET /api/inference/edges?rule=`.

## 2. Decaimento de score

`cti/knowledge/decay.py`. Para cada observável (IP, URL, domínio, e-mail, hash):

* **score original** = maior entre a confiança do observável e o maior score das investigações do mesmo valor;
* **última evidência** = mais recente entre `last_seen` do observável, avistamentos (*sightings*) e investigações;
* **score atual** = original × 0,5<sup>(idade / meia-vida)</sup>;
* **valid_until** = última evidência + meia-vida × log₂(original / limite);
* **vencido** quando o score atual fica abaixo do limite (`CTI_DECAY_EXPIRE_SCORE`, padrão 20);
* **sem score de ameaça** quando o score original já nasce abaixo do limite (ex.: ativos próprios do inventário da varredura autorizada) — nunca entram nos feeds.

| Tipo | Meia-vida padrão | Variável |
|---|---|---|
| IP | 7 dias (infraestrutura troca rápido) | `CTI_DECAY_HALF_LIFE_IP_DAYS` |
| URL | 7 dias | `CTI_DECAY_HALF_LIFE_URL_DAYS` |
| Domínio | 30 dias | `CTI_DECAY_HALF_LIFE_DOMAIN_DAYS` |
| E-mail | 30 dias | `CTI_DECAY_HALF_LIFE_EMAIL_DAYS` |
| Hash | 180 dias (artefato não muda) | `CTI_DECAY_HALF_LIFE_HASH_DAYS` |

Os valores também podem ser alterados no painel (administrador), com recálculo imediato.

* **Vencidos ficam fora** do feed de IOCs (`GET /api/decay/feed?format=json|csv|stix`) e das exportações STIX do grafo (`/api/knowledge/bundle…`; `include_expired=true` só para análise). As integrações de envio das próximas etapas (TAXII, CrowdStrike, Wazuh) usarão a mesma regra.
* **Revalorização:** um novo avistamento ou investigação move a última evidência; um IOC vencido volta a ativo e o contador "revalorizado ×N" sobe.
* Tela: 🕸️ Grafo de conhecimento › **⏳ Decaimento de IOCs** — ativos/vencidos/todos, tipo, barra score atual × original, válido até, **📉 Curva** (curva, limite e "hoje"), feeds JSON/CSV/STIX; o painel de um observável no grafo mostra o score atual.
* API: `GET /api/decay/iocs?status=&type=`, `GET /api/decay/iocs/{id}` (com a curva), `GET|POST /api/decay/settings`, `POST /api/decay/refresh`, `GET /api/decay/feed`.

## 3. Armazenamento

`kb_inferences` e `ioc_decay` entram no Elasticsearch/OpenSearch (índices `cti-kb-inferences` e `cti-ioc-decay`) quando o backend de cluster está ativo; as relações inferidas vão em `cti-kb-relationships` como as demais. Configurações (`inference_rules`, `decay_settings`) e o histórico de execuções ficam no SQLite local.

## 4. Testes

`tests/test_inference_decay.py`: confiança menor, "inferido", nunca "confirmado", proveniência com regra e arestas, explícita vence, idempotência e retração, liga/desliga (admin × analista), sem encadeamento, setor/país com mínimo de vítimas, meias-vidas por tipo, `valid_until`, vencidos fora do feed/bundle, revalorização por avistamento, configuração e validação, rotas e contrato do dashboard.
