# ransomware.live no CTI (v2.3.0)

## API PRO × API v2 (fatos conferidos em 15/12/2026)

| | API PRO (com chave) | API v2 gratuita (padrão sem chave) |
|---|---|---|
| Endereço | `https://api-pro.ransomware.live` | `https://api.ransomware.live/v2` |
| Autenticação | chave gratuita (ransomware.live/my) no cabeçalho `X-API-KEY` | nenhuma |
| Limites | 60 req/min e 500.000 req/mês; HTTP 429 com `X-RateLimit-*` e `Retry-After` | 1 req/min **por endpoint** |
| Termos | uso com chave (inclusive em nome de empresas) | uso pessoal (“not intended for corporate or business use”); vítimas com atraso |

O CTI é uma ferramenta de **uso pessoal**: sem chave, usa a **API v2 gratuita (padrão)** e mostra a nota neutra *“API v2 gratuita: uso pessoal, limite de 1 req/min por endpoint e vítimas com atraso; para mais dados e limites maiores, cadastre a chave gratuita da API PRO”*. Com a chave `RANSOMWARE_LIVE_API_KEY` no cofre (e o cofre liberado), usa a **API PRO**. **Se a ferramenta for usada em nome de uma empresa, valem os termos da API PRO** (cadastre a chave). A v2 pode ser desligada com `CTI_RANSOMWARE_V2_FALLBACK=false`.

## Configuração

```env
CTI_RANSOMWARE_MODE=auto            # auto (PRO com chave; v2 como alternativa) | pro | v2 | off
CTI_RANSOMWARE_V2_FALLBACK=true
CTI_RANSOMWARE_COUNTRIES=BR,MX      # ISO 3166-1 alfa-2
CTI_RANSOMWARE_SECTORS=             # opcional, filtro local por setor
```

Chave: **Configurações → Gerenciar credencial → RANSOMWARE_LIVE_API_KEY → Salvar → Testar salva** (usa `GET /validate`). Também há **Testar conexão** em Integrações e na aba de grupos.

## Endpoints usados

| Recurso | PRO | v2 |
|---|---|---|
| teste da chave | `/validate` | — |
| grupos | `/groups` | `/groups` |
| perfil do grupo | `/groups/{nome}` (alternativa `/group/{nome}`) | `/group/{nome}` |
| vítimas recentes | `/victims/recent` (filtro de país/setor aplicado localmente) | `/recentvictims` |
| busca de vítima | `/victims/search?q=` | `/searchvictims/{termo}` |
| IOCs do grupo | `/iocs/{grupo}` | não disponível (HTTP 409 no CTI) |

Não usados nesta versão (previstos): `/victim/{id}`, `/yara`, `/ransomnotes`, `/negotiations`, `/press/*`, `/stats`, `/listsectors`, `/csirt/{país}`, `/8k` e o feed **TAXII 2.1/STIX 2.1** em `https://api-pro.ransomware.live/taxii2/` (importação TAXII fica para a v2.4.0 — `docs/ROADMAP.md`).

## Limites e 429

* Limitador local: 60 req/min na PRO; 1 req/min por endpoint na v2 (a requisição é recusada pelo CTI antes de sair, com o tempo de espera).
* HTTP 429 da fonte: o CTI respeita `Retry-After` (segundos ou data HTTP) e bloqueia novas chamadas até o prazo; a API do CTI devolve 429 com `Retry-After`.
* Respostas em cache (PRO 60 s a 1 h conforme o recurso; v2 respeitando o intervalo), sem redirecionamentos, limite de 10 MB.

## Mapeamento de campos — **pendente de validação com chave real**

Os nomes exatos dos campos JSON da API PRO **não foram verificados com uma chave real**. Os parsers são tolerantes:

| Dado | Campos aceitos |
|---|---|
| grupo | `name`, `group`, `group_name`, `slug`; descrição `description`/`desc`/`profile`; datas `firstseen`/`first_seen`, `lastseen`/`last_seen`/`last_discovered` |
| técnicas | IDs `T####(.###)` em qualquer campo cujo nome contenha `ttp`, `mitre`, `technique` ou `attack` |
| ferramentas | `tools` (lista ou dicionário categoria → lista) |
| vítima | `victim`/`post_title`/`name`; `group`/`group_name`; `country`/`country_code`; `activity`/`sector`; `attackdate` (estimada) e `discovered` |
| IOCs | lista de `{type, value}` / `{ioc_type, ioc}`, dicionário tipo → valores ou envelope `{"iocs": …}`; valores validados pelo normalizador do CTI |

Os testes (`tests/test_ransomware_live.py`) usam respostas **simuladas** e estão rotulados como tal. Valide com uma chave real e ajuste os parsers se necessário.

## Segurança e ética

* Somente hosts HTTPS fixos; nomes de grupo validados (`^[a-z0-9][a-z0-9._ -]{0,63}$`) e codificados na URL; endereços `.onion` removidos e nunca acessados.
* **Vítimas são sempre "alegação de criminosos"**: entram no grafo como `identity` com relação `targets` marcada **não verificado** (confiança 15), nunca como comprometimento confirmado.
* Importar um grupo para o grafo é operação em massa e exige papel **admin**.

## Interface

Vazamentos e dark web → abas **🏴 Grupos de ransomware** (Perfil, IOCs, Importar no grafo, Ver no grafo, Ver técnicas na matriz) e **🌎 Vítimas recentes (BR/MX)** (países e setor configuráveis, busca por nome monitorado). A antiga busca por nome monitorado (aba **Busca por nome**) também usa a PRO quando há chave.
