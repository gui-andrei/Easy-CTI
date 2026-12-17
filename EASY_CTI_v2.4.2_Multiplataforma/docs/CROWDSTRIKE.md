# CrowdStrike Falcon (v2.4.0, etapa 3)

> **Contrato SIMULADO.** Os testes usam um Falcon falso (`tests/fake_ext.py`). Os caminhos e campos abaixo vêm da documentação pública conhecida da API do Falcon — **validar com a versão da API do seu tenant** (especialmente campos de alertas, regras de `prevent` por tipo e expiração de hashes). Nenhuma validação real foi feita.

## Configuração

1. No console do Falcon, crie um *API client* com os escopos **IOC Management (leitura e escrita)** e **Alerts (leitura)**.
2. CTI › ⚙️ Configurações › cofre › `FALCON_CLIENT_CREDENTIALS` = `client_id:client_secret` (nunca no `.env`, nunca em log).
3. 🔌 Integrações › 🦅 CrowdStrike Falcon: escolha a **nuvem** e clique em **Testar conexão**.

| Nuvem | URL base |
|---|---|
| US-1 | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |

* **OAuth2 client credentials:** `POST /oauth2/token` (form `client_id`, `client_secret`) → `access_token` (≈30 min). O token fica só em memória, é renovado 60 s antes de expirar e refeito uma vez após um 401.
* **Limites:** HTTP 429 → espera `X-RateLimit-RetryAfter`/`Retry-After` (até 2 novas tentativas de no máximo 10 s); depois, erro explicado. Erros em pt-BR, com segredos e tokens redigidos.

## Envio de IOCs — somente pela fila de aprovação (📮 Fila de envio)

| Etapa | Quem | O que acontece |
|---|---|---|
| Propor | analista ou administrador | IOCs **ativos** do decaimento viram itens `proposto` (um por IOC) |
| Aprovar / rejeitar | administrador, item a item | `prevent` exige marcar "confirmo prevent" no item |
| Prévia (dry-run) | qualquer usuário | mostra as requisições exatas (método, URL, corpo) — sem credenciais, nada é enviado |
| Enviar aprovados | administrador (com confirmação) | só itens `aprovado`; resultado por item (`enviado`/`falhou`, id remoto) |

* `POST /iocs/entities/indicators/v1` — `{"comment", "indicators": [{"type", "value", "action", "severity", "expiration", "platforms", "applied_globally": true, "source": "CTI local", "tags": ["cti-local"], "description"}]}`.
* **Tipos:** IP → `ipv4`/`ipv6`, domínio → `domain`, hash → `md5`/`sha256`. URL, e-mail e SHA-1 não são aceitos pela IOC Management e ficam fora (contados como "não suportados").
* **Ação:** `detect` por padrão (ou `no_action`); **`prevent` só para hashes e só com aprovação explícita do administrador por IOC** — nunca como padrão.
* **Severidade** pelo score atual do decaimento: ≥ 85 `critical`, ≥ 70 `high`, ≥ 50 `medium`, ≥ 30 `low`, senão `informational`.
* **Expiração** = `valid_until` do decaimento (o Falcon expira o IOC sozinho na data).
* **Revisar validade:** IOCs enviados que **venceram** no CTI geram **propostas de remoção** (`DELETE /iocs/entities/indicators/v1?ids=…`); IOCs **revalorizados** geram propostas de atualização da validade (`PATCH /iocs/entities/indicators/v1`). Tudo passa pela mesma aprovação — **nenhuma exclusão silenciosa**.
* Localização do id remoto quando necessário: `GET /iocs/queries/indicators/v1?filter=type:'…'+value:'…'`.

## Alertas → avistamentos (👁️ Avistamentos)

* `GET /alerts/queries/alerts/v2?filter=created_timestamp:>'<agora − N h>'&sort=created_timestamp.desc&limit=…` → ids; `POST /alerts/entities/alerts/v2` `{"composite_ids": […]}` → detalhes. Janela **limitada** de 1 a 168 h (padrão 24), até 1000 alertas por importação. Somente leitura.
* IOCs lidos do alerta: `sha256`, `md5`, par `ioc_type`/`ioc_value` e `network_accesses[].remote_address` (validar os campos com o seu tenant).
* **Só IOCs já conhecidos** da base viram `sighting` STIX (os demais são apenas contados como "sem correspondência"). O avistamento liga o **host** (`device.hostname`, mantido **como devolvido** — se o tenant anonimiza, o CTI mantém anonimizado) ↔ IOC ↔ malware/grupo (pelo grafo) e revaloriza o IOC no decaimento. Hosts nunca saem pelo servidor TAXII.

## Endpoints

`GET /api/falcon/status`, `POST /api/falcon/settings`, `POST /api/falcon/test`, `POST /api/falcon/alerts/import`; fila: `GET /api/push/queue`, `GET /api/push/candidates`, `POST /api/push/propose`, `POST /api/push/{id}/approve`, `POST /api/push/{id}/reject`, `POST /api/push/dry-run`, `POST /api/push/send`, `POST /api/push/expiry-review`. Todas as decisões ficam na auditoria.
