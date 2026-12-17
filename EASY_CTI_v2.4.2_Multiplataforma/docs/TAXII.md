# TAXII 2.1 e feeds externos (v2.4.0, etapa 3)

Projeto pessoal; todos os exemplos são fictícios (example.com, exemplo-marca.com, faixas de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

> **Validação:** cliente e servidor foram exercitados só contra um servidor TAXII **SIMULADO** (`tests/fake_ext.py`) e contra o próprio servidor do CTI dentro dos testes. Os caminhos seguem a especificação OASIS TAXII 2.1 (seção 4); **validar com o servidor TAXII real** que você assinar.

## 1. Cliente TAXII 2.1 (📥 Integrações › Feeds de ameaças)

| Passo | Requisição (sempre `Accept: application/taxii+json;version=2.1`) |
|---|---|
| Discovery | `GET <url de discovery>` (ex.: `https://taxii.example.com/taxii2/`) → `api_roots`, `default` |
| Raiz de API | `GET <api-root>/` → `versions`, `max_content_length` |
| Coleções | `GET <api-root>/collections/` → `id`, `title`, `can_read` |
| Objetos | `GET <api-root>/collections/{id}/objects/?limit=500&added_after=<cursor>&next=<token>` → envelope `more`/`next`/`objects` |

* **Paginação:** segue `next` enquanto `more=true` (até `CTI_TAXII_MAX_PAGES`, padrão 50). Servidores sem `next` continuam pelo cabeçalho `X-TAXII-Date-Added-Last`.
* **Cursor `added_after`:** guardado por feed (maior `date_added`/`X-TAXII-Date-Added-Last` visto); a próxima importação traz só o que mudou.
* **Autenticação** (credencial num *slot* do cofre `FEED_CREDENTIAL_1` … `_6`): básica (`usuário:senha`), API key em cabeçalho configurável (padrão `X-API-Key`) ou `Bearer`.
* **Mesma origem:** raízes de API e coleções anunciadas pelo servidor só são acessadas se estiverem na mesma origem (esquema, host, porta) da URL configurada; as demais aparecem como "ignoradas".
* **Agendamento:** cada feed tem intervalo (15 min a 7 dias; 0 = só manual) e liga/desliga. O agendador verifica a cada 60 s (`CTI_FEEDS_SCHEDULER=true`).

### Mapeamento para a base de conhecimento (SQLite e Elasticsearch/OpenSearch)

* SDOs do modelo do CTI (`indicator`, `malware`, `intrusion-set`, `threat-actor`, `campaign`, `tool`, `attack-pattern`, `vulnerability`, `identity`, `report`, `note`), SCOs (`ipv4-addr`, `ipv6-addr`, `domain-name`, `url`, `file`, `email-addr`) e `relationship` (tipos suportados, com as duas pontas presentes).
* **Deduplicação pelo id STIX:** objeto já presente com `modified` igual ou mais novo = **duplicado** (não regrava; só liga à proveniência). SCOs são deduplicados pelo valor (ids UUIDv5).
* **TLP:** a marcação TLP 2.0 recebida no objeto prevalece; sem marcação, vale o **TLP padrão do feed**.
* **Confiança:** a do objeto, limitada ao **teto** do feed; sem confiança, vale a do feed.
* **Indicadores** com padrão simples (`[ipv4-addr:value = '…']`, `[domain-name:value = …]`, `[url:…]`, `[email-addr:…]`, `[file:hashes.'SHA-256' = …]`) também criam o observável e a relação `based-on` — assim o IOC entra no decaimento, na fila de envio e no servidor TAXII.
* Ignorados e contados por motivo: `marking-definition`/extensões, tipos fora do modelo (ex.: `location`), relações com pontas ausentes, objetos inválidos, propriedades internas `x_cti_*` recebidas (descartadas).
* **Proveniência por importação:** um `report` STIX ("Importação do feed … — data") ligado a todos os objetos recebidos + uma linha em `feed_runs` (recebidos, novos, atualizados, duplicados, ignorados por motivo, páginas, cursor antes/depois). Ver "📜 Execuções e proveniência".
* A rede é acessada **antes** de abrir a transação de escrita (nenhuma chamada externa segura o banco).

## 2. Feeds genéricos

| Tipo | Resultado |
|---|---|
| **RSS/Atom** | cada item vira um `report` STIX (título, link HTTPS, resumo, data) — DTD/entidades recusadas; opcional: extrair IOCs citados (confiança ≤ 40) |
| **CSV** | uma linha por IOC; delimitador `,` `;` tabulação ou `|`; linhas `#` ignoradas |
| **JSON** | lista de registros no caminho informado (ex.: `data.items`); campos aninhados com ponto (`fonte.valor`) |

**Mapeamento de campos** (tela "Mapeamento de campos"): cole uma amostra (ou use a URL), **Ler colunas**, escolha a coluna de *valor*, *tipo* (ou tipo fixo/"detectar"), *confiança*, *primeira vez visto* e *última vez visto* → **Pré-visualizar mapeamento** (nada é gravado; mostra o motivo de cada linha recusada: tipo divergente, CVE, valor inválido…). O tipo declarado precisa bater com o valor normalizado.

## 3. Regras de saída (todas as chamadas)

HTTPS obrigatório; URL fixa por feed, validada ao salvar e a cada chamada; sem usuário/senha na URL; **destinos internos recusados** (loopback, RFC 1918, CGNAT, link-local — inclusive `169.254.169.254` —, multicast, ULA IPv6), também quando o nome resolve para eles, exceto hosts/faixas listados em `CTI_EGRESS_INTERNAL_ALLOWLIST` no `.env` (só quem administra o servidor muda); redirecionamentos não são seguidos; limites `CTI_FEED_MAX_BYTES` (10 MB) e `CTI_FEED_TIMEOUT_SECONDS` (30 s); `CTI_FEED_MAX_OBJECTS` (5000) por execução. Detalhes em `docs/SECURITY.md`.

## 4. Servidor TAXII 2.1 somente leitura (📤 Integrações › Servidor TAXII)

**Desligado por padrão.** Recursos:

| Rota | Conteúdo |
|---|---|
| `GET /taxii2/` | discovery (`default`, `api_roots`) |
| `GET /taxii2/cti/` | raiz de API (`versions: ["application/taxii+json;version=2.1"]`) |
| `GET /taxii2/cti/collections/` | coleções do escopo do token (`can_read: true`, `can_write: false`) |
| `GET /taxii2/cti/collections/{id}/` | uma coleção |
| `GET /taxii2/cti/collections/{id}/objects/` | envelope (`more`, `next`, `objects`); filtros `added_after`, `limit` (1–1000, padrão 100), `next`, `match[type]`, `match[id]` |
| `GET /taxii2/cti/collections/{id}/objects/{object-id}/` | um objeto |
| `GET /taxii2/cti/collections/{id}/manifest/` | `id`, `date_added`, `version`, `media_type` |

* `Content-Type: application/taxii+json;version=2.1`; `X-TAXII-Date-Added-First`/`-Last`; `Accept` incompatível → 406; erros no formato *error message* do TAXII.
* `date_added` = `modified` do objeto na base local (o CTI não guarda a data de inclusão por coleção); a paginação usa cursor opaco (`modified`, `id`).
* **Autenticação obrigatória:** `Authorization: Bearer <token>`. Tokens dedicados criados pelo administrador (prefixo `ctitx_`), **guardados só como SHA-256**, exibidos uma única vez, validade 1–365 dias, revogáveis, **com escopo por coleção** (coleção fora do escopo = 404). Limite de 120 requisições/min por token (429 + `Retry-After`). A sessão do painel não vale nessas rotas.
* **Compartilhamento por TLP:** CLEAR e GREEN por padrão; AMBER e AMBER+STRICT **só** se a coleção tiver "Compartilhar TLP:AMBER" (o painel pede confirmação); **TLP:RED nunca**, em nenhuma configuração.
* **Excluídos sempre:** IOCs **vencidos** pelo decaimento, observáveis **sem score de ameaça** (ex.: ativos do próprio inventário), indicadores com `valid_until` passado ou baseados em observável vencido, relações cujas pontas não sejam compartilháveis, relações inferidas (salvo opção da coleção). Avistamentos só saem sem `where_sighted_refs`/hosts.
* **Prévia do conteúdo** (por coleção) mostra o que seria publicado antes de emitir tokens.

## 5. Sincronização entre instâncias

Instância **A** (publica): ligue o servidor, crie/ajuste a coleção e emita um token com escopo nela. Instância **B** (assina): cofre › `FEED_CREDENTIAL_n` = token; 📥 Feeds › Novo feed › **TAXII 2.1**, URL `https://<host-da-A>/taxii2/`, autenticação **Bearer**, slot `FEED_CREDENTIAL_n`, **Descobrir coleções** › **Usar** (ou raiz `https://<host-da-A>/taxii2/cti/` + id da coleção), TLP padrão e confiança, intervalo. O status aparece em dois lugares: na A, "🔁 Sincronização — acessos por token" (último acesso, requisições, objetos servidos); na B, "Última importação" do feed e as execuções com cursor. Publique a A atrás de HTTPS (proxy reverso, `docs/INSTALL_*.md`); se a A estiver na rede interna, inclua o host em `CTI_EGRESS_INTERNAL_ALLOWLIST` da B.

## 6. Endpoints de administração

`GET /api/feeds`, `POST /api/feeds`, `DELETE /api/feeds/{id}` (só a configuração; dados preservados), `POST /api/feeds/{id}/run`, `POST /api/feeds/{id}/test`, `GET /api/feeds/{id}/runs`, `GET /api/feeds/runs`, `GET /api/feeds/runs/{id}`, `POST /api/feeds/taxii/discover`, `POST /api/feeds/preview`; `GET /api/taxii-server/status`, `POST /api/taxii-server/enabled`, `POST|DELETE /api/taxii-server/collections[/{id}]`, `GET /api/taxii-server/collections/{id}/preview`, `POST /api/taxii-server/tokens`, `POST /api/taxii-server/tokens/{id}/revoke`. Escritas exigem administrador e são auditadas (Configurações › Auditoria).
