# Relatório de integração e validação — CTI v2.0.0

Data da validação: 08/12/2026

## Resultado executivo

A integração do dashboard HTML com o backend FastAPI foi concluída. O HTML deixou de ser um protótipo com números simulados e passou a consumir dados reais do SQLite, do cofre e das integrações habilitadas pelo backend.

- **165 testes automatizados aprovados**.
- **0 falhas e 0 avisos** na suíte final.
- **14 áreas do dashboard** ligadas ao backend.
- **70 rotas `/api/*`** disponíveis, além de `/health` e duas variantes da rota `/dashboard`.
- **0 referências** à integração removida em código, documentação e HTML.
- Compilação Python, parsing HTML e validação de sintaxe JavaScript concluídos.

## Falhas encontradas e correções

### 1. Dashboard não possuía integração com a API

**Falha original:** o arquivo continha dados demonstrativos, quatro temporizadores de simulação e nenhuma chamada `fetch`, `XMLHttpRequest`, Axios ou caminho `/api/*`.

**Correção:** implementação de cliente HTTP JavaScript, tratamento de erros HTTP, estado de carregamento, exportação JSON e renderização segura dos dados retornados pelo backend.

### 2. Abertura direta por `file://` impediria same-origin

**Correção:** o FastAPI agora entrega o arquivo em:

- `http://127.0.0.1:8000/dashboard`
- `http://127.0.0.1:8000/dashboard/`

O uso pela rota do backend evita dependência de CORS e mantém a API restrita ao loopback por padrão.

### 3. KEV e MITRE só eram coletados diretamente pelo Streamlit

**Correção:** criação dos endpoints:

- `GET /api/kev`
- `GET /api/mitre`

Os endpoints normalizam os feeds públicos antes de entregá-los ao HTML e respeitam `CTI_EXTERNAL_LOOKUPS`.

### 4. Avisos de depreciação do FastAPI

**Falha original:** uso de `@app.on_event("startup")` gerava dois avisos de depreciação.

**Correção:** migração para o gerenciador `lifespan` do FastAPI. A suíte final terminou sem avisos.

### 5. Erro 500 no External Security Posture com `resolv.conf` inválido

**Falha reproduzida:** o resolvedor DNS local do ambiente lançou `dns.name.LabelTooLong`, causando resposta HTTP 500.

**Correção:** erros de configuração e consulta DNS agora são capturados e convertidos em um achado controlado de análise indisponível. Após a correção, a análise passiva real de `example.com` retornou HTTP 200, score 96/A, 1 ativo e 1 achado de indisponibilidade DNS, sem interromper o scan.

## Cobertura funcional do dashboard HTML

| Área | Endpoints principais | Validação |
|---|---|---|
| Visão executiva | `/health`, `/api/stats`, `/api/sources`, `/api/posture/history` | Integrada |
| Análise de IOC | `POST /api/ioc/analyze`, `/api/malwarebazaar/recent`, `/api/malwarebazaar/search` | Integrada; persistência e pesquisa de metadados confirmadas |
| Monitoramento de marca | `POST /api/news/search`, `POST /api/social/search`, `POST /api/news/terms` | Integrada |
| Vazamentos e dark web | `POST /api/underground/search`, `GET /api/underground/vulns` | Integrada |
| Takedown | `GET/POST /api/takedown/cases` | Integrada |
| Alertas e contexto | `GET /api/alerts`, `GET /api/internet` | Integrada |
| External Security Posture | `/api/posture/status`, `/targets`, `/history`, `POST /scan`, `POST /watchlist/run` | Integrada |
| Correlação | `POST /api/correlate`, `POST /api/correlate/upload` | Integrada; JSON em tela e upload JSON/CSV |
| Agente de IA | `POST /api/agent/chat` | Integrada |
| CISA KEV | `GET /api/kev` | Integrada |
| MITRE ATT&CK | `GET /api/mitre` | Integrada |
| Histórico | `GET /api/investigations` | Integrada |
| Integrações | `GET /api/sources` | Integrada; segredos não retornados |
| Configurações e cofre | `/api/admin/vault/status`, `/initialize`, `/login`, `/logout`, `/secrets` | Integrada; listar, salvar, testar e excluir credenciais |

## Resultados dos testes

### Suíte automatizada

```text
165 passed in 46.35s
```

A suíte inclui os 159 testes anteriores e 6 novos testes de integração/robustez:

- entrega do HTML pelo FastAPI;
- presença das 14 áreas e contratos de API;
- IDs HTML únicos e ausência de segredos hardcoded;
- normalização do CISA KEV;
- normalização do MITRE ATT&CK;
- tratamento de configuração DNS local inválida.

### Smoke test com servidor HTTP real

Backend Uvicorn iniciado em loopback e validado por HTTP:

- `/health`: HTTP 200, versão 2.0.0;
- `/dashboard`: HTTP 200, HTML integrado entregue;
- análise de IOC: HTTP 200 e investigação persistida;
- correlação: HTTP 200 e 1 correspondência;
- estatísticas: total atualizado para 1;
- fontes: 14 conectores reportados;
- status de postura: HTTP 200;
- política externa desativada: KEV e MITRE retornaram HTTP 409, conforme esperado.

### Validações estáticas

- 45 módulos/arquivos Python do pacote e testes compilados;
- HTML: 14 seções, 94 IDs únicos e 43 botões;
- JavaScript: sintaxe validada com `node --check`;
- arquivo HTML analisado pelo parser padrão do Python;
- nenhuma referência à integração removida;
- ZIP validado antes e depois do empacotamento.

### Integrações externas

- O scan passivo real de postura para `example.com` foi concluído após a correção de DNS.
- O ambiente de construção bloqueou por política (HTTP 403) os downloads do Chromium e as chamadas diretas aos feeds CISA/GitHub. O backend converteu as falhas dos feeds em HTTP 502 controlado, e os contratos/normalização foram validados com respostas determinísticas nos testes automatizados.
- Conectores que exigem credenciais não foram chamados contra contas reais porque nenhuma chave foi fornecida. O cofre, a sanitização de segredos, os estados dos conectores e os fluxos de erro/permissão foram cobertos pela suíte.

## Como executar

1. Copie `.env.example` para `.env`.
2. Para consultas externas, defina `CTI_EXTERNAL_LOOKUPS=true`.
3. Instale as dependências e inicie os serviços com os scripts fornecidos.
4. Abra `http://127.0.0.1:8000/dashboard`.
5. Inicialize/desbloqueie o cofre em **Configurações** e cadastre somente as chaves necessárias.

Não abra o HTML diretamente por `file://`; use a rota `/dashboard` do FastAPI.
