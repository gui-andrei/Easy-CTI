# Relatório de validação — CTI v2.3.0 Multiplataforma

Data: 15 de dezembro de 2026. Projeto pessoal; todos os dados usados na validação são **fictícios** (exemplo-marca.com, Empresa Exemplo Ltda, example.com e faixas de documentação 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).

## Resultado executivo

A v2.3.0 ("base de conhecimento") acrescenta o modelo STIX 2.1 com grafo e proveniência, a matriz ATT&CK por ator/IOC, o ransomware.live (v2 e PRO), login com usuários, o template de takedown da Meta, a varredura ativa autorizada (SpiderFoot ativo, subfinder, dnsx, naabu, httpx e nuclei) com a fila "Corrigir primeiro", o gerador de regras YARA e a Shodan REST API paga (passiva). Tudo foi exercitado por testes automatizados, smoke HTTP e navegador headless, **com as limitações do ambiente de construção descritas abaixo**:

- **Sem internet e sem `pip install`**: FastAPI, Starlette, Uvicorn, pydantic, pytest, Streamlit e afins não estavam disponíveis. A suíte rodou com um **harness offline** (fora do pacote) com substitutos mínimos; `requests`, `cryptography`, `sqlite3` e Python 3.12 eram reais.
- **Nenhuma ferramenta ou API externa real foi executada**: ransomware.live, Shodan API, SpiderFoot, subfinder, dnsx, naabu, httpx, nuclei e YARA foram **simulados** (sessões/subprocessos falsos nos testes; servidores e binários simulados no harness), sempre rotulados como tal.

| Verificação | Resultado |
|---|---|
| Linha de base v2.2.0 (mesmo harness) | 209 testes; 208 aprovados; 1 falha ambiental (`test_runtime_doctor_without_port_probe`: uvicorn/streamlit ausentes) |
| Suíte v2.3.0 (pasta de trabalho) | 297 testes; **296 aprovados**; 1 falha ambiental (a mesma da linha de base) |
| Suíte v2.3.0 a partir do ZIP extraído em pasta limpa | 297 testes; **296 aprovados**; mesma falha ambiental |
| QA funcional no Chromium headless (servidor real com consultas desligadas · servidor real com consultas ligadas + simuladores · prévia estática) | 174 + 181 + 184 cliques; **0 falhas**, 0 erros JavaScript, 0 `console.error`, sem estouro horizontal em 1366/1920 px (42 telas por execução); login, sessão, logout e CSRF verificados |
| Smoke HTTP na cópia extraída do ZIP (login, cookie HttpOnly/SameSite=Strict, CSRF, logout, rotas novas) | 19/19 verificações OK |
| Streamlit (interface simulada contra a API do harness) | 20/20 páginas/fluxos sem exceção |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os scripts `.sh` | aprovado (11 scripts) |
| Sintaxe JavaScript do dashboard e da prévia | aprovada (`new Function` em cada bloco `<script>`) |
| ZIP: `unzip -t` e `sha256sum -c SHA256SUMS` na cópia extraída | sem erros; somas conferidas |
| Busca por nome de empresa real (empregador do autor e variações, sem distinção de maiúsculas) no pacote extraído e na prévia | nenhuma ocorrência |

## Testes automatizados

- **Novos arquivos de teste** (respostas e subprocessos **simulados**, rotulados): `test_knowledge.py` (modelo STIX, IDs determinísticos, migração idempotente, validador de bundle, autopopulação, proveniência, ATT&CK, matriz e camada do Navigator), `test_ransomware_live.py` (v2/PRO, limites, 429/Retry-After, importação no grafo, YARA de referência), `test_auth.py` (usuários, scrypt, sessão, CSRF, bloqueio, auditoria), `test_active.py` (pipeline ProjectDiscovery + nuclei: comandos sem shell, tags excluídas, escopo entre etapas, takeover, alternativa sem ferramenta, cancelamento, auditoria, fila "Corrigir primeiro", plano de correção), `test_yara.py` (geração por tipo de IOC, escape, IOCs genéricos, agregação por família, metadados, validação yara-python/yarac/básica, API) e `test_shodan.py` (chave nunca exposta, `/api-info`, parser tolerante, créditos e confirmação, 401/402/403/429, InternetDB sem chave, escopo de `/dns/domain` e alertas, sem `/shodan/scan`, deduplicação e cruzamento com naabu/nuclei).
- Testes herdados que citavam versão, arquivo do dashboard ou contagem de conectores foram atualizados (2.3.0; 15 conectores com o `shodan_api`).
- **Falha ambiental conhecida:** `test_runtime_doctor_without_port_probe` verifica se `uvicorn`/`streamlit` estão instalados — não estão neste ambiente.

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

## QA funcional (navegador)

`docs/QA_FUNCIONAL_v2.3.0.md` traz a tabela área → botão → endpoint → resultado das três execuções, os códigos HTTP esperados (cada um justificado) e a lista de falhas encontradas e corrigidas. As capturas (fora do ZIP) ficam em `shots/tour/` (todas as áreas e abas em ordem de menu, 1440 px), `shots/v230_00_todas_as_telas.png` (folha de contato) e nas capturas temáticas (`v230_grafo`, `v230_matriz`, `v230_pipeline`, `v230_nuclei`, `v230_yara`, `v230_shodan`…).

## O que é real e o que é simulado

| Item | Situação |
|---|---|
| Código do CTI, SQLite, cofre (cryptography), requests | real |
| FastAPI, pydantic, pytest, Uvicorn, Streamlit | **substituídos** pelo harness offline |
| ransomware.live (v2 e PRO), Shodan REST API | **simulados** (formatos da documentação pública; nomes de campos da PRO e detalhes das respostas do Shodan a confirmar) |
| SpiderFoot 4.0, subfinder, dnsx, naabu, httpx, nuclei | **simulados** (opções e formatos JSON/JSONL a confirmar com as versões instaladas) |
| YARA (yara-python / `yarac`) | compilação **simulada**; o verificador básico embutido é real |
| PowerShell/Windows | não executados; verificação estrutural por teste |

## Pendências (executar no ambiente-alvo)

1. Dependências reais + `python -m pytest -q` e `python -m cti doctor`.
2. Uvicorn real (`./start_ubuntu.sh` ou `start_windows.cmd`): `/health` (2.3.0), `/login`, `/dashboard`.
3. Cadastrar chaves no cofre e testar cada conector (inclusive **Shodan API paga** e **ransomware.live PRO**); conferir os créditos do Shodan no card.
4. Instalar SpiderFoot e as ferramentas ProjectDiscovery (`--install-projectdiscovery` / `-InstallProjectDiscovery`), **Testar** cada uma e fazer uma varredura só em ativo **próprio e autorizado**, avisando o SOC/EDR.
5. Opcional: `pip install yara-python` (ou `yarac` no PATH) e validar uma regra gerada.

## Segurança da entrega

- Sem `.env`, bancos, cofre, logs, ambientes virtuais ou caches no ZIP; nenhuma chave, token ou senha incluída.
- Varreduras ativas habilitadas por padrão, mas **cada varredura** exige escopo autorizado com autorização válida, papel administrador + sessão do cofre, confirmação explícita com o nome do alvo digitado e auditoria. Uso pessoal não dispensa autorização: ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos.
- Shodan: somente dados já indexados; `/shodan/scan` bloqueado no código; chave redigida de logs e erros.
- O relatório da v2.2.0 está em `docs/archive/RELATORIO_VALIDACAO_v2.2.0.md`.
