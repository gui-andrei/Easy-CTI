# Relatório de validação — EASY CTI v2.4.2

Data: 16/12/2026. Projeto pessoal; todos os dados de teste são fictícios (exemplo-marca.com, Empresa Exemplo Ltda, example.com, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, ASNs de documentação). Relatórios anteriores: `docs/archive/`.

Ambiente de construção **sem rede** e sem `pip`: FastAPI, pydantic, pytest, uvicorn e Streamlit substituídos por *shims* compatíveis do harness (fora do pacote). **Elasticsearch/OpenSearch** e as integrações externas só com simulação (`tests/fake_es.py` e demais simulados).

## Resumo (2.4.2 — EASY CTI e limpar pesquisas)

| Verificação | Resultado |
|---|---|
| Suíte completa — backend **SQLite** | **427 testes, 426 aprovados** (pasta de trabalho e ZIP extraído); 1 falha ambiental conhecida (`test_runtime_doctor_without_port_probe`) |
| Suíte completa — backend **Elasticsearch simulado** (paridade SQLite × cluster ao fim de cada teste) | **427 testes, 426 aprovados** (pasta de trabalho e ZIP extraído); mesma falha ambiental |
| Testes novos | `tests/test_cleanup.py` (15) e `tests/test_brand.py` (3) — ver `docs/TEST_MATRIX.md` |
| Smoke HTTP | Smoke HTTP (cookies reais, CSRF): primeiro acesso com banco vazio **18/18** (SQLite) e **18/18** (Elasticsearch simulado); regressão com bancos semeados + marca + limpeza (`/health` com `product`, `/favicon.ico`, prévia com 19 categorias, 400 sem APAGAR, 403 sem CSRF, 200 com backup, KPIs zerados, contagens por índice no cluster simulado) **50/50** (SQLite) e **59/59** (Elasticsearch simulado) |
| Chromium headless | Chromium headless (execuções sequenciais, 1366×900), cartão **🧹 Limpar pesquisas** no servidor real do harness com bancos semeados fictícios: SQLite **19/19** e Elasticsearch simulado **19/19** — 19 categorias com contagens ao vivo, padrão (16 resultados marcados; Grafo, Takedown e Fila desmarcados), "manter referência MITRE" aparece marcado com o Grafo, "marcar todos", **Simular** sem apagar, diálogo que só habilita com **APAGAR** exato, Esc cancela, exclusão com aviso de contagens + backup, contagens zeradas, Grafo intacto, KPI Investigações = 0, atalho do Histórico, sem estouro horizontal e analista sem cartão/atalho (API 403). Prévia: cartão com dados ilustrativos **18/18** (exclusão simulada zera as contagens e os KPIs ilustrativos), primeiro acesso da prévia **5/5** e compatibilidade com a apresentação que embute a prévia (`#lgUser`/`#lgPass`/`#lgConfirm` + `requestSubmit`, `pv-locked`, `showPage`) em 3 páginas **3/3** (com o `chrome-headless-shell`; com o Chromium completo a página KEV dentro do iframe não respondeu no ambiente de construção — também com a prévia da 2.4.1, logo não é regressão). Marca: login e barra lateral **4/4** (título, "Entrar no EASY CTI", logotipo SVG 56/44 px, favicon público). 0 erros JavaScript e 0 `console.error` em todas as execuções |
| `python -m compileall cti tests` | aprovado |
| `bash -n` em todos os `.sh` | aprovado |
| `.ps1` em UTF-8 com BOM | aprovado (teste `test_powershell_scripts_have_utf8_bom` e conferência no ZIP extraído) |
| Sintaxe JavaScript (login, dashboard, prévia) | aprovada (`new Function` em cada bloco `<script>`) |
| Busca do termo proibido (texto, hexadecimal e base64) | nenhuma ocorrência (pasta de trabalho, ZIP extraído, ZIP, prévia e capturas) |

Capturas (fora do ZIP): `shots/v242_limpar_pesquisas.png` (cartão após **Simular**), `shots/v242_limpar_dialogo_real_sqlite.png` (confirmação), `shots/v242_logo_sidebar.png`, `shots/v242_login_easy_cti.png`, além das variantes Elasticsearch e prévia.

Reexecute no ambiente-alvo com as bibliotecas reais:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                                   # backend SQLite
CTI_TEST_STORAGE=elasticsearch .venv/bin/python -m pytest -q    # backend Elasticsearch SIMULADO
.venv/bin/python -m pytest -q tests/test_cleanup.py tests/test_brand.py
.venv/bin/python -m cti cleanup --simular
```

## Pacote

* ZIP `EASY_CTI_v2.4.2_Multiplataforma.zip` (pasta `EASY_CTI_v2.4.2_Multiplataforma`) com `SHA256SUMS` interno; `EASY_CTI_v2.4.2_SHA256SUMS.txt` (ZIP + prévia) ao lado.
* Excluídos: `.venv`, `__pycache__`, `.pytest_cache`, `data/*.db`, `data/backups/`, `.env`, `logs`, `run`, certificados/chaves. Scripts `.sh` com bit de execução; `.ps1` com BOM.
* `unzip -t` sem erros; `SHA256SUMS` conferido na cópia extraída; suíte reexecutada na cópia extraída.

## O que é simulado ou não foi testado

* uvicorn/FastAPI/pydantic/pytest/Streamlit: *shims* do harness; o servidor HTTP do harness expõe o app por HTTP real para o smoke e o Chromium.
* Elasticsearch 8.x / OpenSearch 2.x: cluster falso em memória — `_delete_by_query` real (lotes, `slices`, conflitos de versão, permissões) não foi exercitado.
* A prévia (`EASY_CTI_v2.4.2_Dashboard_Preview.html`) usa respostas gravadas do servidor do harness com banco fictício; o cartão de limpeza da prévia usa contagens ilustrativas.
* Não testado: Windows/PowerShell real (mensagens novas dos scripts), favicon/logotipo em navegadores além do Chromium, `VACUUM` em bancos grandes, restauração manual de um backup.
