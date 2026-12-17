# Notas da versão — EASY CTI v2.4.2

Data: 16/12/2026. Versão de correção (*patch*) sobre a v2.4.1. Projeto pessoal; exemplos fictícios. Bancos da v2.4.1 (SQLite ou Elasticsearch/OpenSearch) continuam funcionando sem migração.

## Novo nome exibido: EASY CTI

* Logotipo próprio (sem recursos de terceiros, SVG embutido): bloco arredondado com o degradê ciano → violeta → magenta, escudo escuro e um pequeno grafo de três nós (verde, ciano, magenta) com arco de radar; palavra **EASY** (traço leve) **CTI** (negrito).
* Aparece na barra lateral (logotipo de 44 px + "EASY CTI" + "Threat Intelligence · v2.4.2"), no cartão de login/primeiro acesso ("Entrar no EASY CTI"; o assistente continua "Primeiro acesso — crie o administrador", com o subtítulo "Bem-vindo ao EASY CTI — …"), no rótulo "EASY CTI · Threat Intelligence", nos títulos das páginas, rodapé, trilha, Streamlit (`EASY CTI | Threat Intelligence`), API (`EASY CTI API`; `/health` passa a trazer `"product": "EASY CTI"`), mensagens dos instaladores e scripts ("Primeiro acesso ao EASY CTI: abra …") e na prévia estática.
* Favicon: `<link rel="icon">` SVG embutido nas páginas e rotas públicas `GET /favicon.ico` (ICO com PNG 16–256 px) e `GET /favicon.svg`.
* Arquivos em `docs/brand/`: `easy-cti-logo.svg`, `easy-cti-mark.svg`, `favicon.svg`, `favicon.ico`, `easy-cti-mark-512.png`, `easy-cti-logo.png` e `easy-cti-social-1200x630.png` (PNG exportados pelo Chromium headless).
* Distribuição: `EASY_CTI_v2.4.2_Multiplataforma.zip` (pasta `EASY_CTI_v2.4.2_Multiplataforma`), `EASY_CTI_v2.4.2_Dashboard_Preview.html` e `EASY_CTI_v2.4.2_SHA256SUMS.txt`.
* **Nada técnico mudou:** pacote Python `cti`, `python -m cti …`, variáveis `CTI_*`, prefixo de índices `cti-`, nomes de arquivos internos (`docs/CTI_v2.4.2_*.html`) e dos scripts, e os ids da tela de login usados pela apresentação (`#lgForm`, `#lgUser`, `#lgPass`, `#lgConfirm`, `pv-locked`, `showPage`).

## Limpar pesquisas — "apagar só o que foi pesquisado"

Pedido: *"apagar só o que foi pesquisado"* — no próprio dashboard, mantendo usuários, cofre, configurações e listas.

* **Painel:** 🔑 Configurações → ⚙️ Geral → **🧹 Limpar pesquisas** (somente administrador):
  * caixas por categoria com **contagem ao vivo**. Marcados por padrão, os resultados de pesquisas, coletas e varreduras: investigações e histórico, conversas com o agente de IA, notícias, redes sociais e páginas, vazamentos e dark web, postura externa, varreduras ativas (naabu, httpx, nuclei), SpiderFoot, TLS (tlsx), buscas uncover, sugestões do asnmap, caches (Shodan, vulnx), execuções de feeds, mensagens do notify, envelhecimento de IOCs e execuções de inferência. Desmarcados: **Grafo de conhecimento**, **Casos de takedown**, **Fila de envio ao Falcon/Wazuh**;
  * com o Grafo marcado, **"manter referência MITRE ATT&CK"** (marcado por padrão): ficam os objetos/relações/aliases/proveniência importados do ATT&CK (`origin = mitre` ou `created_by_ref` = identidade da MITRE). Sem a opção, o grafo sai inteiro e **Importar MITRE ATT&CK** recarrega o catálogo;
  * lista fixa **"Mantidos: usuários, cofre e chaves, configurações, nomes monitorados, feeds, alvos e escopo autorizado, modelos de takedown, regras YARA, TAXII"**;
  * **Simular** (contagens por categoria e tabela, nada é apagado) e **Apagar selecionados** (diálogo que só habilita o botão com **APAGAR** digitado; Esc cancela). Depois: aviso com as contagens e o local do backup, contagens zeradas, KPIs e histórico atualizados;
  * atalho **📚 Histórico → 🧹 Limpar histórico**.
* **Módulo `cti/cleanup.py`:** mesmo mapeamento de categorias/tabelas do script avulso `limpar_pesquisas.py` e a mesma lista do que nunca é apagado. Execução: backup pela API de backup do SQLite em `data/backups/cti-backup-AAAAmmdd-HHMMSS.db` (mantém as `CTI_CLEANUP_KEEP_BACKUPS` mais recentes, padrão 5) → exclusão numa única transação `BEGIN IMMEDIATE` → `VACUUM` → auditoria `limpeza_pesquisas` (quem, quando, categorias e contagens, backup; nunca o conteúdo).
* **Elasticsearch/OpenSearch:** os documentos das tabelas apagadas saem dos índices `cti-*` por `_delete_by_query` (filtro `table` + `synced_at` até o momento da limpeza; evidências brutas derivadas por `source_table`), as entradas pendentes do outbox dessas tabelas são descartadas e o resultado traz as contagens por índice. Grafo com MITRE mantido: exclusões documento a documento pelo outbox. Cluster fora do ar: as exclusões ficam na fila (Sincronizar agora).
* **API** (admin + CSRF): `GET /api/cleanup/preview?categories=…&keep_mitre=true|false` e `POST /api/cleanup/run {categories, confirm: "APAGAR", keep_mitre}` — **400** sem a confirmação exata ou sem categorias, **403** para analista ou sem CSRF, **409** com varredura ativa/TLS, importação de feed, inferência ou migração em andamento (estado em memória + execuções recentes marcadas no banco, `CTI_CLEANUP_STALE_HOURS`, padrão 6).
* **CLI:** `python -m cti cleanup [--simular] [--incluir-grafo] [--incluir-takedown] [--incluir-fila] [--manter-mitre|--sem-mitre] [--sem-backup] [--sim] [--json]` (pede "Digite APAGAR para confirmar"). Substitui o script avulso `limpar_pesquisas.py`, que **não** faz parte do pacote (não conhecia os índices do cluster nem fazia auditoria).
* **Prévia estática:** o cartão funciona com contagens ilustrativas; a exclusão simulada zera essas contagens (e os KPIs/histórico ilustrativos).

## Arquivos alterados

* Novos: `cti/cleanup.py`, `cti/cleanup_api.py`, `tests/test_cleanup.py` (15 testes), `tests/test_brand.py` (3 testes), `docs/brand/*`, `RELEASE_NOTES_v2.4.2.md`.
* `cti/api.py` — rotas `/api/cleanup/*` (prefixo de administrador), `EASY CTI API`, `product` no `/health`, `/favicon.ico` e `/favicon.svg` públicos.
* `cti/cli.py` — comando `cleanup`; mensagem do primeiro acesso com EASY CTI. `cti/dashboard.py` (Streamlit) — título EASY CTI.
* `docs/CTI_v2.4.2_Dashboard_Completo.html` e `docs/CTI_v2.4.2_Login.html` (substituem os da 2.4.1) — cartão, diálogo, atalho e marca.
* `tests/fake_es.py` — `_delete_by_query` no cluster simulado. `tests/test_config_scripts.py` — mensagem "outra versão do EASY CTI".
* `install_ubuntu.sh`, `install_windows.ps1`, `scripts/start_*`, `scripts/stop_*` — mensagens com EASY CTI (`.ps1` continuam em UTF-8 com BOM).
* `.env.example`/`CONFIGURACAO_PADRAO.md` — `CTI_CLEANUP_KEEP_BACKUPS=5`, `CTI_CLEANUP_STALE_HOURS=6`.
* Documentação: `README.md`, `INSTALACAO_PASSO_A_PASSO.md` (seção 8 "Limpar pesquisas"), `docs/SECURITY.md`, `docs/TEST_MATRIX.md`, `docs/ELASTICSEARCH.md`, `docs/KNOWLEDGE_GRAPH.md`, `LEIA-ME*.txt`, `NOTAS_PACOTE_UNIFICADO.md`, `RELATORIO_VALIDACAO.md` (o da 2.4.1 foi para `docs/archive/`).

## Validação

Resumo em `RELATORIO_VALIDACAO.md` e `docs/TEST_MATRIX.md`.

## Atualizar da v2.4.1

Pare a v2.4.1, extraia a v2.4.2 numa pasta nova e rode `./scripts/migrate_ubuntu.sh /caminho/CTI_v2.4.1_Multiplataforma` (Windows: `.\scripts\migrate_windows.ps1 -SourcePath C:\caminho\CTI_v2.4.1_Multiplataforma`), depois o instalador. Usuários, cofre e dados vêm junto.
