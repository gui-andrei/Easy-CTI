# Pacote unificado — EASY CTI v2.4.2

Este pacote reúne as antigas entregas separadas para Windows e Linux/Ubuntu em um único projeto multiplataforma.

## Consolidação realizada

- Código-fonte, dashboard, testes, dependências e documentação comuns preservados sem alteração funcional.
- Scripts de instalação, início, parada, estado e migração para Windows e Ubuntu mantidos no mesmo diretório.
- Guias `LEIA-ME_WINDOWS.txt` e `LEIA-ME_LINUX.txt` preservados.
- Adicionado `LEIA-ME.txt` para orientar a escolha dos comandos conforme o sistema operacional.
- O nome da pasta/arquivo distribuído passa a ser `EASY_CTI_v2.4.2_Multiplataforma`.

## v2.4.2

- Dashboard em `docs/CTI_v2.4.2_Dashboard_Completo.html` e login em `docs/CTI_v2.4.2_Login.html` (os arquivos `CTI_v2.4.1_*.html` foram substituídos).
- Nome exibido **EASY CTI** e logotipo em `docs/brand/`; distribuição `EASY_CTI_v2.4.2_Multiplataforma` (pacote Python, CLI, `CTI_*` e scripts com os mesmos nomes).
- Código novo: `cti/cleanup.py` e `cti/cleanup_api.py` (limpar pesquisas); comando `python -m cti cleanup`. O script avulso `limpar_pesquisas.py` não faz parte do pacote.
- Documento novo: `RELEASE_NOTES_v2.4.2.md`; relatório da 2.4.1 arquivado em `docs/archive/RELATORIO_VALIDACAO_v2.4.1.md`.

## v2.4.1

- Dashboard em `docs/CTI_v2.4.1_Dashboard_Completo.html` e login/assistente de primeiro acesso em `docs/CTI_v2.4.1_Login.html` (os arquivos `CTI_v2.4.0_*.html` foram substituídos).
- Documento novo: `RELEASE_NOTES_v2.4.1.md`; relatório da 2.4.0 arquivado em `docs/archive/RELATORIO_VALIDACAO_v2.4.0.md`.

## v2.4.0

- Dashboard em `docs/CTI_v2.4.0_Dashboard_Completo.html` e login em `docs/CTI_v2.4.0_Login.html`.
- Documentos novos: `docs/ELASTICSEARCH.md`, `docs/INFERENCIA_E_DECAIMENTO.md`, `docs/TAXII.md`, `docs/CROWDSTRIKE.md`, `docs/WAZUH.md`, `docs/QA_FUNCIONAL_v2.4.0.md`, `docs/ENTREGA_FINAL_v2.4.0.md`; `deploy/elasticsearch/` (laboratório Docker).

## v2.3.0

- Dashboard HTML renomeado para `docs/CTI_v2.3.0_Dashboard_Completo.html`; tela de login em `docs/CTI_v2.3.0_Login.html` (servida em `/login`).
- Scripts novos: `scripts/projectdiscovery_ubuntu.sh` e `scripts/projectdiscovery_windows.ps1` (opcionais).
- Documentos novos: `docs/KNOWLEDGE_GRAPH.md`, `docs/RANSOMWARE_LIVE.md`, `docs/NUCLEI.md`, `docs/PROJECTDISCOVERY.md`, `docs/ROADMAP.md`, `docs/YARA.md`, `docs/SHODAN.md`, `docs/archive/QA_FUNCIONAL_v2.3.0.md`, `docs/archive/ENTREGA_FINAL_v2.3.0.md`.

## v2.2.0

- Integração opcional com o SpiderFoot 4.0 externo (`cti/spiderfoot.py`, `docs/SPIDERFOOT.md`).
- Scripts auxiliares opcionais `scripts/spiderfoot_ubuntu.sh` e `scripts/spiderfoot_windows.ps1`; os instaladores do CTI não dependem do SpiderFoot.
- Dashboard HTML renomeado para `docs/CTI_v2.2.0_Dashboard_Completo.html`.

## Segurança

O pacote não distribui `.env`, credenciais, tokens, senhas, bancos SQLite, cofre, logs, ambientes virtuais ou caches de execução. O `.env` é criado localmente pelo instalador a partir de `.env.example`.
