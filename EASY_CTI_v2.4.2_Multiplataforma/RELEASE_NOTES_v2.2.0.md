# Notas de versão — CTI v2.2.0

Data: 15 de dezembro de 2026.

## Destaque: integração com SpiderFoot 4.0 (instância externa)

O CTI passa a conversar com uma instância **externa e opcional** do SpiderFoot 4.0 (OSINT, MIT), executada à parte pelo operador. Os instaladores do CTI não instalam nem exigem o SpiderFoot.

### Novidades

- Módulo `cti/spiderfoot.py`: teste de conexão, início, estado, parada, lista, resultados (`/scanexportjsonmulti`, com alternativa `/scaneventresults`) e correlações, sempre com `Accept: application/json`, sem seguir redirecionamentos e com limite de 25 MB.
- Perfis **passivo** (padrão, allowlist de módulos que não tocam o alvo) e **ativo** (portas, banners, spider, força bruta de subdomínios), este bloqueado salvo `CTI_SPIDERFOOT_ALLOW_ACTIVE=true` + alvo no escopo autorizado + confirmação de administrador (HTTP 403 caso contrário).
- Escopo autorizado persistido em SQLite e gerenciado pela API (alterações exigem administrador).
- Normalização no modelo JSON da plataforma, deduplicação por id estável e classificação **confirmado / suspeito / não verificado** (uma única fonte nunca gera “confirmado”).
- Importação: domínios parecidos → Monitoramento de marca (linha de base, 🆕, **Marcar como oficial**, **Abrir takedown**); ativos expostos → contexto da postura externa (sem alterar o score); IOCs → histórico de investigações.
- 14 rotas novas (método + caminho) em `/api/spiderfoot/` (status, test, scope GET/POST/DELETE, scans POST/GET, scans/{id}, stop, results, correlations, import, lookalikes, posture-context).
- Dashboard HTML `docs/CTI_v2.2.0_Dashboard_Completo.html` (servido em `/dashboard`): conector SpiderFoot em **Integrações** com **Testar conexão**, sub-área **↳ 🕷️ SpiderFoot**, aba **🕷️ Domínios parecidos (SpiderFoot)** em Monitoramento de marca e botão **Contexto SpiderFoot** em External Security Posture. As 14 áreas foram mantidas.
- **📰 Monitoramento de marca redesenhado e simplificado** no dashboard HTML: linha única “Nome ou marca” + “Período (dias)” + **Monitorar** + **Coletar todos**; 4 indicadores; abas **Menções** (notícias e redes sociais/sites novos em uma só lista, filtros por nome, risco e texto, 🆕, **Abrir takedown** e **Marcar como oficial**), **Domínios parecidos (SpiderFoot)** e **Configurar** (nomes, perfis oficiais e feeds). Todos os botões usam rotas existentes (`/api/news/terms`, `/api/news/watchlist/run`, `/api/news/history`, `/api/news/feeds`, `/api/social/history`, `/api/social/official`, `/api/takedown/cases`); nenhuma rota nova.
- Streamlit: página **🕷️ SpiderFoot** e aba **Domínios parecidos (SpiderFoot)** no Monitoramento de marca.
- CLI: `python -m cti spiderfoot-scan <alvo> [--perfil passivo]` e `python -m cti spiderfoot-import <scan_id>`.
- Cofre: nova credencial opcional `SPIDERFOOT_CREDENTIALS` (`usuario:senha`, autenticação digest por padrão), com teste pelo botão **Testar salva**.
- Scripts auxiliares opcionais `scripts/spiderfoot_ubuntu.sh` (install/start/stop/status/docker) e `scripts/spiderfoot_windows.ps1` (Install/Start/Stop/Status), com pasta e venv próprios e vínculo somente a `127.0.0.1`.
- Banco: tabelas `spiderfoot_scans`, `spiderfoot_findings`, `spiderfoot_scan_findings`, `spiderfoot_scope` e `spiderfoot_meta`, criadas por migração aditiva; bancos existentes são preservados.

### Configuração nova (`.env`)

```env
CTI_SPIDERFOOT_ENABLED=false
CTI_SPIDERFOOT_URL=http://127.0.0.1:5001
CTI_SPIDERFOOT_TIMEOUT=30
CTI_SPIDERFOOT_ALLOW_ACTIVE=false
CTI_SPIDERFOOT_ALLOW_REMOTE_URL=false
CTI_SPIDERFOOT_AUTH=digest
```

Quem atualiza com `migrate_*` mantém o `.env` antigo: as variáveis acima assumem os padrões seguros quando ausentes.

## Outras alterações

- Versão 2.2.0 em `VERSION`, `cti/__init__.py`, API (`/health`), dashboards e documentação.
- O dashboard da v2.1.1 foi substituído pelo da v2.2.0 (mesma rota `/dashboard`).

## Limitações conhecidas

- O SpiderFoot 4.0 é de 2022 (última versão estável); dependências podem não instalar em Python 3.12+ — use Python 3.10/3.11 ou Docker.
- A validação automatizada usa respostas simuladas do contrato HTTP do SpiderFoot 4.0; a validação contra uma instância real fica pendente no ambiente-alvo (ver `RELATORIO_VALIDACAO.md`).
- Módulos que exigem chave (VirusTotal, OTX, Have I Been Pwned…) dependem das chaves cadastradas no próprio SpiderFoot; `sfp_dnstwist` exige o `dnstwist` instalado no ambiente do SpiderFoot.

## Segurança do pacote

- Nenhum `.env`, chave, token, senha, banco SQLite, cofre, log ou ambiente virtual é distribuído.
- Configuração padrão inalterada: `127.0.0.1`, API 8091, Streamlit 8506, acesso remoto bloqueado, consultas externas habilitadas, SpiderFoot desativado.
