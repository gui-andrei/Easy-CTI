# Notas da versão — CTI v2.4.1

Data: 16/12/2026. Versão de correção (*patch*) sobre a v2.4.0. Projeto pessoal; exemplos fictícios. Bancos da v2.4.0 (SQLite ou Elasticsearch/OpenSearch) continuam funcionando sem migração; usuários existentes não veem nenhuma mudança no login.

## Primeiro acesso no próprio dashboard (obrigatório)

Pedido: *"ao iniciar na primeira vez, solicite que crie o usuário admin e a senha"* — **no próprio dashboard**.

* **Sem nenhum usuário**, abrir `http://127.0.0.1:8091/`, `/dashboard` ou `/login` mostra sempre o assistente de primeiro acesso. Não há formulário de login nem caminho para o painel antes de criar o administrador.
  1. **"Primeiro acesso — crie o administrador"** — usuário (sugestão `admin`), senha, confirmar senha, política ao vivo (≥ 12 caracteres, diferente do usuário, sem repetição excessiva, confirmação igual), medidor de força e botão **Criar administrador e entrar**. A conta recebe o papel **admin** e a sessão já é aberta (cookie HttpOnly/SameSite=Strict + CSRF, como no login normal).
  2. **"Proteja suas chaves — inicialize o cofre"** — **opcional** (**Pular por agora**): senha **própria** do cofre, diferente da senha de login (recusada no cliente e no servidor se for igual) e **irrecuperável**. Usa a rota existente de inicialização do cofre.
  3. O painel abre na 📊 **Visão executiva** com um aviso **único**: recomenda inicializar o cofre em 🔑 Configurações → Cofre de credenciais (botão leva direto ao campo) ou confirma que o cofre foi inicializado.
* **API sem usuários:** toda rota `/api/*` não pública responde `401` com `{"code": "setup_required", "setup_url": "/login"}`; páginas HTML redirecionam (303) para `/login`. O helper `api()` do painel trata `setup_required` como `auth_required` (vai para `/login`).
* **`POST /api/auth/bootstrap`** só enquanto não houver usuários (depois **409**), com limite de tentativas por IP (`CTI_BOOTSTRAP_MAX_ATTEMPTS`, padrão 10 na janela de `CTI_AUTH_LOCKOUT_MINUTES`; depois **429** + `Retry-After`) e auditoria (`success` "primeiro administrador criado via painel (assistente de primeiro acesso)", `invalid`, `refused`, `locked` — nunca a senha).
* **Instaladores e scripts de início não pedem usuário nem senha.** `install_ubuntu.sh` e `install_windows.ps1` (e o `.cmd`) mostram como fazer o primeiro acesso; `start_ubuntu.sh`/`scripts/start_ubuntu.sh` e `start_windows.cmd`/`scripts/start_windows.ps1`, depois de a API responder, consultam `python -m cti user-status --json` e, sem usuários, mostram:

  > Primeiro acesso: abra http://127.0.0.1:8091/ — o próprio dashboard vai pedir para criar o usuário administrador e a senha.

  e abrem o navegador quando possível (Ubuntu: terminal interativo + sessão gráfica + `xdg-open`; Windows: sessão interativa). Novas opções `--no-browser` / `-NoBrowser`. Em serviço/CI nada fica esperando digitação.
* **CLI:** novo `python -m cti user-status [--json]` (usuários, administradores, administradores ativos, primeiro acesso pendente; sem nomes nem segredos). `python -m cti user-add <usuario> --admin` continua como **alternativa** pelo terminal (senha sem eco ou `--password-stdin`; nunca na linha de comando).
* **Streamlit:** o aviso de "nenhum usuário" aponta para o assistente do dashboard HTML.
* **Prévia estática** (`CTI_v2.4.1_Dashboard_Preview.html`): a primeira tela é o assistente (ilustrativo — qualquer usuário e senha com 12+ caracteres), depois a etapa do cofre (ilustrativa, pulável) e o painel com o chip "Prévia · dados ilustrativos". Dentro de um iframe (apresentação que embute a prévia) a etapa do cofre e o aviso são pulados; os ids `#lgForm`, `#lgUser`, `#lgPass`, `#lgConfirm`, a classe `pv-locked` e a função global `showPage` foram mantidos, então o login automático da apresentação continua funcionando.

## Arquivos alterados

* `cti/auth.py` — `user_status()`, `bootstrap_throttle()`, `password_matches()`; `bootstrap()` audita dados inválidos e registra o canal ("via painel").
* `cti/api.py` — `setup_required` no guarda de autenticação; `/` → `/login` sem usuários; `/login` marcado com `data-setup="1"`; bootstrap com 409 antecipado, limite por IP e auditoria.
* `cti/admin_api.py` — inicialização do cofre recusa a senha de login do usuário da sessão.
* `cti/cli.py` — comando `user-status`.
* `cti/dashboard.py` (Streamlit) — mensagem do primeiro acesso.
* `docs/CTI_v2.4.1_Login.html` (substitui `CTI_v2.4.0_Login.html`) — login + assistente em 2 etapas; `docs/CTI_v2.4.1_Dashboard_Completo.html` (substitui o da 2.4.0) — `setup_required` e aviso único.
* `install_ubuntu.sh`, `install_windows.ps1`, `scripts/start_ubuntu.sh`, `scripts/start_windows.ps1` — aviso do primeiro acesso, abertura do navegador e `--no-browser`/`-NoBrowser`.
* `.env.example` — `CTI_BOOTSTRAP_MAX_ATTEMPTS=10`.
* Testes: `tests/test_first_run.py` (11 novos); ajustes de versão/arquivos e em `test_auth.py`.
* Documentação: `README.md`, `docs/INSTALL_UBUNTU.md`, `docs/INSTALL_WINDOWS.md` (seção "Primeiro acesso"), `docs/SECURITY.md`, `docs/TEST_MATRIX.md`, `CONFIGURACAO_PADRAO.md`, `LEIA-ME*.txt`, `NOTAS_PACOTE_UNIFICADO.md`, `RELATORIO_VALIDACAO.md` (o da 2.4.0 foi para `docs/archive/`).

## Validação

Suíte completa 407 testes (406 ok) em SQLite e em Elasticsearch simulado, na pasta de trabalho e no ZIP extraído — a única falha é a ambiental conhecida `test_runtime_doctor_without_port_probe`. Smoke HTTP, Chromium headless e o que não pôde ser testado: `RELATORIO_VALIDACAO.md`.

## Atualizar da v2.4.0

Pare a v2.4.0, extraia a v2.4.1 numa pasta nova e rode `./scripts/migrate_ubuntu.sh /caminho/CTI_v2.4.0_Multiplataforma` (Windows: `.\scripts\migrate_windows.ps1 -SourcePath C:\caminho\CTI_v2.4.0_Multiplataforma`), depois o instalador. Os usuários vêm junto com o banco: o login continua o mesmo e o assistente não aparece.
