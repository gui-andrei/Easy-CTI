# EASY CTI v2.4.2 — Instalação passo a passo (Windows e Linux)

Guia único para instalar, iniciar e fazer o primeiro acesso ao CTI. Siga **apenas a seção do seu sistema**. As partes opcionais (Elasticsearch, SpiderFoot, ProjectDiscovery) ficam no fim e podem ser feitas depois.

> O CTI roda **somente na sua máquina** (`127.0.0.1`). Não exponha as portas 8091 e 8506 na rede.

---

## 1. Antes de começar

| Item | Windows | Linux |
|---|---|---|
| Sistema | Windows 10, 11 ou Server | Ubuntu 22.04 ou 24.04 (usuário comum com `sudo`) |
| Python | 3.10 ou superior, do python.org, com **Add Python to PATH** marcado | 3.10 ou superior (o instalador instala se faltar) |
| Internet | Saída HTTPS para baixar dependências | Saída HTTPS para baixar dependências |
| Memória | 2 GB livres (4 GB a mais se for usar o Elasticsearch) | 2 GB livres (4 GB a mais se for usar o Elasticsearch) |
| Arquivo | `EASY_CTI_v2.4.2_Multiplataforma.zip` | `EASY_CTI_v2.4.2_Multiplataforma.zip` |

**Confira o arquivo baixado** (opcional, recomendado): compare o hash com o `EASY_CTI_v2.4.2_SHA256SUMS.txt`.

- Windows (PowerShell): `Get-FileHash .\EASY_CTI_v2.4.2_Multiplataforma.zip -Algorithm SHA256`
- Linux: `sha256sum EASY_CTI_v2.4.2_Multiplataforma.zip`

---

## 2. Windows — passo a passo

### Passo 1 — Instalar o Python
1. Baixe o instalador em python.org (versão 3.10 ou superior).
2. Na primeira tela, marque **Add Python to PATH** e clique em **Install Now**.
3. Abra um novo PowerShell e confira: `python --version` (ou `py --version`).

### Passo 2 — Extrair o projeto
1. Extraia o zip em uma pasta curta, por exemplo `C:\CTI`.
2. Abra o **PowerShell** dentro da pasta extraída:
   ```powershell
   cd C:\EASY_CTI\EASY_CTI_v2.4.2_Multiplataforma
   ```

### Passo 3 — Validar e instalar
```powershell
.\install_windows.ps1 -ValidateOnly
.\install_windows.ps1
```
- O primeiro comando só confere os requisitos.
- O segundo cria o ambiente virtual (`.venv`), instala as dependências, cria o `.env` e prepara o banco.
- Se o PowerShell bloquear scripts, use o atalho `.\install_windows.cmd`, que libera a execução só para aquele processo.

### Passo 4 — Iniciar
```powershell
.\start_windows.cmd
```
O navegador abre sozinho em `http://127.0.0.1:8091/`. Se não abrir, abra esse endereço manualmente.

### Passo 5 — Primeiro acesso (no próprio dashboard)
Veja a seção **4. Primeiro acesso**, que vale para os dois sistemas.

### Comandos do dia a dia
```powershell
.\status_windows.cmd                      # ver se está rodando
.\stop_windows.cmd                        # parar
.\start_windows.cmd -NoBrowser            # iniciar sem abrir o navegador
.\start_windows.cmd -ApiOnly              # só a API e o dashboard HTML (sem Streamlit)
.\start_windows.cmd -TimeoutSeconds 90    # mais tempo para subir
.\.venv\Scripts\python.exe -m cti doctor  # diagnóstico
```

---

## 3. Linux (Ubuntu) — passo a passo

### Passo 1 — Preparar o sistema
```bash
sudo apt update
sudo apt install -y unzip
```
(O instalador cuida do Python, do venv e das demais dependências.)

### Passo 2 — Extrair o projeto
```bash
mkdir -p ~/cti && cd ~/cti
unzip EASY_CTI_v2.4.2_Multiplataforma.zip
cd EASY_CTI_v2.4.2_Multiplataforma
```

### Passo 3 — Dar permissão aos scripts
```bash
chmod +x install_ubuntu.sh *_ubuntu.sh scripts/*_ubuntu.sh
```

### Passo 4 — Validar e instalar
```bash
./install_ubuntu.sh --validate-only
./install_ubuntu.sh
```
O instalador cria o `.venv`, instala as dependências, cria o `.env` com permissões restritas e prepara o banco.

### Passo 5 — Iniciar
```bash
./start_ubuntu.sh
```
Com interface gráfica, o navegador abre em `http://127.0.0.1:8091/`. Em servidor sem interface, use um túnel SSH a partir do seu computador:
```bash
ssh -L 8091:127.0.0.1:8091 usuario@IP_DO_SERVIDOR
```
e abra `http://127.0.0.1:8091/` no seu navegador.

### Passo 6 — Primeiro acesso (no próprio dashboard)
Veja a seção **4. Primeiro acesso**.

### Comandos do dia a dia
```bash
./status_ubuntu.sh                        # ver se está rodando
./stop_ubuntu.sh                          # parar
./start_ubuntu.sh --no-browser            # iniciar sem abrir o navegador
./start_ubuntu.sh --api-only              # só a API e o dashboard HTML
./start_ubuntu.sh --timeout 90            # mais tempo para subir
./.venv/bin/python -m cti doctor          # diagnóstico
```

---

## 4. Primeiro acesso (Windows e Linux)

Na primeira vez, **o próprio dashboard pede para criar o administrador**. Não existe usuário nem senha padrão.

1. Abra `http://127.0.0.1:8091/`.
2. **Etapa 1 — "Primeiro acesso — crie o administrador"** (obrigatória)
   - Usuário: sugestão `admin` (3 a 64 caracteres: letras, números, `.`, `-`, `_` ou `@`).
   - Senha e confirmação: **12 caracteres ou mais**, diferente do usuário, sem repetição excessiva. Prefira uma frase-senha.
   - Clique em **Criar administrador e entrar**.
3. **Etapa 2 — "Proteja suas chaves — inicialize o cofre"** (opcional, recomendado)
   - Escolha uma **senha do cofre diferente da senha de login**.
   - Essa senha **não pode ser recuperada**: guarde-a num gerenciador de senhas.
   - Se preferir, clique em **Pular por agora** e faça depois em **Configurações → Cofre de credenciais**.
4. Você chega à **Visão executiva**.

**Depois do primeiro acesso**
- Crie outros usuários em **Configurações → Usuários** (papéis administrador ou analista).
- Cadastre as chaves de API no cofre (**Configurações → Gerenciar credencial**) e use **Testar chave salva**.
- Após reiniciar o CTI, o cofre fica bloqueado até um administrador entrar de novo.
- 5 tentativas de login erradas bloqueiam o acesso por 15 minutos.

**Alternativa pelo terminal** (se precisar):
- Windows: `.\.venv\Scripts\python.exe -m cti user-add admin --admin`
- Linux: `.venv/bin/python -m cti user-add admin --admin`

A senha é pedida sem aparecer na tela. Para conferir se já existe usuário: `python -m cti user-status` (dentro do `.venv`).

---

## 5. Conferir se está tudo certo

| Teste | Como |
|---|---|
| API no ar | Abra `http://127.0.0.1:8091/health` — deve mostrar a versão `2.4.2` |
| Dashboard | `http://127.0.0.1:8091/dashboard` (depois do login) |
| Documentação da API | `http://127.0.0.1:8091/docs` |
| Streamlit complementar | `http://127.0.0.1:8506` |
| Testes automáticos | Windows: `.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt` e `.\.venv\Scripts\python.exe -m pytest -q` · Linux: `.venv/bin/python -m pip install -r requirements-dev.txt` e `.venv/bin/python -m pytest -q` |

---

## 6. Opcionais

### 6.1 Ferramentas de varredura (ProjectDiscovery e nuclei)
Só instalam as ferramentas; **nenhuma varredura é executada**.
- Windows: `.\install_windows.ps1 -InstallProjectDiscovery` (todas) ou `-InstallProjectDiscoveryExtras` (só tlsx, uncover, asnmap, vulnx e notify)
- Linux: `./install_ubuntu.sh --install-projectdiscovery` (todas) ou `--install-pd-extras`

Antes da primeira varredura ativa: cadastre o **escopo autorizado** (responsável, referência e validade) e avise o SOC. Detalhes: `docs/PROJECTDISCOVERY.md` e `docs/NUCLEI.md`.

### 6.2 SpiderFoot
- Windows: `.\scripts\spiderfoot_windows.ps1 -Action Install` e depois `-Action Start`
- Linux: `./scripts/spiderfoot_ubuntu.sh install` e depois `./scripts/spiderfoot_ubuntu.sh start`

Roda só em `127.0.0.1:5001`. Use Python 3.10/3.11 ou Docker. Detalhes: `docs/SPIDERFOOT.md`.

### 6.3 Elasticsearch (banco opcional, laboratório com Docker)
Requer Docker com `docker compose` e cerca de 4 GB de RAM livres. No Windows, use o Docker Desktop (WSL 2).

1. Subir o laboratório:
   ```bash
   cd deploy/elasticsearch
   cp .env.example .env          # troque TODAS as senhas (Linux: chmod 600 .env)
   docker compose up -d
   docker compose ps             # aguarde es01 e kibana "healthy"
   ```
   No Linux, antes: `sudo sysctl -w vm.max_map_count=262144`.
2. Criar as chaves de acesso: `./criar_chave_cti.sh init` (temporária) e `./criar_chave_cti.sh app` (uso diário). Copie o campo `encoded` para o cofre do CTI como **ELASTICSEARCH_API_KEY**.
3. No `.env` do CTI: `CTI_ES_URL=https://127.0.0.1:9200` e `CTI_ES_CA_CERT=<pasta do CTI>/deploy/elasticsearch/certs/ca/ca.crt`.
4. No dashboard, **Configurações → Banco de dados**: **Testar conexão** → **Inicializar índices** → **Ensaio (dry-run)** → **Migrar do SQLite**.
5. No `.env`: `CTI_STORAGE_BACKEND=elasticsearch`, reinicie o CTI e troque no cofre a chave `init` pela `app`.

O SQLite nunca é apagado pela migração. Detalhes: `deploy/elasticsearch/README.md` e `docs/ELASTICSEARCH.md`.

---

## 7. Atualizar de uma versão anterior

1. Pare a versão atual (`stop_windows.cmd` ou `./stop_ubuntu.sh`).
2. Extraia a v2.4.2 em uma **pasta nova**.
3. Migre `.env` e `data/` (com backup automático):
   - Windows: `.\scripts\migrate_windows.ps1 -SourcePath "C:\caminho\da\versao_antiga"`
   - Linux: `./scripts/migrate_ubuntu.sh /caminho/da/versao_antiga`
4. Rode o instalador e inicie normalmente. Usuários e cofre continuam com as mesmas senhas.

---

## 8. Limpar pesquisas (apagar só o que foi pesquisado)

Para recomeçar as pesquisas **sem perder** usuários, cofre e configurações (v2.4.2):

1. Entre como **administrador** e abra **🔑 Configurações → ⚙️ Geral → 🧹 Limpar pesquisas** (ou **📚 Histórico → 🧹 Limpar histórico**).
2. Confira as caixas. Por padrão ficam marcados todos os **resultados de pesquisas, coletas e varreduras** (investigações e histórico, agente de IA, notícias, redes sociais, vazamentos, postura externa, varreduras ativas, SpiderFoot, TLS, uncover, asnmap, caches, execuções de feeds e de inferência, notify, envelhecimento de IOCs). **Grafo de conhecimento**, **Casos de takedown** e **Fila de envio ao Falcon/Wazuh** ficam desmarcados; ao marcar o Grafo aparece **"manter referência MITRE ATT&CK"** (marcado: técnicas, grupos e softwares do ATT&CK ficam; desmarcado: recarregue depois em 🕸️ Grafo → Administração da base → **Importar MITRE ATT&CK**).
3. Clique em **Simular** para ver quantos registros seriam apagados (nada é apagado).
4. Clique em **Apagar selecionados**, digite **APAGAR** e confirme. O aviso mostra as contagens e onde ficou a cópia de segurança.

**Mantidos sempre:** usuários, cofre e chaves, configurações, nomes monitorados, feeds, alvos e escopo autorizado, modelos de takedown, regras YARA, TAXII.

- **Backup automático:** antes de apagar, o CTI copia o banco para `data/backups/cti-backup-AAAAmmdd-HHMMSS.db` e mantém as 5 cópias mais recentes (`CTI_CLEANUP_KEEP_BACKUPS` no `.env`). Para desfazer: pare o CTI e copie o backup por cima de `data/cti.db`.
- **Em andamento:** se houver uma varredura, coleta de feed, inferência ou migração rodando, a limpeza é recusada até terminar.
- **Elasticsearch/OpenSearch:** os documentos correspondentes também saem dos índices `cti-*`; se o cluster estiver fora do ar, as exclusões ficam na fila e seguem em **Configurações → Banco de dados → Sincronizar agora**.

Pelo terminal (mesma lógica; pede para digitar `APAGAR`):

- Windows: `.\.venv\Scripts\python.exe -m cti cleanup --simular` e depois `.\.venv\Scripts\python.exe -m cti cleanup`
- Linux: `.venv/bin/python -m cti cleanup --simular` e depois `.venv/bin/python -m cti cleanup`

Opções: `--incluir-grafo`, `--incluir-takedown`, `--incluir-fila`, `--manter-mitre` (padrão) ou `--sem-mitre`, `--sem-backup`, `--sim` (sem confirmação, para automação). O comando substitui o antigo script avulso `limpar_pesquisas.py`.

---

## 9. Problemas comuns

| Sintoma | Solução |
|---|---|
| `python` não encontrado (Windows) | Reinstale o Python marcando **Add Python to PATH**, ou use `py` |
| PowerShell bloqueia o script | Use os atalhos `.cmd` (`install_windows.cmd`, `start_windows.cmd`) |
| `Permissão negada` (Linux) | Rode o `chmod +x` do passo 3 |
| Porta 8091 ou 8506 ocupada | O inicializador mostra o processo; pare-o ou mude `CTI_API_PORT` / `CTI_DASHBOARD_PORT` no `.env` |
| Tela de login não oferece criar administrador | Já existe usuário (por exemplo, após migrar `data/`). Use `user-add ... --admin` pelo terminal |
| Login bloqueado | Aguarde 15 minutos após 5 tentativas erradas |
| Cofre bloqueado após reiniciar | Entre como administrador e desbloqueie em Configurações |
| Streamlit não sobe | O dashboard principal continua em `http://127.0.0.1:8091/`; veja `logs/` |
| Ferramenta "não encontrada" no painel | Instale pelo item 6.1 ou ajuste `CTI_<FERRAMENTA>_PATH` no `.env` |
| Elasticsearch não conecta | Confira `CTI_ES_URL`, o caminho do `ca.crt` e a chave no cofre; use **Testar conexão** |

Diagnóstico completo: `python -m cti doctor` e `python -m cti status` (dentro do `.venv`).
