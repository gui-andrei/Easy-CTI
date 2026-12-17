# Instalação e atualização — Windows

## Requisitos

- Windows 10/11 ou Windows Server.
- PowerShell 5.1+.
- Python 3.10+ instalado pelo python.org, com **Add Python to PATH**.
- Saída HTTPS para instalar dependências e usar fontes externas opcionais.

## Instalação nova

```powershell
.\install_windows.ps1 -ValidateOnly
.\install_windows.ps1
.\start_windows.cmd
.\status_windows.cmd
```

Abra `http://127.0.0.1:8091/dashboard`. O Streamlit complementar fica em `http://127.0.0.1:8506`.

## Atualização de versões anteriores (v2.0.0 a v2.1.1)

Pare a instalação antiga e, na pasta nova da v2.4.0:

```powershell
.\scripts\migrate_windows.ps1 -SourcePath "C:\caminho\CTI_v2.1.1_Multiplataforma"
.\install_windows.ps1
.\start_windows.cmd
```

O script migra `.env` e `data/` e cria backup em `backups\migration-AAAAmmdd-HHMMSS`. Use `-KeepCurrentEnv` para manter o `.env` já existente na pasta nova.

## Operação e diagnóstico

```powershell
.\start_windows.cmd -ApiOnly
.\start_windows.cmd -TimeoutSeconds 90
.\status_windows.cmd
.\.venv\Scripts\python.exe -m cti doctor
.\stop_windows.cmd
```

Se uma porta estiver ocupada, o inicializador informa o conflito. Se uma API CTI já responder na porta configurada, ela é reutilizada. A falha do Streamlit não encerra o dashboard HTML principal.

Os wrappers `.cmd` usam PowerShell apenas no processo atual e não alteram permanentemente a política de execução.

## SpiderFoot (opcional)

O CTI não exige o SpiderFoot. Na v2.3.0 a integração e o perfil ativo vêm **ligados por padrão** (`CTI_SPIDERFOOT_ENABLED=true`, `CTI_SPIDERFOOT_ALLOW_ACTIVE=true`); sem o SpiderFoot rodando, o painel mostra "SpiderFoot não encontrado" e o restante funciona normalmente. Para usá-lo, instale-o à parte com `.\scripts\spiderfoot_windows.ps1 -Action Install` e `-Action Start` (somente `127.0.0.1`). Ferramentas ProjectDiscovery e nuclei (opcionais, nenhuma varredura é executada na instalação): `.\install_windows.ps1 -InstallProjectDiscovery` (inclui tlsx, uncover, asnmap, vulnx e notify da v2.4.0) ou só as 5 novas com `-InstallProjectDiscoveryExtras`. Para desligar as varreduras ativas: `CTI_SPIDERFOOT_ALLOW_ACTIVE=false`. Detalhes em `docs/SPIDERFOOT.md`, `docs/PROJECTDISCOVERY.md` e `docs/NUCLEI.md`.

## Primeiro acesso (v2.4.1)

O `install_windows.ps1`/`install_windows.cmd` e o `start_windows.cmd` **não pedem usuário nem senha**. Depois de subir os serviços, se ainda não houver nenhum usuário, o script mostra:

```
Primeiro acesso: abra http://127.0.0.1:8091/ — o próprio dashboard vai pedir para criar o usuário administrador e a senha.
```

Em sessão interativa (`[Environment]::UserInteractive`), o navegador padrão é aberto nesse endereço; `.\start_windows.cmd -NoBrowser` não abre. Em serviço/CI nada fica bloqueado esperando digitação.

1. **Etapa 1 — "Primeiro acesso — crie o administrador"** (obrigatória): usuário (sugestão `admin`; 3–64 letras, números, `.`, `-`, `_` ou `@`), senha e confirmação. A política aparece ao vivo (≥ 12 caracteres, diferente do usuário, sem repetição excessiva) com medidor de força; prefira uma frase-senha. **Criar administrador e entrar** já abre a sessão.
2. **Etapa 2 — "Proteja suas chaves — inicialize o cofre"** (opcional): senha **própria do cofre**, diferente da senha de login e **irrecuperável** (guarde-a num gerenciador de senhas). **Pular por agora** leva ao painel; o aviso no topo da 📊 Visão executiva lembra de fazer isso depois em 🔑 Configurações → Cofre de credenciais.

Enquanto não houver usuários, `/`, `/dashboard` e `/login` sempre mostram a etapa 1 e a API responde `401` com `code: "setup_required"`. Para conferir pelo terminal: `.\.venv\Scripts\python.exe -m cti user-status` (ou `--json`).

**Alternativa pelo terminal** (opcional): `.\.venv\Scripts\python.exe -m cti user-add <usuario> --admin` — a senha é pedida sem eco (ou lida de `--password-stdin` em automação); nunca vai na linha de comando.
