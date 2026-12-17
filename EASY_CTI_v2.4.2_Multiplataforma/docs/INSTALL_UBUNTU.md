# Instalação e atualização — Ubuntu Linux

## Requisitos

Ubuntu 22.04/24.04, usuário comum com `sudo`, Python 3.10+ e acesso HTTPS aos repositórios do Ubuntu e ao PyPI.

## Instalação nova

```bash
chmod +x install_ubuntu.sh *_ubuntu.sh scripts/*_ubuntu.sh
./install_ubuntu.sh --validate-only
./install_ubuntu.sh
./start_ubuntu.sh
./status_ubuntu.sh
```

Abra `http://127.0.0.1:8091/dashboard`. O Streamlit complementar fica em `http://127.0.0.1:8506`.

## Atualização de versões anteriores (v2.0.0 a v2.1.1)

Pare a instalação antiga e, na pasta nova da v2.4.0:

```bash
./scripts/migrate_ubuntu.sh /opt/CTI_v2.1.1_Multiplataforma
./install_ubuntu.sh
./start_ubuntu.sh
```

O script migra `.env` e `data/` e cria backup em `backups/migration-AAAAmmdd-HHMMSS`. Acrescente `--keep-current-env` para manter o `.env` da pasta nova.

## Operação e diagnóstico

```bash
./start_ubuntu.sh --api-only
./start_ubuntu.sh --timeout 90
./status_ubuntu.sh
./.venv/bin/python -m cti doctor
./stop_ubuntu.sh
```

Os arquivos sensíveis ficam com permissões restritas: `.env`, `data/cti.db`, `logs/` e `run/`. Para acesso remoto, mantenha o serviço em loopback e use túnel SSH, proxy reverso autenticado e TLS.

## SpiderFoot (opcional)

O CTI não exige o SpiderFoot. Na v2.3.0 a integração e o perfil ativo vêm **ligados por padrão** (`CTI_SPIDERFOOT_ENABLED=true`, `CTI_SPIDERFOOT_ALLOW_ACTIVE=true`); sem o SpiderFoot rodando, o painel mostra "SpiderFoot não encontrado" e o restante funciona normalmente. Para usá-lo, instale-o à parte com `./scripts/spiderfoot_ubuntu.sh install` e `./scripts/spiderfoot_ubuntu.sh start` (somente `127.0.0.1`). Ferramentas ProjectDiscovery e nuclei (opcionais, nenhuma varredura é executada na instalação): `./install_ubuntu.sh --install-projectdiscovery` (inclui tlsx, uncover, asnmap, vulnx e notify da v2.4.0) ou só as 5 novas com `--install-pd-extras`. Para desligar as varreduras ativas: `CTI_SPIDERFOOT_ALLOW_ACTIVE=false`. Detalhes em `docs/SPIDERFOOT.md`, `docs/PROJECTDISCOVERY.md` e `docs/NUCLEI.md`.

## Primeiro acesso (v2.4.1)

O `install_ubuntu.sh` e o `./start_ubuntu.sh` **não pedem usuário nem senha**. Depois de subir os serviços, se ainda não houver nenhum usuário, o script mostra:

```
Primeiro acesso: abra http://127.0.0.1:8091/ — o próprio dashboard vai pedir para criar o usuário administrador e a senha.
```

Quando há sessão gráfica (`DISPLAY`/`WAYLAND_DISPLAY` + `xdg-open`) e terminal interativo, o navegador é aberto nesse endereço; `./start_ubuntu.sh --no-browser` não abre. Em serviço/CI nada fica bloqueado esperando digitação.

1. **Etapa 1 — "Primeiro acesso — crie o administrador"** (obrigatória): usuário (sugestão `admin`; 3–64 letras, números, `.`, `-`, `_` ou `@`), senha e confirmação. A política aparece ao vivo (≥ 12 caracteres, diferente do usuário, sem repetição excessiva) com medidor de força; prefira uma frase-senha. **Criar administrador e entrar** já abre a sessão.
2. **Etapa 2 — "Proteja suas chaves — inicialize o cofre"** (opcional): senha **própria do cofre**, diferente da senha de login e **irrecuperável** (guarde-a num gerenciador de senhas). **Pular por agora** leva ao painel; o aviso no topo da 📊 Visão executiva lembra de fazer isso depois em 🔑 Configurações → Cofre de credenciais.

Enquanto não houver usuários, `/`, `/dashboard` e `/login` sempre mostram a etapa 1 e a API responde `401` com `code: "setup_required"`. Para conferir pelo terminal: `.venv/bin/python -m cti user-status` (ou `--json`).

**Alternativa pelo terminal** (opcional): `.venv/bin/python -m cti user-add <usuario> --admin` — a senha é pedida sem eco (ou lida de `--password-stdin` em automação); nunca vai na linha de comando.
