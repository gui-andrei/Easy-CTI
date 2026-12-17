# Relatório de validação — CTI v2.1.1 Multiplataforma

Data: 9 de dezembro de 2026.

## Resultado executivo

Os pacotes `CTI_v2.1.1_Windows.zip` e `CTI_v2.1.1_Linux.zip` foram comparados integralmente. Os 89 arquivos comuns eram idênticos byte a byte; a única diferença entre as entregas era o guia rápido específico de cada sistema (`LEIA-ME_WINDOWS.txt` ou `LEIA-ME_LINUX.txt`).

A entrega consolidada reúne o código, o dashboard, os testes, as dependências e todos os scripts de Windows e Linux/Ubuntu em um único diretório: `CTI_v2.1.1_Multiplataforma`.

## Conteúdo consolidado

- instaladores para Windows e Ubuntu;
- scripts de início, parada, estado e migração para os dois sistemas;
- guias rápidos específicos para Windows e Linux;
- novo `LEIA-ME.txt` para seleção do fluxo conforme o sistema operacional;
- código-fonte, dashboard HTML, Streamlit, testes e documentação comuns;
- configurações padrão preservadas: API/HTML em `127.0.0.1:8091`, Streamlit em `127.0.0.1:8506`, acesso remoto desativado e consultas externas habilitadas.

## Validações executadas no pacote unificado

- Python usado na validação: 3.12.16.
- Compilação de `cti/` e `tests/`: aprovada.
- Sintaxe de todos os scripts Bash: aprovada com `bash -n`.
- `install_ubuntu.sh --validate-only`: aprovado.
- Suíte completa: **175 testes aprovados**, sem falhas.
- Smoke test real do FastAPI:
  - `GET /health`: HTTP 200, versão 2.1.1 e `external_lookups=true`;
  - `GET /dashboard`: HTTP 200;
  - `GET /docs`: HTTP 200;
  - `GET /`: redirecionamento HTTP 307 para `/dashboard`.
- Smoke test real do Streamlit: `GET /_stcore/health` retornou HTTP 200 e `ok`.
- Integridade do ZIP final: verificada com `unzip -t`.
- Extração limpa e nova execução da suíte completa a partir do ZIP: aprovada com **175 testes**.

## Segurança da entrega

- Nenhum arquivo `.env` real é distribuído; somente `.env.example`.
- Nenhum banco SQLite, cofre, log de execução, ambiente virtual, cache Python ou cache do pytest é distribuído.
- Nenhuma chave privada ou valor com assinatura conhecida de token/chave de API foi identificado na varredura do pacote.
- Credenciais de integrações devem ser cadastradas localmente no cofre criptografado após a instalação.
- O serviço permanece vinculado ao loopback por padrão; acesso remoto continua desativado.

## Limitações

- O ambiente de construção e validação é Linux. Os scripts PowerShell foram preservados byte a byte em relação ao pacote Windows validado e permanecem cobertos por testes estruturais, mas não foram executados em um host Windows real nesta validação.
- O projeto aceita Python 3.10+; a instalação final em Windows com Python 3.13 deve ser confirmada no computador de destino com `.\install_windows.ps1 -ValidateOnly`.
- Integrações que exigem credenciais não foram chamadas contra contas reais.

## Aceite recomendado

### Windows

```powershell
.\install_windows.ps1 -ValidateOnly
.\install_windows.ps1
.\start_windows.cmd
.\status_windows.cmd
```

### Linux/Ubuntu

```bash
chmod +x install_ubuntu.sh *_ubuntu.sh scripts/*_ubuntu.sh
./install_ubuntu.sh --validate-only
./install_ubuntu.sh
./start_ubuntu.sh
./status_ubuntu.sh
```

Em ambos os sistemas, confirme `http://127.0.0.1:8091/health`, `http://127.0.0.1:8091/dashboard` e, se utilizado, `http://127.0.0.1:8506` antes de executar consultas reais.
