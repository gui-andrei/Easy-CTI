# Notas de versão — CTI v2.1.0

Data da entrega: 9 de dezembro de 2026.

## Objetivo

Atualização multiplataforma voltada à confiabilidade operacional no Windows e no Linux/Ubuntu, preservando todas as áreas do CTI v2.0.0 e corrigindo os problemas observados na inicialização manual.

## Principais mudanças

- Portas padrão: API/HTML `8091` e Streamlit `8506`.
- Validação que impede API e Streamlit de usar a mesma porta.
- Detecção antecipada de porta ocupada e orientação objetiva para corrigir o `.env`.
- Reutilização de uma API CTI já ativa, sem encerrar um backend saudável.
- Dashboard HTML tratado como interface principal: falha do Streamlit gera aviso, mas não derruba a API.
- Tempo de espera configurável nos inicializadores.
- URLs do HTML, saúde, documentação e Streamlit exibidas separadamente.
- Rota `/` redireciona para `/dashboard`.
- Cabeçalhos `Cache-Control: no-store`, `X-Content-Type-Options`, `Referrer-Policy` e `X-Frame-Options` no HTML.
- Diagnóstico `python -m cti doctor` e estado `python -m cti status` com saída humana ou JSON.
- Wrappers equivalentes `start`, `stop` e `status` na raiz para Windows e Ubuntu.
- Migração com backup automático de `.env` e `data/`.
- Dashboard integrado renomeado e atualizado para v2.1.0.
- Dependências atualizadas e testadas: `python-dotenv 1.2.4`, `python-multipart 0.0.34` e `dnspython 2.9.2`.

## Compatibilidade

- Windows 10/11 e Windows Server com PowerShell 5.1+.
- Ubuntu 22.04/24.04.
- Python 3.10 ou superior; a suíte desta entrega foi executada em Python 3.12.16.
- Bancos, histórico e cofre da v2.0.0 são preservados pela migração.

## Segurança

- Serviços continuam limitados a loopback por padrão.
- Consultas externas continuam desativadas por padrão.
- Credenciais continuam armazenadas somente no cofre criptografado.
- Nenhum segredo é incluído no HTML, no `.env.example` ou nos relatórios.

## Limitações

- O script PowerShell foi validado estruturalmente e por testes automatizados, mas não foi executado em um host Windows neste ambiente Linux.
- Integrações que exigem chaves reais não foram chamadas.
- Fontes externas continuam sujeitas à disponibilidade, quotas e políticas de cada provedor.
