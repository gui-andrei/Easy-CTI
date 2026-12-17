# Notas de versão — CTI v2.1.1

Data: 9 de dezembro de 2026.

## Configuração padrão solicitada

```env
CTI_HOST=127.0.0.1
CTI_API_PORT=8091
CTI_DASHBOARD_PORT=8506
CTI_ALLOW_REMOTE=false
CTI_EXTERNAL_LOOKUPS=true
```

## Alterações

- Consultas externas passam a ficar habilitadas na configuração inicial.
- A API continua vinculada exclusivamente ao loopback por padrão; acesso remoto permanece bloqueado.
- Portas distintas preservadas: FastAPI/HTML em 8091 e Streamlit em 8506.
- Correções de inicialização da v2.1.0 preservadas sem alteração: reaproveitamento de instância saudável, detecção antecipada de porta ocupada, PID obsoleto, espera configurável e tolerância à falha isolada do Streamlit.
- Diagnóstico (`python -m cti doctor`) e status (`python -m cti status`) preservados.

## Segurança do pacote

- O arquivo `.env` não é distribuído.
- Nenhuma chave de API, token, senha, banco SQLite, cofre, log ou ambiente virtual é distribuído.
- Credenciais devem ser cadastradas localmente no cofre criptografado após a instalação.
- Habilitar consultas externas permite tráfego de saída para fontes públicas e provedores configurados; integrações autenticadas continuam indisponíveis até uma credencial ser cadastrada pelo operador.
