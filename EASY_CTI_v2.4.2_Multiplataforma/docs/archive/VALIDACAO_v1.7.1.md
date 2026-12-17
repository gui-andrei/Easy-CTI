# Validação completa — CTI v1.7.1

Data: 7 de dezembro de 2026 · Ambiente de construção: Linux, Python 3.12, sem acesso à internet.

## Resumo

| # | Verificação | Resultado |
|---|---|---|
| 1 | Suíte automatizada (140 testes, 15 arquivos) | ✅ 140 aprovados, 0 falhas |
| 2 | Testes de API (17 testes de endpoints) | ✅ aprovados com servidor de teste local* |
| 3 | Compilação de todos os módulos Python | ✅ sem erros |
| 4 | Sintaxe dos scripts Bash (instalador e scripts Ubuntu) | ✅ 5 de 5 |
| 5 | Pré-validação do instalador Ubuntu (`--validate-only`) | ✅ concluída |
| 6 | Estrutura dos scripts PowerShell (chaves e parênteses) | ✅ sem desbalanceamento real |
| 7 | Dashboard simulado: 12 páginas | ✅ todas executadas sem erro |
| 8 | Fluxos ponta a ponta simulados | ✅ ver abaixo |
| 9 | Segurança do código | ✅ ver abaixo |
| 10 | Pacotes e documentação | ✅ ver abaixo |
| 11 | Fontes externas reais | ⚠️ não testado (sem internet no ambiente) |

\* A biblioteca FastAPI não pode ser instalada no ambiente de construção. Os testes de API rodaram com um servidor
de teste local que imita o roteamento, a validação de entrada e os códigos HTTP. Rode `pytest` no seu computador após
instalar para confirmar com a FastAPI real.

## Testes por área

| Área | Testes |
|---|---|
| API (endpoints) | 17 |
| Notícias / monitoramento de marca | 14 |
| Redes sociais, perfis falsos e sites novos | 11 |
| Vazamentos, ransomware, Telegram e vulnerabilidades | 10 |
| Cofre, banco e controle administrativo | 10 |
| Risco e agente de IA | 10 |
| MalwareBazaar | 9 |
| Conectores | 8 |
| Correlação | 8 |
| Configuração e scripts | 6 |
| Takedown e templates | 6 |
| Migração e nome genérico | 6 |
| Normalização de IOCs | 5 (com variações parametrizadas) |

## Fluxos ponta a ponta (dashboard simulado + respostas de teste)

- Hash → Hybrid Analysis + MalwareBazaar → score 100, risco alto, motivos com YARA e fornecedores.
- Cadastro de nome → coleta de notícias (5 notícias, 1 alta) → segunda coleta sem duplicar.
- Redes sociais → perfis e sites suspeitos → marcar como oficial → **abrir takedown** pelo botão.
- Vazamentos → vítima de ransomware (sem endereço .onion), Telegram, vazamento por domínio oficial.
- Vulnerabilidades → CVE explorada (CISA KEV) e EPSS alto no topo da lista.
- Takedown → registrador, hospedagem e e-mails de abuso via RDAP → e-mail gerado pelo template com o alvo desarmado → status enviado.

## Segurança

- Nenhum uso de `eval`, `exec`, `shell=True`, `pickle`, `os.system` ou `verify=False`.
- Nenhuma chave ou senha fixa no código; chaves só no cofre criptografado.
- SQL sempre com parâmetros; os únicos nomes de tabela montados em texto vêm de uma lista fixa (reforçado nesta versão).
- Templates de e-mail aceitam só as variáveis documentadas (tentativas como `{alvo.__class__}` são recusadas).
- Respostas externas limitadas a 5 MB; XML com entidades recusado; links aceitos só em http/https.
- Endereços .onion nunca acessados nem guardados; o CTI não envia e-mails nem formulários sozinho.
- Nenhuma referência ao nome da empresa no projeto.
- Dependências com versões fixas (8 pacotes).

## Correções feitas durante a validação

- Removidos 2 imports sem uso (`admin_api.py`, `vault.py`).
- Proteção extra para os nomes de tabela das listas de canais do Telegram e tecnologias.
- Adicionados 4 testes de API para as funções das versões 1.4 a 1.7.

## Pendências (precisam do seu ambiente)

1. Instalar no Windows (`install_windows.ps1`) e rodar `pytest` com a FastAPI real.
2. Abrir o dashboard no navegador e conferir as 12 páginas.
3. Testar as fontes reais com `CTI_EXTERNAL_LOOKUPS=true`: notícias, redes sociais, ransomware.live, Telegram, Have I Been Pwned, NVD/KEV/EPSS e RDAP.
4. Cadastrar as chaves opcionais (VirusTotal, Hybrid Analysis, MalwareBazaar, YouTube, Brave, GitHub) e usar **Testar chave** em Configurações.
