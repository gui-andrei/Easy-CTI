# nuclei no CTI (v2.3.0)

O [nuclei](https://github.com/projectdiscovery/nuclei) (ProjectDiscovery, licença MIT) valida vulnerabilidades com templates — evidência mais forte que a versão lida em um banner. O CTI o executa **diretamente**, como subprocesso controlado, na etapa final do fluxo **Varrer domínio autorizado** (Integrações › SpiderFoot). O módulo `sfp_tool_nuclei` do SpiderFoot continua disponível como opção, mas não é o caminho padrão.

## Instalação

* **Ubuntu:** `./install_ubuntu.sh --install-projectdiscovery` (ou `scripts/projectdiscovery_ubuntu.sh install`) — baixa a release oficial do GitHub, confere o SHA-256 e instala em `~/.local/bin`. Alternativa: `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`.
* **Windows:** `.\install_windows.ps1 -InstallProjectDiscovery` (ou `scripts\projectdiscovery_windows.ps1 -Action Install`) — instala em `%LOCALAPPDATA%\ProjectDiscovery\bin`. Alternativas: `winget` ou o `.zip` das releases.
* Se o executável não estiver no PATH, defina `CTI_NUCLEI_PATH`. Sem o nuclei, o painel mostra **"nuclei não encontrado"** com estas instruções e o CTI continua funcionando.
* Templates: botão **Atualizar templates do nuclei** (administrador, auditado) — executa `nuclei -update-templates`. Durante as varreduras a atualização automática fica desligada (`-disable-update-check`).

## Padrões

```env
CTI_NUCLEI_ENABLED=true
CTI_NUCLEI_PATH=
CTI_NUCLEI_RATE_LIMIT=50
CTI_NUCLEI_CONCURRENCY=10
CTI_NUCLEI_TIMEOUT_MINUTES=60
CTI_NUCLEI_SEVERITY=medium,high,critical
CTI_NUCLEI_TAGS=kev,cve,exposure,misconfig,tech
```

Linha de comando montada como lista (sem shell): `nuclei -l <alvos> -jsonl -silent -nc -disable-update-check -no-interactsh -omit-raw -rate-limit 50 -concurrency 10 -timeout 10 -retries 1 -severity medium,high,critical -tags kev,cve,exposure,misconfig,tech -exclude-tags dos,intrusive,fuzz,bruteforce,default-login`. A versão é detectada com `nuclei -version` (`-jsonl` no v3; `-json` no v2).

### Tags sempre excluídas e por quê

| Tag | Motivo |
|---|---|
| `dos` | pode indisponibilizar o serviço |
| `intrusive` | altera estado/dados no alvo |
| `fuzz` | grande volume de requisições, alto risco de alertas e efeitos colaterais |
| `bruteforce` | pode bloquear contas e acionar defesas |
| `default-login` | tenta credenciais padrão: pode bloquear contas e configura tentativa de acesso |

Só são liberadas **por varredura**, por um administrador, com aviso explícito na tela e registro na auditoria. `-no-interactsh` evita enviar dados a servidores OAST externos; `-omit-raw` evita guardar requisições/respostas brutas.

## Processamento

* JSONL tolerante: `template-id`, `info.name`, `info.severity`, `info.classification.cve-id`/`cvss-score`/`epss-score`, `matched-at`, `extracted-results`, `timestamp`. Linhas inválidas são contadas e ignoradas. `curl-command`, requisição e resposta não são guardados; segredos em `extracted-results` são **redigidos**.
* Somente resultados dentro do escopo autorizado são registrados.
* Achados com CVE → "**confirmado por nuclei (template X)**"; sem CVE → exposição/configuração. Entram na fila **Corrigir primeiro** (KEV + ransomware → KEV → EPSS → CVSS → serviços expostos), com status novo/persistente/corrigido e objetos STIX (`vulnerability` + `related-to`) no grafo, relatório "nuclei <data>".

## Cuidados legais e operacionais

> **Uso pessoal da ferramenta não dispensa autorização:** ativos de terceiros ou da sua organização exigem autorização formal do responsável pelos ativos antes de qualquer varredura.

* Somente ativos próprios ou da sua organização, com **autorização por escrito** registrada no escopo (responsável, referência, validade).
* Avise antes o SOC/NOC e as equipes de EDR/IDS/WAF para evitar falso incidente; prefira janelas fora do horário (`CTI_ACTIVE_WINDOW`).
* Ambientes em nuvem: confira a política de testes do provedor.
* O CTI nunca corrige, bloqueia ou envia nada automaticamente.

## Validação

Os testes (`tests/test_active.py`) usam **subprocesso simulado**. A execução com o binário real está pendente no ambiente-alvo (ver `RELATORIO_VALIDACAO.md`).
