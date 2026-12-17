# Modelo de segurança

- **Credenciais:** valores aceitos somente em campos do tipo senha; criptografia Fernet; derivação Scrypt; senha-mestra não persistida; sessão administrativa de 15 minutos; limitação de tentativas; allowlist de conectores; auditoria sem valores.
- **Respostas e logs:** endpoints de configuração retornam apenas nome, estado, máscara e data. Erros HTTP de integrações são sanitizados; corpos externos não são repassados no teste de chaves.
- **Rede:** loopback obrigatório, salvo habilitação explícita. Desde a v2.3.0 todas as áreas exigem login; habilitar acesso remoto continua **sem TLS próprio** — use proxy reverso HTTPS e `CTI_AUTH_COOKIE_SECURE=true`.
- **Integrações:** consultas externas são opt-in. URLScan usa pesquisa histórica; Hybrid Analysis usa somente busca por hash; MalwareBazaar usa somente consultas de metadados (`get_info`, `get_recent`, `get_taginfo`, `get_siginfo`, `get_file_type`), com campos em allowlist, textos truncados, links de terceiros aceitos apenas em HTTPS e URLs relacionadas exibidas desarmadas (o download de amostras não é implementado); nenhum arquivo é enviado ou baixado.
- **Agente:** local por padrão. No modo externo, somente evidências sanitizadas são enviadas após configuração explícita; campos de segredo são redigidos.
- **Limitações:** SQLite e sessão administrativa em memória são adequados ao laboratório local, não a implantação multiusuário em produção. Para produção, integrar SSO/RBAC, secret manager corporativo, TLS, proxy reverso e banco gerenciado.

- **Monitoramento de marca (v1.4.0):** opt-in via `CTI_EXTERNAL_LOOKUPS`; somente o termo é enviado às fontes de notícia; respostas limitadas a 5 MB; XML com DTD/entidades é recusado; feeds extras aceitos apenas em HTTPS; links de notícias aceitos apenas em http/https; títulos e resumos sem HTML e truncados; termos limitados a 3–120 caracteres e no máximo 50 monitorados.
- **Redes sociais (v1.5.0):** somente leitura de dados públicos; nada é publicado ou enviado às redes; apenas o nome pesquisado sai da máquina; chaves do YouTube e do Brave ficam no cofre (a do Brave vai só em cabeçalho); respostas limitadas a 5 MB; links aceitos apenas em http/https; domínios suspeitos são exibidos como texto e links devem ser abertos com cuidado.
- **Vazamentos e dark web (v1.6.0):** somente fontes públicas e APIs oficiais; endereços .onion de sites de extorsão são descartados e nunca acessados; fóruns fechados não são acessados; nenhum arquivo é baixado; credenciais encontradas são exibidas apenas como trecho; o token do GitHub fica no cofre e vai só em cabeçalho; resultados de ransomware são tratados como alegações não confirmadas.
- **Takedown (v1.7.0):** o CTI não envia e-mails nem formulários e não interage com os sites denunciados; a verificação usa somente DNS; os contatos vêm do RDAP público; o alvo vai desarmado no e-mail; templates aceitam apenas as variáveis documentadas (sem acesso a atributos).
- **Fontes novas (v1.9.0):** somente consultas de leitura; a chave abuse.ch e o token do Cloudflare ficam no cofre e vão só em cabeçalho; páginas do CTIR/CISC são lidas como texto (sem executar scripts) e só links http/https do próprio site são aceitos; endereços trocados pelo `.env` precisam ser HTTPS; nada é enviado além do indicador ou do país consultado.
- **SpiderFoot (v2.2.0; padrões alterados na v2.3.0 — ver abaixo):** instância externa e opcional. URL aceita somente em `http`/`https`, sem credenciais embutidas, e — salvo `CTI_SPIDERFOOT_ALLOW_REMOTE_URL=true` — apenas para localhost, loopback ou rede privada; redirecionamentos não são seguidos e respostas acima de 25 MB são recusadas. Usuário e senha da interface do SpiderFoot ficam no cofre (`SPIDERFOOT_CREDENTIALS`), enviados apenas como autenticação HTTP (digest por padrão) e nunca retornados pela API. Perfil **passivo** por padrão (allowlist explícita de módulos que não tocam o alvo); o perfil **ativo** exige `CTI_SPIDERFOOT_ALLOW_ACTIVE=true`, alvo no escopo autorizado e confirmação de administrador na requisição, e é recusado com HTTP 403 antes de qualquer contato com o SpiderFoot. Alterar o escopo autorizado exige sessão administrativa. Achados são sinais: uma única fonte nunca gera “confirmado”; IOCs importados entram como `médio` (suspeito) ou `alto` (≥ 2 fontes) e devem ser validados antes de bloqueios. Os scripts auxiliares instalam o SpiderFoot em pasta/venv próprios e só aceitam `127.0.0.1`/`localhost`; os instaladores do CTI não o exigem. O SpiderFoot 4.0 é de 2022: trate-o como componente de terceiros, isolado e atualizado à parte. Detalhes em `docs/SPIDERFOOT.md`.


## v2.3.0 — modelo de autenticação

- **Login obrigatório** (`CTI_AUTH_ENABLED=true`): `/dashboard` sem sessão redireciona para `/login`; `/api/*` responde **401** JSON (`code: auth_required`). Rotas públicas: `/health`, `/login`, `/`, `/api/auth/login`, `/api/auth/bootstrap-status` e `/api/auth/bootstrap` (este só enquanto não houver usuários). Desligar o login só é aceito com `CTI_HOST` em loopback (desenvolvimento) e o painel mostra aviso grande.
- **Senhas:** `hashlib.scrypt` (n=2¹⁴, r=8, p=1, sal aleatório de 16 bytes por usuário, comparação em tempo constante), mínimo de 12 caracteres; nenhuma dependência nova.
- **Primeiro acesso:** sem usuários, a tela oferece **Criar administrador** (uma única vez; depois a rota responde 409) ou `python -m cti user-add <usuario> --admin`. Na v2.4.1 isso virou obrigatório e guiado — ver a seção abaixo.
- **Sessão:** token aleatório de 256 bits em cookie `cti_session` **HttpOnly, SameSite=Strict** (`Secure` com `CTI_AUTH_COOKIE_SECURE=true`); no banco fica só o **SHA-256** do token. Expiração por inatividade (30 min) e absoluta (8 h), configuráveis; **Sair** invalida a sessão no servidor; troca/redefinição de senha e desativação revogam as sessões do usuário.
- **CSRF:** token por sessão enviado no cabeçalho `X-CSRF-Token` (obtido em `/api/auth/me`), exigido em POST/PUT/PATCH/DELETE; o helper de `fetch` do dashboard e o Streamlit o enviam automaticamente.
- **Tentativas:** 5 falhas por usuário+IP → bloqueio de 15 min; mensagem genérica "Usuário ou senha inválidos"; auditoria de sucesso, falha, bloqueio, saída e gestão de usuários (sem senhas).
- **Papéis:** `admin` (Configurações, cofre, usuários, escopo e varreduras ativas, importações em massa) e `analista` (consulta e análise). O último administrador ativo não pode ser desativado.
- **Cofre × login:** a senha do **cofre** continua separada da senha do usuário. O login controla *quem* usa o CTI; o cofre protege as *chaves de API* com criptografia e exige a senha-mestra numa sessão administrativa curta (15 min). Operações sensíveis (credenciais, escopo, varredura ativa) exigem **papel admin e cofre liberado**. Decisão documentada: manter separados evita que o comprometimento de uma conta de usuário revele as chaves.
- **Limitações:** sessões e usuários em SQLite local; sem SSO/MFA nesta versão.

## v2.4.2 — limpar pesquisas

- **Marca EASY CTI:** só nomes exibidos mudaram. As únicas rotas públicas novas são `GET /favicon.ico` e `GET /favicon.svg` (arquivos estáticos de `docs/brand/`, sem dados). O logotipo é SVG embutido, sem recursos externos (a CSP da tela de login continua `default-src 'none'`; o favicon é um URI `data:` permitido por `img-src 'self' data:`).
- **Só administrador:** `GET /api/cleanup/preview` e `POST /api/cleanup/run` (prefixo `/api/cleanup/` entre as rotas de administrador) — analista recebe **403**; sem sessão **401**; o POST exige o token **CSRF** como qualquer escrita. O cartão e o atalho do Histórico ficam ocultos para analistas.
- **Confirmação explícita:** o POST só apaga com `confirm` exatamente igual a `APAGAR` (senão **400**, auditado como `refused`). No painel, o botão de confirmação só habilita com a palavra digitada; no terminal, `python -m cti cleanup` pede "Digite APAGAR" (exceto com `--sim`).
- **O que nunca é apagado:** usuários, sessões, auditoria, cofre e chaves, configurações, nomes monitorados, feeds, perfis oficiais, canais, tecnologias, alvos e escopo autorizado, modelos de takedown, regras YARA, coleções e tokens TAXII e regras de inferência — lista fixa no código (`cti/cleanup.py`, conferida nos testes).
- **Backup antes:** cópia consistente pela API de backup do SQLite em `data/backups/` (permissão 600 quando o sistema permite; pasta fora do ZIP), rotação das `CTI_CLEANUP_KEEP_BACKUPS` mais recentes (padrão 5). Os backups contêm os mesmos dados sensíveis do banco (segredos do cofre continuam cifrados): proteja a pasta como o `data/`.
- **Transação única** `BEGIN IMMEDIATE` (tudo ou nada) e `VACUUM` em seguida, para o espaço dos registros apagados não ficar no arquivo.
- **Concorrência:** recusa com **409** enquanto houver varredura ativa/TLS, importação de feed, motor de inferência ou migração em andamento (estado em memória + execuções recentes marcadas no banco) e se outra escrita segurar o banco.
- **Auditoria** em `auth_audit` (evento `limpeza_pesquisas`): usuário, IP, data, categorias e contagens, backup usado; nunca o conteúdo apagado.
- **Elasticsearch/OpenSearch:** `_delete_by_query` limitado ao campo `table` da tabela apagada (e às evidências brutas derivadas) e a documentos sincronizados até o momento da limpeza; entradas pendentes do outbox dessas tabelas são descartadas só depois do sucesso no cluster. O papel do CTI precisa do privilégio `delete` nos índices `cti-*` (já documentado em `docs/ELASTICSEARCH.md`).

## v2.4.1 — primeiro acesso no próprio dashboard

- **Sem usuários, nada além do assistente:** `/`, `/dashboard`, `/docs` e demais páginas redirecionam para `/login`, que abre direto em **"Primeiro acesso — crie o administrador"** (marcação `data-setup` feita pelo servidor; não há formulário de login nem caminho para o painel). Toda rota `/api/*` não pública responde **401** com `code: "setup_required"` (com usuários: `auth_required`, como antes).
- **Criação do 1º administrador** (`POST /api/auth/bootstrap`): só enquanto `auth_users` estiver vazia, dentro de uma transação `BEGIN IMMEDIATE` (duas abas ao mesmo tempo → uma cria, a outra recebe **409**); mesma validação e hash **scrypt** do `user-add`; **limite por IP** (padrão 10 tentativas em 15 min, `CTI_BOOTSTRAP_MAX_ATTEMPTS`; depois **429** com `Retry-After`); auditoria `bootstrap` com `success` ("primeiro administrador criado via painel (assistente de primeiro acesso)"), `invalid` (motivo da política, nunca a senha), `refused` (já existe usuário) e `locked`.
- **Login automático:** a própria resposta do bootstrap abre a sessão (cookie `cti_session` HttpOnly/SameSite=Strict, token só como SHA-256 no banco) e devolve o token CSRF — o mesmo fluxo do login; os campos de senha são limpos logo depois.
- **Cofre (etapa 2, opcional):** usa a rota existente `POST /api/admin/vault/initialize` (papel admin + CSRF + limite de tentativas). A v2.4.1 **recusa no servidor** (400) uma senha do cofre igual à senha de login do usuário da sessão; no cliente, a comparação usa a senha digitada na etapa 1 só em memória, apagada ao concluir ou pular. Pular deixa o cofre não inicializado e o painel recomenda inicializá-lo uma única vez (aviso guardado em `sessionStorage` e consumido).
- **Scripts e instaladores não pedem senha:** só consultam `python -m cti user-status --json` (contagens, sem nomes nem segredos) e mostram o endereço do primeiro acesso; nada de senha em argumentos, variáveis de ambiente ou logs. A alternativa `user-add <usuario> --admin` lê a senha sem eco (`getpass`) ou de `--password-stdin`.
- **Exposição antes do primeiro acesso:** enquanto não houver administrador, quem alcançar a porta pode criá-lo. Por isso o padrão continua só em loopback (`127.0.0.1`); com `CTI_ALLOW_REMOTE=true`, conclua o primeiro acesso antes de abrir a porta para a rede.

## v2.3.0 — base de conhecimento e ransomware.live

- O grafo só registra ligações com evidência explícita da fonte ou do conjunto MITRE ATT&CK; cada objeto e relação tem relatório de origem, confiança e marcação TLP (padrão **TLP:AMBER**). Exportações STIX levam as marcações.
- ransomware.live: v2 gratuita por padrão (uso pessoal; nota neutra com os limites) e API PRO quando a chave está no cofre (`X-API-KEY`, nunca retornada; termos da PRO valem para uso em nome de empresas); limites locais e respeito a `Retry-After`; endereços `.onion` descartados; vítimas sempre **não verificado**.

## v2.3.0 — varredura ativa autorizada (SpiderFoot ativo, ProjectDiscovery, nuclei)

- **Padrões:** `CTI_SPIDERFOOT_ENABLED=true` e `CTI_SPIDERFOOT_ALLOW_ACTIVE=true` (decisão do usuário). A chave geral **não** dispensa as travas por varredura: alvo no escopo com **autorização válida** (responsável, referência, validade — vencida bloqueia), papel **admin** + cofre, confirmação explícita + **nome do alvo digitado**, janela de horário opcional. Toda tentativa (permitida ou bloqueada), alteração de escopo, atualização de templates e teste de ferramenta é **auditada** (quem, quando, alvo, referência, módulos). Desligar: `CTI_SPIDERFOOT_ALLOW_ACTIVE=false`.
- **Escopo:** domínios, IPs e CIDRs; faixas maiores que /22 exigem dupla confirmação e maiores que /16 são recusadas; hosts descobertos fora do escopo são apenas listados, nunca varridos; a trava é reaplicada em cada etapa.
- **Subprocessos:** subfinder, dnsx, naabu, httpx e nuclei rodam com lista de argumentos (sem shell), ambiente mínimo, usuário sem privilégios, tempo limite e cancelamento; caminhos via PATH ou `CTI_<FERRAMENTA>_PATH`; atualização automática desligada durante as varreduras.
- **nuclei:** tags `dos,intrusive,fuzz,bruteforce,default-login` sempre excluídas (liberação só por varredura, por admin, com aviso e auditoria); `-no-interactsh`, `-omit-raw`; `curl-command`, requisições e respostas não são guardados; segredos em `extracted-results` são redigidos.
- **Resultados:** CVEs por banner são "candidata — validar no ativo"; confirmação só por nuclei. Inclusão no score da postura desligada por padrão. O CTI **nunca** corrige, bloqueia ou envia nada sozinho; o plano de correção é exportado para a equipe responsável.
- **Operação:** use somente em ativos próprios ou da sua organização, com autorização escrita; avise SOC/NOC/EDR/IDS/WAF; respeite políticas de provedores de nuvem. Detalhes em `docs/SPIDERFOOT.md`, `docs/NUCLEI.md` e `docs/PROJECTDISCOVERY.md`.

## v2.3.0 — takedown Meta

- O template "Facebook / Meta — Denúncia de marca (trademark)" gera texto para **colar** no formulário oficial da Meta; `{alvo_url}` vai **sem desarme** (só http/https) porque não é enviado por e-mail, enquanto `{alvo}` continua desarmado. O CTI não envia nada: oferece "Copiar texto" e o link da central de propriedade intelectual da Meta.

## v2.3.0 — Shodan API

- Somente consultas passivas a dados indexados; `/shodan/scan` (varredura ativa feita pelo Shodan) bloqueado no código.
- Chave `SHODAN_API_KEY` no cofre, enviada só como parâmetro `key`; redigida de mensagens de erro, auditoria e respostas.
- Descoberta de subdomínios e alertas do Shodan Monitor limitados ao escopo autorizado (alertas: administrador); limite diário local de créditos.
- CVEs do Shodan nunca são tratadas como confirmadas (“indexada — validar no ativo”).

## v2.3.0 — regras YARA

- Geração apenas a partir de evidências existentes (IOCs, grafo, MalwareBazaar, ransomware.live PRO); regras de terceiros mostradas sem modificação e com atribuição.
- Validação por yara-python, `yarac`/`yara` (subprocesso sem shell, arquivo temporário removido; com `yara`, a regra é aplicada ao próprio arquivo da regra) ou verificador básico. **Nenhuma regra é executada contra arquivos do usuário.**
- Excluir uma regra da biblioteca exige ser o autor ou administrador.

## v2.4.0 — banco de dados (Elasticsearch/OpenSearch)

- **Separação:** usuários, sessões, cofre, configurações e auditoria ficam sempre no SQLite local (consistência imediata); só dados de inteligência vão ao cluster. Espelho da auditoria opcional (`CTI_ES_AUDIT_MIRROR=true`) num índice **somente-inclusão** (`create`, papel com `create_doc`).
- **TLS** ligado por padrão; `CTI_ES_VERIFY_TLS=false` exige opção explícita e gera aviso permanente no painel/status/CLI; `http://` só com `CTI_ES_ALLOW_HTTP=true` **e** loopback.
- **Credenciais só no cofre** (`ELASTICSEARCH_API_KEY` preferida, ou `ELASTICSEARCH_CREDENTIALS`); URL com usuário/senha é recusada; cabeçalhos `Authorization`, `usuário:senha@`, valores do cofre e suas formas base64 são redigidos em logs, erros e respostas.
- **Sem SSRF:** a URL do cluster vem só do `.env`; nenhuma rota aceita URL. Aceitos loopback, RFC 1918, CGNAT, link-local e ULA (infraestrutura local do CTI); endereço público só com `CTI_ES_ALLOW_REMOTE_URL=true`.
- **Menor privilégio:** chave de uso diário com `monitor` + `read/write/view_index_metadata/maintenance` em `cti-*` (e `create_doc` em `cti-audit-*`); chave temporária de inicialização com `manage_ilm`/`manage_index_templates`/`manage` em `cti-*`. Nunca o superusuário `elastic`. Ver `docs/ELASTICSEARCH.md` e `deploy/elasticsearch/criar_chave_cti.sh`.
- **Sem criação dinâmica:** o CTI só grava depois do `storage-init` (mapeamento explícito, `dynamic: false`); o Docker de laboratório recusa `auto_create_index` para `cti-*` e publica as portas só em 127.0.0.1. A pasta `deploy/elasticsearch/certs/` (chave da CA) nunca entra no pacote.
- **Migração** somente leitura no SQLite (nunca apaga), ações administrativas no painel e auditadas.

## v2.4.0 — Shodan Exploits e Honeyscore

- Somente **metadados** de exploits públicos (fonte, data, descrição curta, link); o campo de código da resposta é descartado no parser — nada de código de exploit é baixado, guardado, indexado ou exibido.
- Mesma chave `SHODAN_API_KEY` (só como parâmetro `key`, redigida), mesmo limite diário local de créditos, cache com TTL.
- Honeyscore é estimativa: "possível honeypot" nunca é confirmação nem sinal de malícia e não altera o risco.

## v2.4.0 (etapa 3) — feeds, servidor TAXII, CrowdStrike Falcon e Wazuh

* **Saída controlada (anti-SSRF, `cti/egress.py`)** para todos os feeds e integrações: somente HTTPS; URL fixa por feed/integração, validada ao salvar e a cada chamada; sem credenciais na URL; destinos internos recusados (loopback, RFC 1918, CGNAT 100.64/10, link-local inclusive `169.254.169.254`, multicast, reservados, ULA/link-local IPv6), também quando o **nome resolve** para eles; exceção apenas para hosts/faixas em `CTI_EGRESS_INTERNAL_ALLOWLIST` no `.env` (alterável só por quem administra o servidor, nunca pelo painel); redirecionamentos não seguidos; limites de tamanho (`CTI_FEED_MAX_BYTES`) e tempo (`CTI_FEED_TIMEOUT_SECONDS`); raízes TAXII só na mesma origem. Conteúdo recebido é não confiável: `x_cti_*` descartado, textos aparados, tipos fora do modelo ignorados, XML com DTD/entidades recusado.
* **Credenciais só no cofre:** `FEED_CREDENTIAL_1…6`, `FALCON_CLIENT_CREDENTIALS`, `WAZUH_API_CREDENTIALS`, `WAZUH_INDEXER_CREDENTIALS`. Tokens OAuth2/JWT ficam só em memória. Mensagens de erro e auditoria passam por redação (segredos, `Authorization`, `Bearer`, `client_secret`, `senha`…).
* **Tokens do servidor TAXII:** dedicados (não são a sessão do painel), criados pelo administrador, aleatórios de 256 bits (`ctitx_…`), **guardados só como SHA-256**, exibidos uma única vez, com validade (1–365 dias), revogação imediata, **escopo por coleção** e limite de 120 requisições/min por token. Servidor **desligado por padrão** e somente leitura (nenhuma rota de escrita).
* **Regras de compartilhamento por TLP:** TLP:CLEAR/GREEN por padrão; TLP:AMBER/AMBER+STRICT só com habilitação explícita do administrador **na coleção**; **TLP:RED nunca**. Também ficam fora: IOCs vencidos, observáveis sem score de ameaça (ativos do próprio inventário), relações inferidas (salvo opção), relações com pontas não compartilháveis e hosts/descrições dos avistamentos.
* **Fila de aprovação (Falcon/Wazuh):** nada é enviado, bloqueado, removido ou reiniciado automaticamente. Analista **propõe**; administrador **aprova/rejeita por IOC**; `prevent` no Falcon só para hashes e com confirmação explícita adicional; **dry-run** mostra as requisições exatas sem credenciais; envio só de itens aprovados, com confirmação; IOCs vencidos geram **propostas** de remoção (sem exclusão silenciosa); reinício do manager do Wazuh só manual ou pelo botão com `REINICIAR` digitado. Toda decisão vai para a auditoria.
* **Leitura somente leitura** dos alertas (Falcon Alerts e indexador do Wazuh `wazuh-alerts-*`), sempre com janela de tempo limitada; usuário do indexador deve ter só leitura.
* Nada disso foi validado contra serviços reais: contratos **simulados** (`tests/fake_ext.py`); validar com as versões instaladas.

## v2.4.0 (etapa 4) — tlsx, uncover, asnmap, vulnx e notify

* **Subprocesso controlado** (mesmo padrão de `cti/pdtools.py`): lista de argumentos, `shell=False`, ambiente mínimo (PATH/HOME/temporários do sistema), tempo limite, saída limitada a 50 MB, diretório `data/active`; valores do usuário só entram como argumentos validados (alvo do escopo, CVE `CVE-AAAA-NNNN`, portas numéricas, consulta do asnmap com caracteres permitidos).
* **Segredos nunca na linha de comando:** `PDCP_API_KEY` vai só no ambiente do processo (asnmap/vulnx); chaves do uncover e webhooks/senha SMTP do notify vão num `provider-config.yaml` em pasta temporária 0700 com arquivo 0600, **apagados ao terminar, mesmo em erro** (no Windows, a ACL da pasta `data` restringe o acesso ao usuário). Erros das ferramentas passam por redação antes de ir para a tela/auditoria.
* **tlsx é ativo:** exige as mesmas travas do perfil ativo (escopo com autorização válida, administrador + sessão do cofre, confirmação, nome do alvo digitado, janela) e confere cada host contra o escopo; respostas fora do escopo são descartadas.
* **uncover e asnmap são passivos, mas limitados ao escopo:** o uncover só consulta itens do escopo com autorização válida (ou ASN com faixas já autorizadas) e descarta resultados fora dele; resultados são sempre "visto por <motor>", nunca confirmados. O **asnmap só sugere**: nenhuma faixa entra no escopo sem o administrador registrar a autorização (responsável, referência, validade; dupla confirmação para faixas grandes).
* **vulnx:** somente metadados (KEV, EPSS, CVSS, PoC — fonte e link —, template nuclei); o CTI nunca baixa código de exploit; respeita `CTI_EXTERNAL_LOOKUPS`.
* **notify desligado por padrão:** chave geral, eventos e canais desligados até o administrador ligá-los; webhooks validados pela política de saída (HTTPS, sem credenciais na URL, sem IP interno literal); mensagens só com título/ativo/severidade — **sem segredos e sem evidência bruta**, URLs sem query string, redação aplicada, itens **TLP:RED nunca detalhados**; limite por hora e deduplicação por item; **Enviar teste** e todos os envios na auditoria. Nada mais é notificado, bloqueado, enviado ou reiniciado automaticamente.
* Contratos exercitados só com **subprocesso simulado** (`tests/fake_pd4.py`): validar opções/campos com as versões instaladas.
