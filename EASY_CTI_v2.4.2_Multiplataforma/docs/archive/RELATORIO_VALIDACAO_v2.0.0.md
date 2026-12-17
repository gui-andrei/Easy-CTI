# Relatório de validação — CTI v2.0.0

## v2.0.0 — postura externa e dashboard HTML completo

- External Security Posture mantido com pontuação própria de 0 a 100, nota A–F, inventário passivo, DNS, TLS, CVEs/portas indexadas e histórico.
- Dependência de plataforma comercial de rating removida do módulo, API, CLI, cofre, dashboard, testes e documentação.
- Dashboard HTML autônomo completo com 14 áreas navegáveis e inventário pesquisável das demais integrações do CTI.
- 159 testes automatizados aprovados; módulos Python compilados; os dois arquivos HTML analisados pelo parser padrão do Python.
- Verificação textual sem referências residuais à integração removida.

Data: 8 de dezembro de 2026.

# Relatório de validação — CTI v1.9.0

## v1.9.0 — 13 fontes novas

- Conectores ThreatFox, URLhaus, Feodo Tracker, DShield, CVE.org e cve.now; Cert Spotter no monitoramento de marca; nova página de alertas oficiais e contexto de internet.
- 12 testes novos (conectores, cache do Feodo, score de risco, leitura de RSS/HTML/JSON Feed, filtro de links, cruzamento com tecnologias, troca de URL pelo .env, IODA/Cloudflare, Cert Spotter, endpoints da API).
- 152 testes aprovados; dashboard simulado com as 12 páginas; página de alertas exibiu alertas e quedas de internet.
- Não testado contra as APIs reais (o ambiente de construção não tem internet). Os formatos do cve.now, IODA, Cloudflare Radar e Cert Spotter e o endereço RSS do CERT.br seguem a documentação pública e podem precisar de ajuste.

## v1.8.1 — nova tela de análise de hash

- Layout da análise de hash refeito conforme a prévia aprovada; contexto da família carregado automaticamente.
- 140 testes aprovados; dashboard simulado com as 11 páginas; primeira exibição de um hash carregou a família AgentTesla sem clique.

# Relatório de validação — CTI v1.8.0

## v1.8.0 — MalwareBazaar dentro da Análise de IOC

- Página do MalwareBazaar incorporada como aba da Análise de IOC; contexto da família exibido na análise de hash.
- 140 testes aprovados; dashboard simulado com as 11 páginas; hash analisado → família AgentTesla → amostras relacionadas exibidas.

# Relatório de validação — CTI v1.7.0

## v1.7.0 — takedown e templates de e-mail

- Novo módulo de takedown: casos, contatos de abuso via RDAP, canais de denúncia, templates de e-mail editáveis com variáveis validadas, dados do remetente, status, histórico e verificação de DNS.
- 6 testes novos: templates padrão e validação de variáveis (inclusive tentativa de acesso a atributos), dados do remetente, contatos RDAP e e-mail gerado com alvo desarmado, reaproveitamento de caso aberto e fluxo de status, verificação de domínio, comportamento com consultas externas desativadas.
- 123 testes executados e aprovados; os 13 de `test_api.py` exigem FastAPI.
- Dashboard simulado: 12 páginas executadas; casos abertos pela página e pelo botão das redes sociais; e-mail gerado com registrador e e-mails de abuso.
- Não testado contra o RDAP real (o ambiente de construção não tem internet).

## v1.6.0 — vazamentos, dark web, Telegram e vulnerabilidades das tecnologias

- Novo módulo com ransomware.live, canais públicos do Telegram, Pastebin (opt-in PRO), GitHub (token), Have I Been Pwned e vulnerabilidades (NVD, CISA KEV, EPSS).
- 10 testes novos: vítima de ransomware sem endereço .onion, leitura de canais do Telegram, Pastebin opt-in e detecção de credenciais, token do GitHub só em cabeçalho, vazamentos por domínio oficial, linha de base e novos, falha isolada, CVEs com KEV/EPSS e CVE antiga recém-adicionada ao KEV, validação das listas.
- 117 testes executados e aprovados; os 13 de `test_api.py` exigem FastAPI.
- Dashboard simulado: as 11 páginas executadas; varredura com 3 sinais (2 de risco alto) e CVEs priorizadas por KEV e EPSS.
- Não testado contra as fontes reais (o ambiente de construção não tem internet).

## v1.5.0 — redes sociais, perfis e páginas novas, sites novos

- Novo módulo de redes sociais: Bluesky, Mastodon, Reddit, GitHub, YouTube (chave), Instagram/Facebook/TikTok/LinkedIn/X via Brave Search (chave) e certificados TLS (crt.sh) para sites novos.
- 11 testes novos: imitação x oficial, criado recentemente, linha de base e marcação de novos, palavras de phishing em domínios, janela de datas dos certificados, classificação de publicações, chave enviada só em cabeçalho, falha isolada por fonte, perfis oficiais atualizando o histórico, coleta agendada incluindo redes.
- 107 testes executados e aprovados; os 13 de `test_api.py` exigem FastAPI.
- Dashboard simulado: aba de redes executada; 5 perfis, 3 sites e 1 publicação encontrados com respostas simuladas; fontes sem chave indicadas como pendentes.
- Não testado contra as redes reais (o ambiente de construção não tem internet).

## v1.4.1 — cadastro de nomes e feeds pelo dashboard

- Cadastro rápido de nome com coleta imediata, coleta por nome, coleta de todos, remoção e cadastro/teste/remoção de feeds RSS/Atom no dashboard.
- 2 testes novos (feeds pelo dashboard e teste de feed); 96 testes executados e aprovados; os de `test_api.py` exigem FastAPI.
- Dashboard simulado: nome adicionado e coletado na hora (5 notícias), feed cadastrado e incluído na coleta, URL inválida recusada com HTTP 422.

Data: 7 de dezembro de 2026.

## v1.4.0 — monitoramento de marca em feeds de notícia

- Novo módulo de notícias (Google Notícias, Bing Notícias, GDELT e feeds extras), página no dashboard, termos monitorados, histórico e comandos `news` e `news-watch`.
- 12 testes novos: coleta com respostas simuladas, deduplicação entre fontes, janela de dias, filtro por menção, classificação de risco, links só http/https, marcação de novas notícias, histórico, falha isolada por fonte, feeds extras só HTTPS, recusa de XML com DTD/entidades, limite de 5 MB.
- Dashboard simulado: as 10 páginas executadas; busca → 5 notícias (1 alto, 1 médio), 2ª coleta → 0 novas.
- 94 testes executados e aprovados; os 13 de `test_api.py` exigem FastAPI.
- Chamada real às fontes tentada: o ambiente de construção não tem acesso à internet (falha de conexão tratada sem derrubar a coleta). Conferir no ambiente-alvo.

Data: 6 de dezembro de 2026.

## v1.3.0 — informações do MalwareBazaar

- Página MalwareBazaar (recentes e busca por família, tag ou tipo) e detalhes completos do get_info na análise de hash.
- 12 testes novos: campos ricos e sanitização (sem senha de arquivo, links só HTTPS, textos truncados), feeds recente e busca, validação de entrada, status de erro, motivos do score.
- Dashboard simulado: as 9 páginas executadas; busca recente → investigação do hash → score 100 com motivos de YARA e fornecedores; 7 seções de detalhe exibidas.
- 82 testes executados e aprovados; os 13 de `test_api.py` exigem FastAPI e devem rodar no ambiente-alvo.
- Não testado com a API real do MalwareBazaar (depende da sua chave).

## v1.2.0 — hashes no Hybrid Analysis e no MalwareBazaar

- Novo conector MalwareBazaar (abuse.ch), somente `get_info` (metadados), com cofre, teste de chave e status no painel.
- Hybrid Analysis incluído no cálculo de risco; alternativa automática para POST quando a API responde 405.
- Amostra conhecida no MalwareBazaar soma 70 pontos (risco alto); veredito malicioso no Hybrid Analysis soma 40.
- Painel "Inteligência de arquivo" na análise de hashes.
- Fluxo completo testado com respostas simuladas: hash → Hybrid Analysis + MalwareBazaar → score 100, risco alto, links corretos.

## O que mudou na v1.1.0 em relação à v1.0.0

- Remoção do nome da empresa em todo o projeto: pacote Python renomeado para `cti`, títulos, CLI, API, scripts, documentação e banco (`data/cti.db`).
- Dashboard redesenhado: tema escuro, navegação lateral, visão executiva com KPIs e gráficos, análise de até 20 IOCs com cartões por fonte, correlação com IOCs do histórico, agente em formato de chat, CISA KEV, MITRE ATT&CK, histórico com detalhes e configurações do cofre.
- API: novos endpoints `GET /api/stats` e `GET /api/sources` (somente estados, nunca valores de chaves); a correlação por upload ignora linhas que não são IOCs válidos e informa quais foram ignoradas.
- Instalador Windows: correção da função `Find-Python` (a versão do Python não é mais misturada ao caminho do executável) e suporte ao launcher `py`.
- Compatibilidade: cofres criados na v1.0.0 continuam abrindo com a mesma senha; o banco antigo é renomeado automaticamente para `data/cti.db`; os instaladores ajustam o `CTI_DB_PATH` do `.env`.

## Testes executados no ambiente de construção

- 70 testes automatizados aprovados (9 novos na v1.2.0, cobrindo MalwareBazaar, Hybrid Analysis e risco): normalização, correlação, banco, cofre (incluindo abertura de cofre legado), risco, agente, conectores simulados, scripts, migração do banco, agregações do painel e verificação de que o nome anterior não aparece no projeto.
- Endpoints novos (`/health`, `/api/stats`, `/api/sources`, análise e correlação por upload) exercitados chamando as funções da API diretamente.
- Todas as 8 páginas do dashboard executadas com interface simulada e API real em memória, incluindo análise, correlação, chat do agente e cadastro/teste/remoção de chave no cofre.
- Sintaxe do instalador Ubuntu validada (`bash -n`).

## Não executado no ambiente de construção

- Os testes de `tests/test_api.py` (11 testes) exigem FastAPI/httpx, indisponíveis neste ambiente. Execute-os no seu ambiente: `.venv\Scripts\python -m pip install -r requirements-dev.txt` e `.venv\Scripts\python -m pytest`.
- Renderização visual real do Streamlit (navegador), execução dos scripts PowerShell no Windows e instalação real no Ubuntu.
- Consultas reais ao MalwareBazaar e ao Hybrid Analysis com as suas chaves (testadas apenas com respostas simuladas).
- Consultas autenticadas às fontes externas (dependem das suas chaves e de `CTI_EXTERNAL_LOOKUPS=true`).

## Limites de segurança

Entrega para laboratório local. Não exponha as portas 8000/8501; para produção, use SSO/RBAC, proxy reverso com TLS, secret manager corporativo e banco gerenciado.
