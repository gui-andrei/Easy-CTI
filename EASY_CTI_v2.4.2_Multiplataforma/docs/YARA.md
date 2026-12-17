# Regras YARA no CTI (v2.3.0)

O botão **🧬 Gerar regra YARA** cria regras a partir do que o CTI já sabe — nunca inventa conteúdo — e abre um editor para revisar, validar, copiar, baixar ou salvar na biblioteca.

> Regra gerada automaticamente — revisar e testar antes de usar em produção; regras por hash/strings de rede detectam apenas o artefato exato/strings literais.

## Onde aparece

| Local | Origem da regra |
|---|---|
| 🔎 Análise de IOC → resultado | o IOC investigado (hash, domínio, URL, IP) |
| 🕸️ Grafo de conhecimento → painel do objeto | observável, malware, grupo (intrusion set), ator, ferramenta, campanha ou relatório — combina os observáveis ligados no grafo |
| 🕸️ Grafo → **🧬 YARA da visão** | todos os observáveis da visão atual |
| 🕵️ Vazamentos e dark web → 🏴 Grupos de ransomware | observáveis do grupo no grafo + regras de referência do ransomware.live PRO |
| 🔎 Análise de IOC → aba **🧬 Regras YARA** | geração em lote (lista de IOCs e/ou grupo) e biblioteca |

## Como cada tipo vira regra

| IOC | Regra |
|---|---|
| MD5 / SHA-1 / SHA-256 | `import "hash"` + `hash.sha256(0, filesize) == "<hash em minúsculas>"` (ou md5/sha1); com `filesize == N` quando o tamanho é conhecido pelo MalwareBazaar/Hybrid Analysis (opção “incluir filesize”) |
| Domínio, IP, e-mail | string literal `$d1 = "valor" ascii wide nocase` (o valor é *refanged*: `exemplo[.]com` vira `exemplo.com`) |
| URL | URL completa + host + caminho (quando têm 6+ caracteres) |
| Família / grupo / relatório | uma regra com todas as condições de hash **ou** `any of them` para as strings dos observáveis ligados (1 salto; para grupos/atores, também os do malware que usam) |

* Aspas, barras invertidas, quebras de linha e caracteres não ASCII são escapados (`\"`, `\\`, `\n`, `\xNN`).
* **IOCs genéricos são ignorados com aviso**: domínios comuns (google.com, microsoft.com, amazonaws.com…), IPs privados/loopback/link-local/CGNAT, strings com menos de 6 caracteres, CVEs.
* Opções: incluir filesize, `nocase`, `wide`, **regra única** ou **uma regra por IOC**.
* Metadados em toda regra: `author` (usuário logado), `date`, `description`, `reference` (relatórios de origem no grafo), `tlp`, `confidence`, `ioc_type`, `cti_version`. Nome saneado (`[A-Za-z0-9_]`, prefixo `CTI_`, até 128 caracteres).

## Referências (nunca mescladas na regra gerada)

* **MalwareBazaar**: nomes das regras YARA que casaram com a amostra (nome, autor, descrição e link da amostra). O conteúdo dessas regras não é público na API — o CTI não o inventa.
* **ransomware.live PRO** (`/yara/{grupo}`): regras publicadas para o grupo, exibidas **sem modificação** como “regras de referência de terceiros”, com atribuição e nota de licença. Exige a chave PRO no cofre; sem ela, aparece um aviso e a geração continua.

## Validação

1. **yara-python** instalado → `yara.compile(source=…)`;
2. senão, **`yarac`** (ou `yara`) no PATH → compilação por subprocesso **sem shell**, em arquivo temporário sob `data/yara_tmp` (removido em seguida); com o binário `yara`, a regra é aplicada ao **próprio arquivo da regra**, nunca a dados do usuário;
3. senão, **verificador básico** próprio → status “validação básica (YARA não instalado)”: chaves/parênteses balanceados, seções `meta → strings → condition`, identificadores de strings declarados e usados, modificadores conhecidos, módulos importados (`hash`, `pe`, …), nomes duplicados.

O CTI **nunca executa regras contra arquivos do usuário** automaticamente.

## Biblioteca

* Salvar exige validação sem erros. A regra é guardada em SQLite (`yara_rules`) e ligada ao grafo como **indicator** STIX (`pattern_type: yara`) com relatório “Regra YARA <nome> (CTI)”, relações `based-on` → observáveis e `indicates` → malware/grupo de origem.
* Filtros por texto e origem, **Ver/editar**, baixar `.yar`, excluir (autor ou administrador) e **Exportar tudo (.yar)** em um único arquivo.

## API

| Método e rota | Função | Códigos |
|---|---|---|
| `POST /api/yara/generate` | `{iocs[], object_id?, group?, description?, options{filesize,nocase,wide,single}}` | 200; 404 objeto inexistente; 422 nada utilizável |
| `POST /api/yara/validate` | `{rule}` → `{ok, engine, status, errors, warnings}` | 200; 422 vazia/grande demais |
| `GET /api/yara/rules` | biblioteca (`q`, `source_kind`) | 200 |
| `GET /api/yara/rules/export` | biblioteca em um `.yar` | 200; 404 vazia |
| `POST /api/yara/rules` | salvar (valida antes) | 200; 422 regra com erros |
| `GET /api/yara/rules/{id}` / `DELETE /api/yara/rules/{id}` | ler / excluir | 200; 403 não é autor nem admin; 404 |

## Validação deste pacote

Os testes (`tests/test_yara.py`) cobrem geração por tipo, escape, filtro de genéricos, agregação por família no grafo, metadados, nomes, verificador básico, yara-python e `yarac` **simulados**, biblioteca e API. O YARA real não estava instalado no ambiente de construção: valide no ambiente-alvo com `pip install yara-python` ou o binário oficial.
