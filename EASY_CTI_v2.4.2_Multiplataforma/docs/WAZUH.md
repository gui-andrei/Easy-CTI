# Wazuh (v2.4.0, etapa 3)

> **Contrato SIMULADO.** Os testes usam um manager e um indexador falsos (`tests/fake_ext.py`). Caminhos e campos vêm da documentação pública conhecida do Wazuh 4.x — **validar com a versão instalada** (nomes de campos dos decodificadores, formato das listas CDB e comportamento do reinício).

## Dois clientes separados

| Cliente | Para quê | Credencial (cofre) | Permissão mínima |
|---|---|---|---|
| **API do manager** (`https://<manager>:55000`) | listas CDB (envio pela fila) e reinício manual | `WAZUH_API_CREDENTIALS` = `usuário:senha` | usuário da API com acesso a `lists:*` (e `manager:restart` só se for usar o botão) |
| **Indexador** (`https://<indexador>:9200`, OpenSearch) | ler alertas → avistamentos | `WAZUH_INDEXER_CREDENTIALS` = `usuário:senha` | **somente leitura** em `wazuh-alerts-*` |

O cliente do indexador é **separado e somente leitura** — não tem relação com o Elasticsearch/OpenSearch que o próprio CTI pode usar como banco (`docs/ELASTICSEARCH.md`) e só chama `POST /<padrão>/_search`.

**Rede interna:** manager e indexador costumam estar na rede interna; inclua-os em `CTI_EGRESS_INTERNAL_ALLOWLIST` no `.env` (ex.: `wazuh-manager.exemplo.internal,wazuh-indexer.exemplo.internal`). Sem isso, a política de saída recusa destinos internos (anti-SSRF). TLS é verificado; para CA própria use `CTI_WAZUH_CA_BUNDLE=/caminho/ca.pem` (desligar a verificação com `CTI_WAZUH_VERIFY_TLS=false` só em laboratório).

## Listas CDB (📮 Fila de envio › Wazuh)

* JWT: `POST /security/user/authenticate` (Basic) → `data.token` (≈15 min; renovado após 401).
* Uma lista por tipo de IOC: `etc/lists/cti_ip`, `cti_domain`, `cti_url`, `cti_hash`, `cti_email` (prefixo configurável).
* Envio **somente pela fila** (propor → aprovar → prévia → enviar): `PUT /lists/files/{arquivo}?overwrite=true`, `Content-Type: application/octet-stream`, com o **arquivo inteiro** = IOCs já enviados + aprovados agora − remoções aprovadas. Linhas `chave:valor` (`valor` = `cti-score-NN`); chaves com `:` (URLs, IPv6) vão entre aspas. A prévia mostra o conteúdo exato de cada arquivo.
* Vencidos: "Revisar validade" **propõe** a remoção; nada sai da lista sem aprovação.

### Regras e reinício (nunca automático)

Listas novas/alteradas só valem depois de **reiniciar o manager**. O CTI **nunca reinicia sozinho**: depois do envio marca "reinício do manager pendente" e oferece:

* **Manual (recomendado):** `sudo systemctl restart wazuh-manager` (em cluster, reinicie pelo procedimento do cluster).
* **Botão "Reiniciar o manager (Wazuh API)"** (administrador): exige digitar `REINICIAR` + confirmação; chama `PUT /manager/restart` e registra na auditoria.

Declare as listas no `ossec.conf` (bloco `<ruleset>`) e crie regras — exemplo (botão **Guia de regras e reinício** mostra o texto com o seu prefixo):

```xml
<ruleset>
  <list>etc/lists/cti_ip</list>
  <list>etc/lists/cti_hash</list>
</ruleset>

<group name="cti,">
  <rule id="100900" level="10">
    <if_group>web|firewall|ids</if_group>
    <list field="srcip" lookup="address_match_key">etc/lists/cti_ip</list>
    <description>CTI: IP de origem presente na lista de IOCs do CTI</description>
  </rule>
  <rule id="100901" level="12">
    <if_group>syscheck</if_group>
    <list field="sha256_after" lookup="match_key">etc/lists/cti_hash</list>
    <description>CTI: arquivo com hash presente na lista de IOCs do CTI</description>
  </rule>
</group>
```

## Alertas do indexador → avistamentos (👁️ Avistamentos)

* Consulta **sempre limitada no tempo** (`range timestamp gte now-Nh`, N de 1 a 168, padrão 24) e ao padrão `wazuh-alerts-*` (o CTI recusa outros índices), até 1000 alertas, só os IOCs **ativos** do decaimento (até 1000 por tipo) nos campos:
  * IP: `data.srcip`, `data.dstip`, `data.src_ip`, `data.dest_ip`, `data.win.eventdata.sourceIp`, `data.win.eventdata.destinationIp`
  * domínio: `data.hostname`, `data.dns.question.name`, `data.win.eventdata.queryName`, `data.domain`
  * URL: `data.url`, `data.http.url`
  * hash: `syscheck.md5_after`, `syscheck.sha1_after`, `syscheck.sha256_after`, `data.virustotal.source.md5`/`sha1`, `data.win.eventdata.hashes`
  * e-mail: `data.srcuser`, `data.dstuser`, `data.email.from`, `data.email.to`
* Cada correspondência vira `sighting` STIX: host = `agent.name` (como devolvido) ↔ IOC ↔ malware/grupo, evidência com a regra (`rule.id`, nível, descrição) e o campo. Revaloriza o IOC no decaimento.

## Endpoints

`GET /api/wazuh/status`, `POST /api/wazuh/settings`, `POST /api/wazuh/test` (API e indexador), `POST /api/wazuh/alerts/import`, `GET /api/wazuh/rules-guide`, `POST /api/wazuh/restart` (`{"confirm": "REINICIAR"}`); fila em `docs/CROWDSTRIKE.md`.
