# CTI v2.0.0 — External Security Posture

## Entrega

- Novo módulo `cti/external_posture.py` com score de 0 a 100 e nota A–F.
- Descoberta passiva de ativos por Certificate Transparency (`crt.sh`).
- Resolução de IPs públicos e inventário por análise.
- DNS: A, AAAA, MX, NS, TXT, SPF, DMARC, CAA e presença de DS/DNSSEC.
- TLS: handshake, protocolo, cifra, validade e alerta de vencimento.
- CVEs e portas de alto risco publicamente indexadas no Shodan InternetDB.
- Pontuação própria e transparente, sem dependência de provedor comercial de rating.
- Histórico SQLite de scans, ativos, achados e tendências.
- Monitoramento manual, por `python -m cti posture-watch` ou daemon configurável.
- Página completa no dashboard Streamlit e dashboard HTML autônomo em `docs/CTI_v2.0.0_Dashboard_Completo.html`, incluindo as demais integrações do CTI.
- Endpoints REST sob `/api/posture/*`.

## Segurança e limites

- Consultas externas continuam bloqueadas por padrão e dependem de `CTI_EXTERNAL_LOOKUPS=true`.
- O módulo não explora alvos e não executa varredura de portas.
- A associação de uma CVE a um IP vem de índice público e exige validação técnica.
- O módulo de postura não requer credencial de plataforma de rating externa.
- Domínios são validados e apenas IPs globais são avaliados.

## Validação

- 159 testes automatizados aprovados.
- Todos os módulos compilados com sucesso.
- Dashboard HTML analisado pelo parser padrão do Python.
- Consultas a ativos corporativos não foram executadas sem autorização; os testes usam respostas simuladas.
