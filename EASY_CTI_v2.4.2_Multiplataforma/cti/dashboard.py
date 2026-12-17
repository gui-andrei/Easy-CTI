"""CTI | Dashboard de Threat Intelligence (Streamlit).

Interface da plataforma: consome a API local (FastAPI) para análise de IOCs,
correlação, agente de IA, histórico e cofre de credenciais, e lê feeds públicos
(CISA KEV e MITRE ATT&CK) sem enviar nenhum indicador para fora, e monitora
menções a nomes/marcas em feeds de notícia.
"""
from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime

import altair as alt
import pandas as pd
import requests
import streamlit as st

API = os.getenv("CTI_API_URL", f"http://127.0.0.1:{os.getenv('CTI_API_PORT', '8091')}")
TIMEOUT = 60
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MITRE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

VERDICTS = ["alto", "médio", "baixo"]
VERDICT_COLORS = ["#ff3b5c", "#ffb020", "#3ddc97"]
VCOLOR = dict(zip(VERDICTS, VERDICT_COLORS))
SOURCE_LABELS = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "otx": "AlienVault OTX",
                 "urlscan": "URLScan.io", "hybrid_analysis": "Hybrid Analysis", "malwarebazaar": "MalwareBazaar",
                 "shodan_internetdb": "Shodan InternetDB", "nvd": "NVD",
                 "threatfox": "ThreatFox", "urlhaus": "URLhaus", "feodo_tracker": "Feodo Tracker", "dshield": "SANS DShield",
                 "cve_org": "CVE.org", "cve_now": "cve.now"}
STATUS_LABELS = {"ok": ("Consultado", "🟢"), "disabled": ("Consultas externas desativadas", "⏸️"),
                 "not_configured": ("Sem chave ou cofre bloqueado", "🔑"),
                 "not_applicable": ("Não se aplica a este tipo", "➖"), "error": ("Erro na consulta", "🔴")}
TYPE_LABELS = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "Domínio", "url": "URL", "md5": "MD5",
               "sha1": "SHA1", "sha256": "SHA256", "cve": "CVE"}

st.set_page_config(page_title="EASY CTI | Threat Intelligence", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

# ============================================================================ estilo
st.markdown("""
<style>
:root{--bg:#0b1020;--card:#131a2e;--card2:#18213a;--line:#243052;--txt:#e6ebff;--muted:#8a97c2;--accent:#4f8cff}
.stApp{background:radial-gradient(1200px 600px at 10% -10%,#1a2550 0%,var(--bg) 55%);color:var(--txt)}
[data-testid="stSidebar"]{background:linear-gradient(180deg,#0f1630 0%,#0b1020 100%);border-right:1px solid var(--line)}
[data-testid="stHeader"]{background:transparent}
h1,h2,h3,h4{color:var(--txt)!important}
.block-container{padding-top:1.4rem;max-width:1500px}
.hero{padding:20px 24px;border-radius:16px;border:1px solid var(--line);border-left:4px solid var(--accent);
      background:linear-gradient(120deg,rgba(79,140,255,.18),rgba(155,92,255,.10) 60%,rgba(19,26,46,.6));margin-bottom:16px}
.hero h1{margin:0;font-size:1.6rem}.hero p{margin:.3rem 0 0;color:var(--muted)}
.kpi{background:var(--card);border:1px solid var(--line);border-top:3px solid var(--c);border-radius:14px;padding:14px 16px;
     box-shadow:0 8px 24px rgba(0,0,0,.25);height:100%}
.kpi .lbl{color:var(--muted);font-size:.74rem;text-transform:uppercase;letter-spacing:.8px}
.kpi .val{font-size:1.9rem;font-weight:700;margin-top:2px}.kpi .sub{color:var(--muted);font-size:.78rem}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-bottom:12px}
.pill{display:inline-block;padding:3px 12px;border-radius:999px;font-size:.78rem;font-weight:700;text-transform:uppercase;
      background:color-mix(in srgb,var(--c) 18%,transparent);color:var(--c);border:1px solid var(--c)}
.src{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:12px 14px;margin-bottom:10px;min-height:118px}
.src h4{margin:0 0 4px;font-size:.98rem}.src .st{color:var(--muted);font-size:.78rem}
.src .hl{font-size:.88rem;margin-top:6px}
.gauge{height:12px;border-radius:999px;background:#1f2945;overflow:hidden;margin:10px 0 2px}
.gauge>div{height:100%;border-radius:999px;background:linear-gradient(90deg,#3ddc97,#ffb020,#ff3b5c)}
.muted{color:var(--muted);font-size:.85rem}
div[data-testid="stForm"]{background:var(--card);border:1px solid var(--line);border-radius:14px}
div[data-testid="stVerticalBlockBorderWrapper"]:has(> div > div[data-testid="stVerticalBlock"]){border-radius:14px}
div[data-testid="stVerticalBlockBorderWrapper"]{background:var(--card);border-color:var(--line)!important}
.kv{width:100%;border-collapse:collapse;font-size:.9rem}.kv td{padding:5px 4px;border-bottom:1px solid var(--line);vertical-align:top}
.kv td:first-child{color:var(--muted);width:34%}
.alert{border:1px solid #ff3b5c;background:rgba(255,59,92,.14);color:#ffb3c0;border-radius:10px;padding:8px 12px;font-weight:700;margin:4px 0 8px}
.ok{border:1px solid #3ddc97;background:rgba(61,220,151,.12);color:#b7f5da;border-radius:10px;padding:8px 12px;font-weight:600;margin:4px 0 8px}
.sec{font-size:1.05rem;font-weight:700;margin:0 0 6px}
</style>
""", unsafe_allow_html=True)


# ============================================================================ utilitários
def _stretch() -> dict:
    try:
        major, minor = (int(x) for x in st.__version__.split(".")[:2])
    except ValueError:
        return {"use_container_width": True}
    return {"width": "stretch"} if (major, minor) >= (1, 46) else {"use_container_width": True}


W = _stretch()


def _api_session() -> requests.Session:
    """Sessão HTTP por usuário do Streamlit (cookie de sessão da API + token CSRF, v2.3.0)."""
    if "api_session" not in st.session_state:
        st.session_state["api_session"] = requests.Session()
    return st.session_state["api_session"]


def call(method: str, path: str, quiet: bool = False, **kwargs):
    try:
        headers = dict(kwargs.pop("headers", None) or {})
        if method.upper() not in ("GET", "HEAD") and st.session_state.get("csrf"):
            headers["X-CSRF-Token"] = st.session_state["csrf"]
        response = _api_session().request(method, f"{API}{path}", timeout=TIMEOUT, headers=headers, **kwargs)
        if response.status_code == 401 and path not in ("/api/auth/login",):
            st.session_state.pop("csrf", None)
            st.session_state["auth_user"] = None
        if response.ok:
            return response.json()
        if not quiet:
            try:
                detail = response.json().get("detail", response.text)
            except ValueError:
                detail = response.text
            st.error(f"API retornou HTTP {response.status_code}: {str(detail)[:400]}")
    except requests.RequestException:
        if not quiet:
            st.error("API indisponível. Verifique se ela foi iniciada (scripts de start) e consulte a pasta logs.")
    return None


def hero(title: str, subtitle: str) -> None:
    st.markdown(f'<div class="hero"><h1>{title}</h1><p>{subtitle}</p></div>', unsafe_allow_html=True)


def kpi(col, label: str, value, sub: str = "", color: str = "#4f8cff") -> None:
    col.markdown(f'<div class="kpi" style="--c:{color}"><div class="lbl">{label}</div>'
                 f'<div class="val">{value}</div><div class="sub">{sub}</div></div>', unsafe_allow_html=True)


def pill(text: str, color: str) -> str:
    return f'<span class="pill" style="--c:{color}">{text}</span>'


def themed(chart):
    return (chart.configure(background="transparent")
            .configure_axis(labelColor="#8a97c2", titleColor="#8a97c2", gridColor="#243052", domainColor="#243052")
            .configure_legend(labelColor="#e6ebff", titleColor="#8a97c2").configure_view(strokeWidth=0))


def dig(data, *path, default=None):
    cur = data
    for key in path:
        if isinstance(cur, dict):
            cur = cur.get(key)
        elif isinstance(cur, list) and isinstance(key, int) and len(cur) > key:
            cur = cur[key]
        else:
            return default
    return default if cur is None else cur


def safe_name(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(text))[:60]


# ============================================================================ evidências
def source_view(name: str, item: dict) -> tuple[str, str, str, int | None, str]:
    """(rótulo, status, ícone, sinal 0-100 ou None, resumo) para cada fonte."""
    label = SOURCE_LABELS.get(name, name)
    status = item.get("status", "error")
    status_label, icon = STATUS_LABELS.get(status, (status, "•"))
    if status != "ok":
        return label, status_label, icon, None, item.get("note") or item.get("error") or ""
    data = item.get("data") or {}
    try:
        if name == "virustotal":
            stats = dig(data, "data", "attributes", "last_analysis_stats", default={}) or {}
            mal, sus = int(stats.get("malicious") or 0), int(stats.get("suspicious") or 0)
            total = sum(int(v or 0) for v in stats.values())
            return label, status_label, icon, min(100, mal * 8 + sus * 3), f"{mal} maliciosos · {sus} suspeitos de {total} engines"
        if name == "abuseipdb":
            score = int(dig(data, "data", "abuseConfidenceScore", default=0) or 0)
            reports = dig(data, "data", "totalReports", default=0)
            country = dig(data, "data", "countryCode", default="?")
            return label, status_label, icon, score, f"Confiança de abuso {score}% · {reports} denúncias · {country}"
        if name == "otx":
            count = int(dig(data, "pulse_info", "count", default=0) or 0)
            return label, status_label, icon, min(100, count * 10), f"{count} pulses de inteligência associados"
        if name == "urlscan":
            results = data.get("results", []) if isinstance(data, dict) else []
            mal = sum(1 for r in results if dig(r, "verdicts", "malicious"))
            return label, status_label, icon, min(100, mal * 25), f"{data.get('total', len(results))} varreduras históricas · {mal} maliciosas"
        if name == "hybrid_analysis":
            reports = data if isinstance(data, list) else (data.get("reports") or data.get("result") or [])
            reports = [r for r in reports if isinstance(r, dict)]
            if not reports:
                return label, status_label, icon, 0, "Nenhum relatório para este hash"
            threat = max(int(r.get("threat_score") or 0) for r in reports)
            verdicts = ", ".join(sorted({str(r.get("verdict")) for r in reports if r.get("verdict")})) or "sem veredito"
            return label, status_label, icon, threat, f"Threat score {threat}/100 · {verdicts}"
        if name == "malwarebazaar":
            if not data.get("found"):
                return label, status_label, icon, 0, "Hash não encontrado no MalwareBazaar"
            s = (data.get("samples") or [{}])[0]
            fam = s.get("signature") or "família não informada"
            return label, status_label, icon, 100, f"Amostra conhecida · {fam} · {s.get('file_type') or '?'} · desde {(s.get('first_seen') or '?')[:10]}"
        if name == "shodan_internetdb":
            ports, vulns = data.get("ports", []), data.get("vulns", [])
            return label, status_label, icon, min(100, len(vulns) * 10), f"{len(ports)} portas expostas · {len(vulns)} CVEs indexadas"
        if name == "nvd":
            cve = dig(data, "vulnerabilities", 0, "cve", default={}) or {}
            metric = (dig(cve, "metrics", "cvssMetricV31", 0, "cvssData") or dig(cve, "metrics", "cvssMetricV40", 0, "cvssData")
                      or dig(cve, "metrics", "cvssMetricV30", 0, "cvssData") or {})
            base = metric.get("baseScore")
            sev = metric.get("baseSeverity", "")
            return label, status_label, icon, int(float(base) * 10) if base else None, (
                f"CVSS {base} {sev}" if base else "CVE sem pontuação CVSS publicada")
        if name == "threatfox":
            if not data.get("found"):
                return label, status_label, icon, 0, "IOC não encontrado no ThreatFox"
            i = (data.get("iocs") or [{}])[0]
            return label, status_label, icon, max(60, int(i.get("confidence") or 0)), (
                f"{i.get('malware') or 'malware'} · {i.get('threat_type') or '?'} · confiança {i.get('confidence') or '?'}%")
        if name == "urlhaus":
            if not data.get("found"):
                return label, status_label, icon, 0, "Não encontrado no URLhaus"
            if data.get("kind") == "payload":
                return label, status_label, icon, 70, f"Arquivo entregue por {data.get('url_count', 0)} URL(s) · {data.get('signature') or 'sem família'}"
            sig = 90 if data.get("online") else 50
            return label, status_label, icon, sig, f"{data.get('url_count', 0)} URL(s) de malware · {data.get('online', 0)} online"
        if name == "feodo_tracker":
            if not data.get("found"):
                return label, status_label, icon, 0, "Fora da lista de C2 de botnets"
            return label, status_label, icon, 95, f"C2 {data.get('malware') or '?'} · porta {data.get('port') or '?'} · {data.get('status') or '?'}"
        if name == "dshield":
            n = int(data.get("count") or 0)
            return label, status_label, icon, min(100, n // 5) if n else 0, (
                f"{n} registros · {data.get('attacks') or 0} alvos · até {str(data.get('maxdate') or '—')[:10]}" if n else "Sem ataques registrados")
        if name == "cve_org":
            c = data.get("cvss") or {}
            return label, status_label, icon, int(float(c["score"]) * 10) if c.get("score") is not None else None, (
                f"{data.get('state') or '?'} · {data.get('assigner') or '?'} · {', '.join((data.get('affected') or [])[:2]) or 'produto não informado'}")
        if name == "cve_now":
            sig = 100 if data.get("kev") else int((data.get("epss") or 0) * 100)
            parts = ["KEV: sim" if data.get("kev") else "KEV: não", f"EPSS {data['epss']:.0%}" if data.get("epss") is not None else "",
                     "exploit público" if data.get("exploit") else ""]
            return label, status_label, icon, sig, " · ".join(p for p in parts if p)
    except (TypeError, ValueError, AttributeError, KeyError):
        pass
    return label, status_label, icon, None, item.get("note") or "Consulta concluída"


def signal_color(value: int | None) -> str:
    if value is None:
        return "#7c8db5"
    return "#ff3b5c" if value >= 70 else "#ffb020" if value >= 35 else "#3ddc97"


def render_investigation(result: dict) -> None:
    ind, risk = result["indicator"], result["risk"]
    color = VCOLOR.get(risk["verdict"], "#7c8db5")
    inv_id = result.get("investigation_id") or result.get("id")
    st.markdown(
        f'<div class="panel"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px">'
        f'<div><span class="muted">{TYPE_LABELS.get(ind["type"], ind["type"])} · investigação #{inv_id}</span>'
        f'<h3 style="margin:2px 0;word-break:break-all">{ind["value"]}</h3></div>'
        f'<div style="text-align:right">{pill("risco " + risk["verdict"], color)}'
        f'<div style="font-size:2.1rem;font-weight:800;color:{color}">{risk["score"]}<span class="muted">/100</span></div></div></div>'
        f'<div class="gauge"><div style="width:{max(int(risk["score"]), 2)}%"></div></div></div>', unsafe_allow_html=True)
    if ind["type"] in ("md5", "sha1", "sha256"):
        render_hash_panel(result)
    left, right = st.columns([1, 2])
    with left:
        st.markdown("**Motivos da pontuação**")
        for reason in risk.get("reasons", []):
            st.markdown(f"- {reason}")
        st.caption(risk.get("disclaimer", ""))
    with right:
        cols = st.columns(3)
        for i, (name, item) in enumerate(result.get("evidence", {}).items()):
            label, status_label, icon, signal, headline = source_view(name, item)
            c = signal_color(signal)
            cols[i % 3].markdown(
                f'<div class="src"><h4>{icon} {label}</h4><div class="st">{status_label}</div>'
                f'<div style="font-size:1.3rem;font-weight:700;color:{c}">{signal if signal is not None else "—"}</div>'
                f'<div class="hl">{headline}</div></div>', unsafe_allow_html=True)
    b1, b2 = st.columns([1, 1])
    b1.download_button("⬇️ Exportar investigação (JSON)", json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
                       f"cti_{safe_name(ind['value'])}.json", "application/json", key=f"dl_{inv_id}_{ind['value']}", **W)
    if b2.button("🤖 Perguntar ao agente sobre esta investigação", key=f"ask_{inv_id}_{ind['value']}", **W):
        st.session_state["agent_investigation"] = inv_id
        st.session_state["nav_target"] = "🤖 Agente de IA"
        st.rerun()
    with st.expander("Evidências completas por fonte (JSON)"):
        st.json(result.get("evidence", {}), expanded=False)


def _kv(rows: list[tuple[str, object]]) -> str:
    cells = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>" for k, v in rows if v not in (None, ""))
    return f'<table class="kv">{cells}</table>'


def render_hash_panel(result: dict) -> None:
    """Inteligência de arquivo para hashes: Hybrid Analysis | MalwareBazaar lado a lado e contexto da família."""
    ev = result.get("evidence", {})
    value = result["indicator"]["value"]
    key = f"{result.get('investigation_id') or result.get('id')}_{safe_name(value)[:40]}"
    left, right = st.columns(2)
    reports = []
    with left, st.container(border=True):
        ha = ev.get("hybrid_analysis", {})
        st.markdown('<div class="sec">Hybrid Analysis · sandbox</div>', unsafe_allow_html=True)
        if ha.get("status") != "ok":
            st.caption(STATUS_LABELS.get(ha.get("status"), (ha.get("status", "—"), ""))[0] + (f" — {ha.get('note') or ha.get('error')}" if (ha.get('note') or ha.get('error')) else ""))
        else:
            data = ha.get("data")
            reports = data if isinstance(data, list) else (data or {}).get("reports", []) if isinstance(data, dict) else []
            reports = [r for r in reports if isinstance(r, dict)]
            if not reports:
                st.markdown('<div class="ok">Nenhum relatório público para este hash.</div>', unsafe_allow_html=True)
            else:
                rows = [{"Veredito": r.get("verdict"), "Score": r.get("threat_score"), "Família": r.get("vx_family"),
                         "Ambiente": r.get("environment_description"), "Análise": r.get("analysis_start_time")} for r in reports[:10]]
                st.dataframe(pd.DataFrame(rows), hide_index=True, **W)
                sha = next((r.get("sha256") for r in reports if r.get("sha256")), value if len(value) == 64 else None)
                if sha:
                    st.link_button("Abrir no Hybrid Analysis", f"https://www.hybrid-analysis.com/sample/{sha}")
    smp = None
    with right, st.container(border=True):
        mb = ev.get("malwarebazaar", {})
        st.markdown('<div class="sec">MalwareBazaar · abuse.ch</div>', unsafe_allow_html=True)
        if mb.get("status") != "ok":
            st.caption(STATUS_LABELS.get(mb.get("status"), (mb.get("status", "—"), ""))[0] + (f" — {mb.get('note') or mb.get('error')}" if (mb.get('note') or mb.get('error')) else ""))
        elif not (mb.get("data") or {}).get("found"):
            st.markdown('<div class="ok">Hash não encontrado no MalwareBazaar.</div>', unsafe_allow_html=True)
        else:
            smp = mb["data"]["samples"][0]
            st.markdown(f'<div class="alert">Amostra de malware conhecida: {html.escape(str(smp.get("signature") or "família não informada"))}</div>',
                        unsafe_allow_html=True)
            size = f" · {int(smp['file_size']):,} bytes".replace(",", ".") if str(smp.get("file_size") or "").isdigit() else ""
            det = [f"{len(smp.get('vendor_intel') or [])} fornecedores", f"{len(smp.get('yara_rules') or [])} regra(s) YARA",
                   f"{len((smp.get('intelligence') or {}).get('clamav') or [])} ClamAV"]
            st.markdown(_kv([("Arquivo", smp.get("file_name")), ("Tipo", f"{smp.get('file_type') or '—'}{size}"),
                             ("Primeiro registro", smp.get("first_seen")), ("Último registro", smp.get("last_seen")),
                             ("Tags", ", ".join(smp.get("tags") or [])), ("Entrega", smp.get("delivery_method")),
                             ("Detalhes", " · ".join(det))]), unsafe_allow_html=True)
            if smp.get("link"):
                st.link_button("Abrir no MalwareBazaar", smp["link"])
    if smp:
        bazaar_details(smp)
    family, tags = None, []
    if smp:
        family, tags = smp.get("signature"), [t for t in (smp.get("tags") or []) if t and t != smp.get("signature")]
    if not family:
        family = next((r.get("vx_family") for r in reports if r.get("vx_family")), None)
    if family or tags:
        family_context(family, tags, key)
    st.caption("Somente metadados são consultados. Nenhum arquivo é enviado ou baixado.")


def family_context(family: str | None, tags: list[str], key: str) -> None:
    """Contexto da família no MalwareBazaar a partir do IOC analisado: outras amostras, tipos, tags e países."""
    box = st.container(border=True)
    box.markdown('<div class="sec">🦠 Contexto da família no MalwareBazaar</div>', unsafe_allow_html=True)
    with box:
        _family_body(family, tags, key)


def _family_body(family: str | None, tags: list[str], key: str) -> None:
    opts = ([("signature", family, f"Família {family}")] if family else []) + [("tag", t, f"Tag {t}") for t in tags[:6]]
    c1, c2 = st.columns([3, 1])
    idx = c1.selectbox("Pesquisar outras amostras por", list(range(len(opts))), format_func=lambda i: opts[i][2],
                       key=f"fam_pick_{key}", label_visibility="collapsed")
    auto = f"fam_auto_{key}" not in st.session_state  # 1ª exibição: carrega a família automaticamente
    if c2.button("🔎 Ver amostras", key=f"fam_btn_{key}", **W) or auto:
        st.session_state[f"fam_auto_{key}"] = True
        kind, value, _ = opts[0 if auto else idx]
        res = call("GET", "/api/malwarebazaar/search", quiet=auto, params={"kind": kind, "value": value, "limit": 100})
        if res is not None:
            st.session_state[f"fam_{key}"] = res
    res = st.session_state.get(f"fam_{key}")
    if not res:
        st.caption("Não foi possível carregar a família agora (MalwareBazaar sem chave, cofre bloqueado ou fora do ar). "
                   "Clique em **Ver amostras** para tentar de novo.")
        return
    samples = res.get("samples", [])
    q = res.get("query", {})
    if not samples:
        st.info(f"Nenhuma outra amostra encontrada para {q.get('type')} **{q.get('value')}**.")
        return
    df = pd.DataFrame(samples)
    for col in ("signature", "file_type", "origin_country", "tags", "first_seen", "file_name", "sha256_hash", "link"):
        if col not in df:
            df[col] = None
    seen = pd.to_datetime(df["first_seen"], errors="coerce")
    tag_count = pd.Series([t for ts in df["tags"] if isinstance(ts, list) for t in ts]).value_counts()
    st.write("")
    k = st.columns(4)
    kpi(k[0], "Amostras", len(df), f"{q.get('type')}: {q.get('value')}", "#ff3b5c")
    kpi(k[1], "Mais recente", seen.max().strftime("%d/%m/%Y") if seen.notna().any() else "—",
        f"desde {seen.min().strftime('%d/%m/%Y')}" if seen.notna().any() else "", "#ff8a3d")
    kpi(k[2], "Tipos de arquivo", int(df["file_type"].dropna().nunique()),
        ", ".join(df["file_type"].dropna().value_counts().head(3).index), "#4f8cff")
    kpi(k[3], "Países de origem", int(df["origin_country"].dropna().nunique()),
        ", ".join(df["origin_country"].dropna().value_counts().head(3).index), "#9b5cff")
    if not tag_count.empty:
        st.caption("Tags mais comuns: " + " · ".join(f"{t} ({n})" for t, n in tag_count.head(8).items()))
    view = df.sort_values("first_seen", ascending=False).head(15)
    view = view.assign(tags=view["tags"].apply(lambda t: ", ".join(t) if isinstance(t, list) else (t or "")))
    st.dataframe(view[["first_seen", "signature", "file_type", "file_name", "tags", "origin_country", "sha256_hash", "link"]],
                 hide_index=True, **W, column_config={
                     "first_seen": "Primeiro registro (UTC)", "signature": "Família", "file_type": "Tipo",
                     "file_name": "Arquivo", "tags": "Tags", "origin_country": "País", "sha256_hash": "SHA256",
                     "link": st.column_config.LinkColumn("MalwareBazaar", display_text="abrir")})
    st.download_button("⬇️ Exportar amostras da família (JSON)", json.dumps(res, ensure_ascii=False, indent=2).encode("utf-8"),
                       f"cti_familia_{safe_name(str(q.get('value')))}.json", "application/json", key=f"fam_dl_{key}")


def defang(value) -> str:
    return str(value).replace("http", "hxxp").replace(".", "[.]")


def bazaar_details(s: dict) -> None:
    """Detalhes completos de uma amostra do MalwareBazaar (get_info)."""
    vendors = s.get("vendor_intel") or []
    if vendors:
        with st.expander(f"🛰️ Inteligência de fornecedores ({len(vendors)})", expanded=True):
            st.dataframe(pd.DataFrame(vendors), hide_index=True, **W, column_config={
                "vendor": "Fornecedor", "verdict": "Veredito", "family": "Família", "score": "Score",
                "link": st.column_config.LinkColumn("Relatório", display_text="abrir")})
    yara = s.get("yara_rules") or []
    if yara:
        with st.expander(f"🧩 Regras YARA ({len(yara)})"):
            st.dataframe(pd.DataFrame(yara), hide_index=True, **W,
                         column_config={"rule_name": "Regra", "author": "Autor", "description": "Descrição"})
    intel = s.get("intelligence") or {}
    if intel.get("clamav"):
        with st.expander(f"🛡️ Assinaturas ClamAV ({len(intel['clamav'])})"):
            for sig in intel["clamav"]:
                st.markdown(f"- `{sig}`")
    hashes = {k: s.get(k) for k in ("md5_hash", "sha1_hash", "sha256_hash", "sha3_384_hash", "imphash", "tlsh",
                                    "ssdeep", "telfhash", "gimphash", "dhash_icon") if s.get(k)}
    if hashes:
        with st.expander("🔑 Hashes e similaridade"):
            st.dataframe(pd.DataFrame([{"Tipo": k.replace("_hash", "").upper(), "Valor": v} for k, v in hashes.items()]),
                         hide_index=True, **W)
    if s.get("code_sign"):
        with st.expander("✍️ Assinatura de código"):
            st.dataframe(pd.DataFrame(s["code_sign"]), hide_index=True, **W)
    files = s.get("file_information") or []
    if files:
        with st.expander(f"🔗 Informações relacionadas ({len(files)}) · valores desarmados"):
            st.dataframe(pd.DataFrame([{"Contexto": f.get("context"), "Valor": defang(f.get("value"))} for f in files]),
                         hide_index=True, **W)
    comments = s.get("comments") or []
    if comments or s.get("comment"):
        with st.expander(f"💬 Comentários da comunidade ({len(comments) + (1 if s.get('comment') else 0)})"):
            if s.get("comment"):
                st.markdown(f"**Comentário do envio:** {s['comment']}")
            for c in comments:
                st.markdown(f"**{c.get('author') or 'anônimo'}** · {c.get('date_added') or ''}\n\n{c.get('comment') or ''}")
    stats = [f"{intel[k]} {lbl}" for k, lbl in (("downloads", "downloads"), ("uploads", "envios")) if intel.get(k)]
    meta = [x for x in (f"Reportado por {s['reporter']}" if s.get("reporter") else "",
                        f"origem {s['origin_country']}" if s.get("origin_country") else "", *stats) if x]
    if meta:
        st.caption(" · ".join(meta))


BAZAAR_KINDS = {"Família (signature)": "signature", "Tag": "tag", "Tipo de arquivo": "file_type"}


def render_bazaar_list(result: dict) -> None:
    samples = result.get("samples", [])
    q = result.get("query", {})
    if q.get("type") == "recent":
        desc = "Amostras recentes · " + ("última hora" if q.get("selector") == "time" else "últimas 100")
    else:
        desc = f"Busca por {q.get('type')}: {q.get('value')} (limite {q.get('limit')})"
    st.caption(desc)
    if not samples:
        st.info("Nenhuma amostra encontrada para esta consulta.")
        return
    df = pd.DataFrame(samples)
    for col in ("signature", "file_type", "origin_country", "tags", "first_seen", "file_name", "sha256_hash", "link"):
        if col not in df:
            df[col] = None
    c = st.columns(4)
    kpi(c[0], "Amostras", len(df), "nesta consulta", "#ff3b5c")
    kpi(c[1], "Famílias", int(df["signature"].dropna().nunique()), "assinaturas distintas", "#9b5cff")
    kpi(c[2], "Tipos de arquivo", int(df["file_type"].dropna().nunique()), "extensões distintas", "#4f8cff")
    kpi(c[3], "Países de origem", int(df["origin_country"].dropna().nunique()), "informados", "#ff8a3d")
    st.write("")
    left, right = st.columns(2)
    for col, title, field, color in ((left, "Top famílias", "signature", "#ff3b5c"),
                                     (right, "Tipos de arquivo", "file_type", "#4f8cff")):
        with col:
            st.markdown(f"#### {title}")
            top = df[field].fillna("não informado").value_counts().head(10).reset_index()
            top.columns = ["Item", "Amostras"]
            st.altair_chart(themed(alt.Chart(top).mark_bar(cornerRadiusEnd=4, color=color).encode(
                x="Amostras:Q", y=alt.Y("Item:N", sort="-x", title=None), tooltip=["Item", "Amostras"])
                .properties(height=280)), **W)
    view = df.assign(tags=df["tags"].apply(lambda t: ", ".join(t) if isinstance(t, list) else (t or "")))
    st.dataframe(view[["first_seen", "signature", "file_type", "file_name", "tags", "origin_country", "sha256_hash", "link"]],
                 hide_index=True, height=400, **W, column_config={
                     "first_seen": "Primeiro registro (UTC)", "signature": "Família", "file_type": "Tipo",
                     "file_name": "Arquivo", "tags": "Tags", "origin_country": "País", "sha256_hash": "SHA256",
                     "link": st.column_config.LinkColumn("MalwareBazaar", display_text="abrir")})
    st.download_button("⬇️ Exportar consulta (JSON)", json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
                       "cti_malwarebazaar.json", "application/json", key="mb_dl")
    st.markdown("#### ⚡ Investigar uma amostra em todas as fontes")
    labels = {r["sha256_hash"]: f"{r['sha256_hash'][:16]}… · {r.get('signature') or 'sem família'} · {r.get('file_type') or '?'}"
              for r in samples if r.get("sha256_hash")}
    if labels:
        pick = st.selectbox("Amostra", list(labels), format_func=lambda h: labels[h], key="mb_pick")
        if st.button("Investigar este hash no CTI", type="primary", key="mb_inv_btn"):
            inv = call("POST", "/api/ioc/analyze", json={"indicator": pick})
            if inv:
                st.session_state["mb_inv"] = inv
                st.session_state["agent_investigation"] = inv.get("investigation_id")
    if st.session_state.get("mb_inv"):
        render_investigation(st.session_state["mb_inv"])


def bazaar_explorer(health, sources):
    """Aba da Análise de IOC: amostras recentes e busca por família, tag ou tipo no MalwareBazaar."""
    st.caption("Amostras de malware recentes e busca por família, tag ou tipo de arquivo no repositório da abuse.ch. "
               "Somente metadados; nenhuma amostra é baixada. Qualquer amostra pode ser investigada em todas as fontes.")
    if sources and not sources.get("vault_unlocked"):
        st.info("🔒 Cofre bloqueado: entre em **Configurações** para liberar a chave do MalwareBazaar.")
    mode = st.radio("Consulta", ["Amostras recentes", "Buscar por família, tag ou tipo"], horizontal=True, key="mb_mode")
    if mode == "Amostras recentes":
        c1, c2 = st.columns([3, 1])
        period = c1.selectbox("Período", ["Última hora", "Últimas 100 amostras"], key="mb_period")
        if c2.button("🔄 Buscar", type="primary", key="mb_recent_btn", **W):
            result = call("GET", "/api/malwarebazaar/recent",
                          params={"selector": "time" if period == "Última hora" else "100"})
            if result is not None:
                st.session_state["mb_result"] = result
    else:
        with st.form("mb_search"):
            f1, f2, f3 = st.columns([1.3, 2, 1])
            kind = f1.selectbox("Buscar por", list(BAZAAR_KINDS))
            value = f2.text_input("Valor", placeholder="AgentTesla, Emotet, exe, docm…")
            limit = f3.number_input("Limite", min_value=10, max_value=1000, value=100, step=10)
            go = st.form_submit_button("🔎 Buscar", type="primary", **W)
        if go:
            if not (value or "").strip():
                st.error("Informe o valor da busca.")
            else:
                result = call("GET", "/api/malwarebazaar/search",
                              params={"kind": BAZAAR_KINDS[kind], "value": value.strip(), "limit": int(limit)})
                if result is not None:
                    st.session_state["mb_result"] = result
    if st.session_state.get("mb_result"):
        render_bazaar_list(st.session_state["mb_result"])


# ============================================================================ monitoramento de marca (notícias)
NEWS_SOURCES = {"Google Notícias": "google_news", "Bing Notícias": "bing_news", "GDELT (global)": "gdelt",
                "Feeds extras (.env)": "custom"}
SEV_ORDER = ["alto", "médio", "baixo", "informativo"]
SEV_COLORS = ["#ff3b5c", "#ffb020", "#4f8cff", "#5b6b94"]
SEV = dict(zip(SEV_ORDER, SEV_COLORS))


def render_news(result: dict, key: str = "news") -> None:
    arts = result.get("articles", [])
    status = result.get("sources", {})
    st.caption(f"Termo **{result.get('term')}** · últimos {result.get('days')} dias · coletado em "
               f"{str(result.get('collected_at', ''))[:19].replace('T', ' ')} UTC")
    errs = [f"{k}: {v.get('error')}" for k, v in status.items() if v.get("status") == "error"]
    if errs:
        st.warning("Fontes com falha (as demais foram consultadas): " + "; ".join(errs))
    if not arts:
        st.info("Nenhuma notícia encontrada para este termo no período.")
        return
    bs = result.get("by_severity", {})
    c = st.columns(5)
    kpi(c[0], "Notícias", result.get("total", len(arts)), f"{result.get('new', 0)} novas desde a última coleta", "#4f8cff")
    kpi(c[1], "Risco alto", bs.get("alto", 0), "vazamento, ransomware, ataque", "#ff3b5c")
    kpi(c[2], "Risco médio", bs.get("médio", 0), "fraude, golpe, phishing", "#ffb020")
    kpi(c[3], "Veículos", len({a.get("outlet") for a in arts if a.get("outlet")}), "fontes distintas", "#9b5cff")
    kpi(c[4], "Fontes consultadas", sum(1 for v in status.values() if v.get("status") == "ok"),
        f"de {len(status)} selecionadas", "#3ddc97")
    st.write("")
    df = pd.DataFrame(arts)
    for col in ("published", "outlet", "categories", "severity", "title", "link", "source", "new", "keywords"):
        if col not in df:
            df[col] = None
    df["dia"] = pd.to_datetime(df["published"], errors="coerce", utc=True).dt.tz_convert(None).dt.floor("D")
    left, right = st.columns([1.6, 1])
    with left:
        st.markdown("#### 📈 Volume de menções por dia")
        tl = df.dropna(subset=["dia"]).groupby(["dia", "severity"]).size().reset_index(name="Qtd")
        if not tl.empty:
            st.altair_chart(themed(alt.Chart(tl).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
                x=alt.X("dia:T", title=None), y=alt.Y("Qtd:Q", title="Notícias"),
                color=alt.Color("severity:N", title="Risco", scale=alt.Scale(domain=SEV_ORDER, range=SEV_COLORS)),
                tooltip=["dia:T", "severity:N", "Qtd:Q"]).properties(height=280)), **W)
    with right:
        st.markdown("#### 🏷️ Categorias de risco")
        cats = pd.DataFrame([{"Categoria": k, "Qtd": v} for k, v in result.get("by_category", {}).items()])
        if cats.empty:
            st.success("Nenhuma notícia com palavras de risco (vazamento, ataque, golpe…).")
        else:
            st.altair_chart(themed(alt.Chart(cats).mark_bar(cornerRadiusEnd=4, color="#ff8a3d").encode(
                x="Qtd:Q", y=alt.Y("Categoria:N", sort="-x", title=None), tooltip=["Categoria", "Qtd"])
                .properties(height=280)), **W)
    risky = [a for a in arts if a.get("severity") in ("alto", "médio")]
    if risky:
        st.markdown("#### 🚨 Notícias que merecem atenção")
        for a in risky[:10]:
            when = str(a.get("published") or "")[:10]
            title = a["title"].replace("[", "(").replace("]", ")")
            link = f"[{title}]({a['link']})" if a.get("link") else title
            st.markdown(f'{pill(a["severity"], SEV[a["severity"]])} {"🆕 " if a.get("new") else ""}{link}  \n'
                        f'<span class="muted">{a.get("outlet") or "—"} · {when} · {", ".join(a.get("categories") or [])}'
                        f' · termos: {", ".join(a.get("keywords") or [])}</span>', unsafe_allow_html=True)
    st.markdown("#### 📰 Todas as notícias")
    f1, f2 = st.columns([2, 1])
    sev_sel = f1.multiselect("Filtrar por risco", SEV_ORDER, key=f"{key}_sev")
    only_new = f2.toggle("Somente novas", key=f"{key}_new")
    view = df.copy()
    if sev_sel:
        view = view[view["severity"].isin(sev_sel)]
    if only_new:
        view = view[view["new"] == True]  # noqa: E712
    view = view.assign(categories=view["categories"].apply(lambda c: ", ".join(c) if isinstance(c, list) else ""),
                       new=view["new"].map(lambda v: "🆕" if v else ""))
    st.dataframe(view[["new", "published", "severity", "title", "outlet", "categories", "source", "link"]],
                 hide_index=True, height=420, **W, column_config={
                     "new": "", "published": "Publicada (UTC)", "severity": "Risco", "title": "Título",
                     "outlet": "Veículo", "categories": "Categorias", "source": "Fonte",
                     "link": st.column_config.LinkColumn("Link", display_text="abrir")})
    if "outlet" in df and df["outlet"].notna().any():
        with st.expander("📊 Veículos que mais citaram"):
            top = pd.DataFrame([{"Veículo": k, "Notícias": v} for k, v in result.get("by_outlet", {}).items()])
            st.dataframe(top, hide_index=True, **W)
    st.download_button("⬇️ Exportar notícias (JSON)", json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
                       f"cti_noticias_{safe_name(result.get('term', 'termo'))}.json", "application/json", key=f"{key}_dl")


# ============================================================================ redes sociais e páginas novas
SOCIAL_SOURCES = {"Bluesky": "bluesky", "Mastodon": "mastodon", "Reddit": "reddit", "GitHub": "github",
                  "YouTube (chave)": "youtube", "Instagram, Facebook, TikTok, LinkedIn e X (chave Brave)": "web_social",
                  "Sites novos (certificados TLS)": "crtsh", "Certificados dos domínios oficiais (Cert Spotter)": "certspotter"}
SOCIAL_STATUS = {"ok": "🟢", "not_configured": "🔑", "error": "🔴"}


def _flags(row) -> str:
    return " · ".join(row) if isinstance(row, list) else ""


def render_social(result: dict, key: str = "soc") -> None:
    s = result.get("summary", {})
    st.caption(f"Nome **{result.get('term')}** · últimos {result.get('days')} dias · varredura em "
               f"{str(result.get('collected_at', ''))[:19].replace('T', ' ')} UTC")
    stat = result.get("sources", {})
    st.markdown("  ".join(f"{SOCIAL_STATUS.get(v.get('status'), '⚪')} {k} ({v.get('count', 0)})" for k, v in stat.items()))
    pend = [f"{k}: {v.get('error')}" for k, v in stat.items() if v.get("status") != "ok"]
    if pend:
        st.caption("Fontes não consultadas: " + "; ".join(pend))
    if result.get("baseline"):
        st.info("Primeira varredura deste nome: o resultado forma a **linha de base**. A partir da próxima, o que "
                "aparecer pela primeira vez será marcado como 🆕 novo.")
    c = st.columns(5)
    kpi(c[0], "Perfis e páginas", s.get("profiles", 0), f"{s.get('official', 0)} oficiais cadastrados", "#4f8cff")
    kpi(c[1], "Possíveis imitações", s.get("impersonation", 0), f"{s.get('alto', 0)} de risco alto", "#ff3b5c")
    kpi(c[2], "Novos", s.get("new", 0), "desde a última varredura", "#ffb020")
    kpi(c[3], "Sites novos", s.get("sites", 0), "domínios com o nome", "#ff8a3d")
    kpi(c[4], "Publicações", s.get("posts", 0), "que citam o nome", "#9b5cff")
    st.write("")
    profiles = pd.DataFrame(result.get("profiles", []))
    sites = pd.DataFrame(result.get("sites", []))
    posts = pd.DataFrame(result.get("posts", []))
    suspects = [i for i in result.get("profiles", []) + result.get("sites", []) if i.get("severity") in ("alto", "médio")]
    if suspects:
        st.markdown("#### 🚩 Possíveis perfis, páginas e sites falsos")
        for i in suspects[:12]:
            title = (i.get("handle") or i.get("name") or "—").replace("[", "(").replace("]", ")")
            link = f"[{title}]({i['link']})" if i.get("link") else title
            created = str(i.get("created_at") or "")[:10] or "data de criação não informada"
            st.markdown(f'{pill(i["severity"], SEV[i["severity"]])} {"🆕 " if i.get("new") else ""}**{i["platform"]}** · {link}'
                        f'  \n<span class="muted">{i.get("name") or ""} · criado em {created} · {_flags(i.get("flags"))}</span>',
                        unsafe_allow_html=True)
        with st.expander("🚫 Pedir remoção (takedown) de um item suspeito"):
            idx = st.selectbox("Item", list(range(min(len(suspects), 12))), key=f"{key}_td_pick",
                               format_func=lambda n: f'{suspects[n]["platform"]} · {suspects[n].get("handle") or suspects[n].get("link")}')
            open_takedown(result.get("term"), suspects[idx], f"{key}_td_btn")
        cand = {i["link"] or i["handle"]: f'{i["platform"]} · {i.get("handle") or i.get("link")}' for i in suspects
                if i.get("link") or i.get("handle")}
        if cand:
            o1, o2 = st.columns([3, 1])
            pick = o1.selectbox("É um perfil, página ou site da própria empresa?", list(cand),
                                format_func=lambda v: cand[v], key=f"{key}_off_pick")
            if o2.button("✅ Marcar como oficial", key=f"{key}_off_btn", **W):
                if call("POST", "/api/social/official", json={"term": result.get("term"), "value": pick}):
                    st.success("Marcado como oficial. Nas próximas varreduras ele não será tratado como imitação.")
    elif profiles.empty and sites.empty:
        st.success("Nenhum perfil, página ou site com o nome foi encontrado nas fontes consultadas.")
    else:
        st.success("Nenhuma possível imitação encontrada.")
    t1, t2, t3 = st.tabs([f"👤 Perfis e páginas ({len(profiles)})", f"🌐 Sites novos ({len(sites)})",
                          f"💬 Publicações ({len(posts)})"])
    cfg_common = {"new": "", "severity": "Risco", "platform": "Rede", "handle": "Perfil", "name": "Nome exibido",
                  "created_at": "Criado em (UTC)", "flags": "Sinais",
                  "link": st.column_config.LinkColumn("Link", display_text="abrir")}
    with t1:
        if profiles.empty:
            st.info("Nenhum perfil ou página encontrado.")
        else:
            v = profiles.assign(new=profiles["new"].map(lambda x: "🆕" if x else ""), flags=profiles["flags"].apply(_flags))
            st.dataframe(v[["new", "severity", "platform", "handle", "name", "created_at", "flags", "link"]],
                         hide_index=True, height=380, **W, column_config=cfg_common)
    with t2:
        if sites.empty:
            st.info("Nenhum certificado novo com o nome no domínio no período.")
        else:
            v = sites.assign(new=sites["new"].map(lambda x: "🆕" if x else ""), flags=sites["flags"].apply(_flags))
            st.dataframe(v[["new", "severity", "handle", "created_at", "text", "flags", "link"]], hide_index=True,
                         height=380, **W, column_config={**cfg_common, "handle": "Domínio",
                                                        "created_at": "Certificado emitido (UTC)", "text": "Emissor"})
            st.caption("Domínios vêm de certificados públicos (Certificate Transparency). Abra os links com cuidado; "
                       "prefira verificar no sandbox ou pela análise de IOC do CTI.")
    with t3:
        if posts.empty:
            st.info("Nenhuma publicação recente citando o nome.")
        else:
            v = posts.assign(categories=posts["categories"].apply(lambda c: ", ".join(c) if isinstance(c, list) else ""))
            st.dataframe(v[["created_at", "severity", "platform", "handle", "name", "categories", "link"]],
                         hide_index=True, height=380, **W, column_config={**cfg_common, "handle": "Autor",
                                                                          "name": "Título", "created_at": "Publicado (UTC)",
                                                                          "categories": "Categorias"})
    st.download_button("⬇️ Exportar varredura (JSON)", json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
                       f"cti_redes_{safe_name(result.get('term', 'nome'))}.json", "application/json", key=f"{key}_dl")


def social_tab(names: list[str]) -> None:
    src = call("GET", "/api/social/sources", quiet=True) or {}
    with st.expander("ℹ️ O que é pesquisado e quais fontes estão ativas"):
        st.markdown("- **Perfis e páginas novas** com o nome: Bluesky, Mastodon, Reddit (comunidades e usuários), GitHub, "
                    "YouTube (canais) e Instagram, Facebook, TikTok, LinkedIn e X via Brave Search.\n"
                    "- **Publicações** que citam o nome: Reddit e YouTube.\n"
                    "- **Sites novos** com o nome no domínio, pelos certificados TLS públicos (crt.sh).\n"
                    "- Perfis que usam o nome e **não estão na lista de oficiais** viram *possível imitação*.")
        for k, v in (src.get("sources") or {}).items():
            st.markdown(f"{'🟢' if v.get('configured') else '🔑'} {v.get('label')}"
                        + ("" if v.get("configured") else f" — cadastre **{v.get('key')}** em Configurações"))
    with st.form("soc_form"):
        f1, f2 = st.columns([3, 1])
        opts = names + ["Outro nome…"]
        sel = f1.selectbox("Nome", opts, key="soc_name")
        other = f1.text_input("Outro nome", placeholder="Usado quando 'Outro nome…' estiver selecionado")
        days = f2.selectbox("Período", [1, 7, 15, 30, 90], index=2, format_func=lambda d: f"{d} dia(s)")
        srcs = st.multiselect("Fontes", list(SOCIAL_SOURCES), default=list(SOCIAL_SOURCES))
        go = st.form_submit_button("🔎 Varrer redes sociais e sites", type="primary", **W)
    if go:
        term = (other if sel == "Outro nome…" else sel or "").strip()
        if len(term) < 3:
            st.error("Informe um nome com pelo menos 3 caracteres.")
        else:
            with st.spinner("Varrendo redes sociais e certificados…"):
                _news_result("social_result", call("POST", "/api/social/search", json={
                    "term": term, "days": int(days), "sources": [SOCIAL_SOURCES[s] for s in srcs] or None}))
    if st.session_state.get("social_result"):
        render_social(st.session_state["social_result"])
    st.divider()
    st.markdown("#### ✅ Perfis, páginas e domínios oficiais")
    st.caption("Cadastre os perfis da própria empresa (URL, @perfil ou domínio). Eles deixam de ser tratados como imitação.")
    with st.form("soc_off_add", clear_on_submit=True):
        g1, g2, g3 = st.columns([1.2, 2, 1])
        oterm = g1.selectbox("Nome", names or ["—"], key="soc_off_term")
        oval = g2.text_input("URL, @perfil ou domínio oficial", placeholder="https://www.instagram.com/perfil  ·  empresa.com.br")
        add = g3.form_submit_button("➕ Adicionar", **W)
    if add and names and (oval or "").strip():
        if call("POST", "/api/social/official", json={"term": oterm, "value": oval.strip()}):
            st.success("Perfil oficial cadastrado.")
    off = pd.DataFrame((call("GET", "/api/social/official", quiet=True) or {}).get("official", []))
    if not off.empty:
        st.dataframe(off, hide_index=True, **W, column_config={"term": "Nome", "value": "Oficial", "created_at": "Cadastrado em (UTC)"})
        r1, r2 = st.columns([3, 1])
        idx = r1.selectbox("Remover", list(range(len(off))), format_func=lambda i: f"{off.iloc[i]['term']} · {off.iloc[i]['value']}",
                           key="soc_off_rm")
        if r2.button("🗑️ Remover oficial", key="soc_off_rm_btn", **W):
            call("DELETE", "/api/social/official", params={"term": off.iloc[idx]["term"], "value": off.iloc[idx]["value"]})
            st.rerun()


def _news_result(key: str, result) -> None:
    if result is not None:
        st.session_state[key] = result


def page_news(health, sources):
    hero("📰 Monitoramento de marca", "Cadastre nomes (empresa, marca, produto ou executivo) e acompanhe notícias, "
         "redes sociais, perfis e páginas novas e sites recém-criados com o nome. Classifica vazamento, golpe, phishing e imitação.")
    if health and not health.get("external_lookups"):
        st.warning("Consultas externas estão **desativadas**. Defina `CTI_EXTERNAL_LOOKUPS=true` no `.env` e reinicie.")

    # ---------------------------------------------------------------- cadastro rápido, sempre visível
    st.markdown("#### ➕ Adicionar nome para monitorar")
    with st.form("news_quick_add", clear_on_submit=True):
        q1, q2, q3 = st.columns([3, 1, 1])
        new_term = q1.text_input("Nome", placeholder='Ex.: nome da empresa  ·  "Nome Completo S.A."  ·  marca ou produto',
                                 label_visibility="collapsed")
        new_days = q2.selectbox("Janela", [1, 7, 15, 30, 90], index=1, format_func=lambda d: f"últimos {d} dia(s)",
                                label_visibility="collapsed")
        collect_now = q3.toggle("Coletar agora", value=True)
        add = st.form_submit_button("➕ Adicionar e monitorar", type="primary", **W)
    if add:
        name = (new_term or "").strip()
        if len(name) < 3:
            st.error("Informe um nome com pelo menos 3 caracteres.")
        else:
            with st.spinner(f"Adicionando **{name}** e coletando notícias…" if collect_now else "Adicionando…"):
                saved = call("POST", "/api/news/terms", json={"term": name, "days": int(new_days),
                                                               "collect_now": bool(collect_now)})
            if saved:
                st.success(f"**{saved['term']}** está sendo monitorado em notícias, redes sociais e sites novos.")
                st.session_state["news_term_sel"] = saved["term"]
                _news_result("news_term_result", saved.get("result"))
                _news_result("social_result", saved.get("social"))
                soc = (saved.get("social") or {}).get("summary")
                if soc:
                    st.info(f"Redes sociais: {soc['profiles']} perfis/páginas, {soc['impersonation']} possíveis imitações, "
                            f"{soc['sites']} sites novos. Detalhes na aba **Redes sociais e páginas novas**.")
    st.caption("Dica: use aspas para nomes compostos (\"Nome Completo\") e cadastre também marcas, produtos e domínios.")

    tab_terms, tab_social, tab_sf, tab_search, tab_feeds, tab_hist = st.tabs(
        ["👁️ Nomes monitorados", "🌐 Redes sociais e páginas novas", "🕷️ Domínios parecidos (SpiderFoot)",
         "🔎 Pesquisa avulsa", "📡 Fontes de notícia", "📚 Histórico"])

    # ---------------------------------------------------------------- nomes monitorados
    with tab_terms:
        data = call("GET", "/api/news/terms", quiet=True) or {}
        terms = pd.DataFrame(data.get("terms", []))
        if terms.empty:
            st.info("Nenhum nome monitorado ainda. Use **Adicionar nome para monitorar** acima.")
        else:
            c = st.columns(3)
            kpi(c[0], "Nomes monitorados", len(terms), "máximo de 50", "#4f8cff")
            kpi(c[1], "Notícias salvas", int(terms["articles"].sum()), "histórico local", "#9b5cff")
            kpi(c[2], "Risco alto/médio", int(terms["risky"].sum()), "para revisar", "#ff3b5c")
            st.write("")
            st.dataframe(terms[["term", "days", "articles", "risky", "last_run"]], hide_index=True, **W, column_config={
                "term": "Nome", "days": "Janela (dias)", "articles": "Notícias salvas", "risky": "Risco alto/médio",
                "last_run": "Última coleta (UTC)"})
            names = terms["term"].tolist()
            current = st.session_state.get("news_term_sel")
            b1, b2, b3, b4 = st.columns([2, 1, 1, 1])
            sel = b1.selectbox("Nome", names, index=names.index(current) if current in names else 0, key="news_term_pick")
            days_of = int(terms.loc[terms["term"] == sel, "days"].iloc[0])
            if b2.button("▶️ Coletar este nome", type="primary", key="news_one", **W):
                with st.spinner(f"Coletando notícias, redes sociais e sites de {sel}…"):
                    _news_result("news_term_result", call("POST", "/api/news/terms/collect",
                                                          json={"term": sel, "days": days_of}))
                    _news_result("social_result", call("POST", "/api/social/search",
                                                       json={"term": sel, "days": days_of}, quiet=True))
                st.session_state["news_term_sel"] = sel
            if b3.button("⏩ Coletar todos", key="news_run", **W):
                with st.spinner("Coletando todos os nomes…"):
                    run = call("POST", "/api/news/watchlist/run")
                if run:
                    st.session_state["news_run_all"] = run
            if b4.button("🗑️ Remover", key="news_rm_btn", **W):
                call("DELETE", "/api/news/terms", params={"term": sel})
                st.session_state.pop("news_term_result", None)
                st.rerun()
            if st.session_state.get("news_run_all"):
                run = pd.DataFrame(st.session_state["news_run_all"].get("terms", []))
                if not run.empty:
                    st.dataframe(run, hide_index=True, **W, column_config={
                        "term": "Nome", "total": "Notícias", "new": "Novas", "alto": "Alto", "médio": "Médio",
                        "perfis": "Perfis/páginas", "sites": "Sites novos", "imitacoes": "Possíveis imitações",
                        "novos_social": "Novos nas redes", "vazamentos": "Vazamentos/dark web",
                        "vazamentos_alto": "Vazamentos risco alto", "novos_vazamentos": "Novos vazamentos",
                        "error": "Erro notícias", "erro_social": "Erro redes", "erro_vazamentos": "Erro vazamentos"})
        if st.session_state.get("news_term_result"):
            st.divider()
            render_news(st.session_state["news_term_result"], key="news_t")
        names_for_social = terms["term"].tolist() if not terms.empty else []
        st.caption("Coleta automática (notícias, redes sociais e sites novos): agende `python -m cti news-watch` (Agendador de Tarefas do Windows ou cron do "
                   "Ubuntu, com o Python da pasta `.venv`).")

    # ---------------------------------------------------------------- redes sociais e páginas novas
    with tab_social:
        social_tab(names_for_social)

    # ---------------------------------------------------------------- domínios parecidos (SpiderFoot, v2.2.0)
    with tab_sf:
        spiderfoot_lookalikes_tab(names_for_social)

    # ---------------------------------------------------------------- pesquisa avulsa
    with tab_search:
        with st.form("news_form"):
            f1, f2 = st.columns([3, 1])
            term = f1.text_input("Nome ou termo", placeholder="Pesquisa pontual, sem adicionar ao monitoramento")
            days = f2.selectbox("Período", [1, 7, 15, 30, 90], index=1, format_func=lambda d: f"{d} dia(s)")
            srcs = st.multiselect("Fontes", list(NEWS_SOURCES), default=list(NEWS_SOURCES))
            strict = st.toggle("Somente notícias que citam o termo no título ou resumo", value=True)
            go = st.form_submit_button("🔎 Buscar notícias", type="primary", **W)
        if go:
            if len((term or "").strip()) < 3:
                st.error("Informe um termo com pelo menos 3 caracteres.")
            else:
                with st.spinner("Consultando feeds de notícia…"):
                    _news_result("news_result", call("POST", "/api/news/search", json={
                        "term": term.strip(), "days": int(days), "only_mentions": bool(strict),
                        "sources": [NEWS_SOURCES[s] for s in srcs] or None}))
        if st.session_state.get("news_result"):
            res = st.session_state["news_result"]
            if st.button(f"➕ Monitorar \"{res.get('term')}\"", key="news_watch_this"):
                if call("POST", "/api/news/terms", json={"term": res.get("term"), "days": int(res.get("days", 7))}):
                    st.success(f"**{res.get('term')}** adicionado aos nomes monitorados.")
            render_news(res, key="news_s")

    # ---------------------------------------------------------------- fontes
    with tab_feeds:
        st.markdown("**Fontes padrão (sem chave):** Google Notícias, Bing Notícias e GDELT (cobertura global).")
        st.markdown("Adicione abaixo feeds RSS/Atom de portais e sites de segurança. As notícias desses feeds entram "
                    "na coleta quando citam o nome monitorado.")
        with st.form("news_feed_add", clear_on_submit=True):
            g1, g2 = st.columns([1, 2])
            feed_name = g1.text_input("Nome da fonte", placeholder="Ex.: BleepingComputer")
            feed_url = g2.text_input("URL do feed (HTTPS)", placeholder="https://site.com/feed/")
            add_feed = st.form_submit_button("➕ Testar e adicionar feed", type="primary", **W)
        if add_feed and (feed_url or "").strip():
            with st.spinner("Testando o feed…"):
                ok = call("POST", "/api/news/feeds", json={"url": feed_url.strip(), "name": (feed_name or "").strip()})
            if ok:
                st.success(f"Feed **{ok['name']}** adicionado.")
        fd = call("GET", "/api/news/feeds", quiet=True) or {}
        feeds = pd.DataFrame(fd.get("feeds", []))
        if feeds.empty:
            st.info("Nenhum feed extra cadastrado pelo dashboard.")
        else:
            st.dataframe(feeds[["name", "url", "created_at"]], hide_index=True, **W, column_config={
                "name": "Fonte", "url": st.column_config.LinkColumn("URL"), "created_at": "Adicionado em (UTC)"})
            r1, r2 = st.columns([3, 1])
            rm = r1.selectbox("Remover feed", feeds["url"].tolist(),
                              format_func=lambda u: feeds.loc[feeds["url"] == u, "name"].iloc[0], key="news_feed_rm")
            if r2.button("🗑️ Remover feed", key="news_feed_rm_btn", **W):
                call("DELETE", "/api/news/feeds", params={"url": rm})
                st.rerun()
        extra_env = len(fd.get("active", [])) - len(feeds)
        if extra_env > 0:
            st.caption(f"Mais {extra_env} feed(s) definido(s) em `CTI_NEWS_FEEDS` no `.env`.")
        with st.expander("💡 Sugestões de feeds"):
            st.markdown("- BleepingComputer: `https://www.bleepingcomputer.com/feed/`\n"
                        "- The Hacker News: `https://feeds.feedburner.com/TheHackersNews`\n"
                        "- Feed de alertas do Google (crie em google.com/alerts com entrega por RSS)")

    # ---------------------------------------------------------------- histórico
    with tab_hist:
        data = call("GET", "/api/news/terms", quiet=True) or {}
        names = [t["term"] for t in data.get("terms", [])]
        h1, h2 = st.columns([2, 1])
        term_sel = h1.selectbox("Nome", ["Todos"] + names, key="news_hist_term")
        sev_sel = h2.selectbox("Risco", ["Todos"] + SEV_ORDER, key="news_hist_sev")
        params = {"limit": 1000}
        if term_sel != "Todos":
            params["term"] = term_sel
        if sev_sel != "Todos":
            params["severity"] = sev_sel
        hist = pd.DataFrame((call("GET", "/api/news/history", params=params, quiet=True) or {}).get("articles", []))
        if hist.empty:
            st.info("Nenhuma notícia salva ainda.")
        else:
            hist["categories"] = hist["categories"].apply(lambda c: ", ".join(c) if isinstance(c, list) else "")
            st.dataframe(hist[["published", "term", "severity", "title", "outlet", "categories", "link"]],
                         hide_index=True, height=480, **W, column_config={
                             "published": "Publicada (UTC)", "term": "Nome", "severity": "Risco", "title": "Título",
                             "outlet": "Veículo", "categories": "Categorias",
                             "link": st.column_config.LinkColumn("Link", display_text="abrir")})

# ============================================================================ vazamentos e dark web
UG_SOURCES = {"Sites de vazamento de ransomware": "ransomware", "Canais do Telegram": "telegram",
              "Pastebin (PRO)": "pastebin", "Código no GitHub (token)": "github", "Vazamentos conhecidos (HIBP)": "breaches"}
UG_LABELS = {"ransomware": "Ransomware", "telegram": "Telegram", "pastebin": "Pastebin", "github": "GitHub",
             "breaches": "Vazamento"}


def render_underground(result: dict) -> None:
    s = result.get("summary", {})
    st.caption(f"Nome **{result.get('term')}** · últimos {result.get('days')} dias · varredura em "
               f"{str(result.get('collected_at', ''))[:19].replace('T', ' ')} UTC"
               + (f" · domínios oficiais: {', '.join(result.get('official_domains'))}" if result.get("official_domains") else
                  " · cadastre domínios oficiais na aba de redes sociais para casar vítimas e vazamentos pelo domínio"))
    stat = result.get("sources", {})
    st.markdown("  ".join(f"{SOCIAL_STATUS.get(v.get('status'), '⚪')} {UG_LABELS.get(k, k)} ({v.get('count', 0)})"
                          for k, v in stat.items()))
    pend = [f"{UG_LABELS.get(k, k)}: {v.get('error')}" for k, v in stat.items() if v.get("status") != "ok"]
    if pend:
        st.caption("Fontes não consultadas: " + "; ".join(pend))
    c = st.columns(5)
    kpi(c[0], "Sinais encontrados", s.get("total", 0), f"{s.get('new', 0)} novos desde a última varredura", "#4f8cff")
    kpi(c[1], "Risco alto", s.get("alto", 0), f"{s.get('médio', 0)} de risco médio", "#ff3b5c")
    kpi(c[2], "Ransomware", s.get("ransomware", 0), "citações em sites de extorsão", "#ff8a3d")
    kpi(c[3], "Telegram", s.get("telegram", 0), "mensagens que citam o nome", "#9b5cff")
    kpi(c[4], "Paste, código e vazamentos", s.get("pastebin", 0) + s.get("github", 0) + s.get("breaches", 0),
        "Pastebin, GitHub e HIBP", "#ffb020")
    st.write("")
    items = result.get("items", [])
    if not items:
        st.success("Nenhum sinal encontrado nas fontes consultadas.")
        return
    if any(i["source"] == "ransomware" for i in items):
        st.error("⚠️ O nome aparece em site de extorsão de ransomware. Trate como **alegação de criminosos, não "
                 "confirmada**: acione o processo de resposta a incidentes antes de qualquer comunicação.")
    st.markdown("#### 🚨 Sinais por prioridade")
    for i in items[:15]:
        title = i["title"].replace("[", "(").replace("]", ")")
        link = f"[{title}]({i['link']})" if i.get("link") else title
        when = str(i.get("date") or "")[:10] or "data não informada"
        st.markdown(f'{pill(i["severity"], SEV[i["severity"]])} {"🆕 " if i.get("new") else ""}**{UG_LABELS.get(i["source"])}** · '
                    f'{link}  \n<span class="muted">{when} · {" · ".join(i.get("reasons") or [])}</span>',
                    unsafe_allow_html=True)
        if i.get("text"):
            st.caption(i["text"][:300])
    df = pd.DataFrame(items)
    df["source"] = df["source"].map(lambda v: UG_LABELS.get(v, v))
    df["new"] = df["new"].map(lambda v: "🆕" if v else "")
    df["reasons"] = df["reasons"].apply(lambda r: " · ".join(r) if isinstance(r, list) else "")
    with st.expander(f"📋 Todos os sinais ({len(df)})"):
        st.dataframe(df[["new", "severity", "source", "title", "date", "reasons", "link"]], hide_index=True, height=380, **W,
                     column_config={"new": "", "severity": "Risco", "source": "Fonte", "title": "Sinal", "date": "Data (UTC)",
                                    "reasons": "Motivos", "link": st.column_config.LinkColumn("Link", display_text="abrir")})
    st.download_button("⬇️ Exportar varredura (JSON)", json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
                       f"cti_vazamentos_{safe_name(result.get('term', 'nome'))}.json", "application/json", key="ug_dl")


def render_vulns(result: dict) -> None:
    s = result.get("summary", {})
    st.caption(f"Tecnologias: {', '.join(result.get('technologies', []))} · últimos {result.get('days')} dias")
    stat = result.get("sources", {})
    st.markdown("  ".join(f"{SOCIAL_STATUS.get(v.get('status'), '⚪')} {k} ({v.get('count', 0)})" for k, v in stat.items()))
    c = st.columns(4)
    kpi(c[0], "CVEs encontradas", s.get("total", 0), "nas tecnologias monitoradas", "#4f8cff")
    kpi(c[1], "Exploradas ativamente", s.get("kev", 0), "presentes no CISA KEV", "#ff3b5c")
    kpi(c[2], "Usadas por ransomware", s.get("ransomware", 0), "segundo o CISA KEV", "#ff8a3d")
    kpi(c[3], "Prioridade alta", s.get("alto", 0), "KEV ou EPSS ≥ 50%", "#9b5cff")
    st.write("")
    df = pd.DataFrame(result.get("cves", []))
    if df.empty:
        st.success("Nenhuma CVE nova para as tecnologias no período.")
        return
    df["technologies"] = df["technologies"].apply(lambda t: ", ".join(t) if isinstance(t, list) else "")
    df["reasons"] = df["reasons"].apply(lambda r: " · ".join(r) if isinstance(r, list) else "")
    df["kev"] = df["kev"].map(lambda v: "🔥 sim" if v else "")
    st.dataframe(df[["severity", "cve", "technologies", "cvss", "epss", "kev", "published", "reasons", "description", "link"]],
                 hide_index=True, height=460, **W, column_config={
                     "severity": "Prioridade", "cve": "CVE", "technologies": "Tecnologia", "cvss": "CVSS",
                     "epss": st.column_config.ProgressColumn("EPSS", min_value=0, max_value=1, format="%.2f"),
                     "kev": "KEV", "published": "Publicada (UTC)", "reasons": "Motivos", "description": "Descrição",
                     "link": st.column_config.LinkColumn("NVD", display_text="abrir")})
    st.download_button("⬇️ Exportar CVEs (JSON)", json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8"),
                       "cti_vulnerabilidades_tecnologias.json", "application/json", key="vuln_dl")


def _name_list(title: str, path: str, key: str, label: str, placeholder: str, col: str) -> None:
    with st.form(f"{key}_add", clear_on_submit=True):
        a1, a2 = st.columns([4, 1])
        value = a1.text_input(label, placeholder=placeholder)
        add = a2.form_submit_button("➕ Adicionar", **W)
    if add and (value or "").strip():
        if call("POST", path, json={"name": value.strip()}):
            st.success("Adicionado.")
    rows = (call("GET", path, quiet=True) or {}).get(col, [])
    if not rows:
        st.info(f"Nenhum item em {title.lower()}.")
        return
    st.dataframe(pd.DataFrame(rows), hide_index=True, **W, column_config={"name": title, "created_at": "Adicionado em (UTC)"})
    r1, r2 = st.columns([3, 1])
    rm = r1.selectbox("Remover", [r["name"] for r in rows], key=f"{key}_rm")
    if r2.button("🗑️ Remover", key=f"{key}_rm_btn", **W):
        call("DELETE", path, params={"name": rm})
        st.rerun()


def page_underground(health, sources):
    hero("🕵️ Vazamentos e dark web", "Sites de extorsão de ransomware, canais públicos do Telegram, paste sites, código "
         "público, vazamentos conhecidos e CVEs das tecnologias da empresa. Somente leitura de fontes públicas.")
    if health and not health.get("external_lookups"):
        st.warning("Consultas externas estão **desativadas**. Defina `CTI_EXTERNAL_LOOKUPS=true` no `.env` e reinicie.")
    names = [t["term"] for t in (call("GET", "/api/news/terms", quiet=True) or {}).get("terms", [])]
    t1, t2, t3, t4 = st.tabs(["🔎 Varredura do nome", "🧩 Vulnerabilidades das tecnologias", "📨 Canais do Telegram", "📚 Histórico"])
    with t1:
        src = (call("GET", "/api/underground/sources", quiet=True) or {}).get("sources", {})
        with st.expander("ℹ️ Fontes e configuração"):
            for k, v in src.items():
                st.markdown(f"{'🟢' if v.get('configured') else '🔑'} {v.get('label')}")
            st.caption("Fóruns fechados não são acessados: exigiriam contas, Tor e interação com criminosos. Os sites de "
                       "extorsão (via ransomware.live) e os canais do Telegram cobrem a maior parte desses sinais de forma "
                       "segura. Endereços .onion nunca são acessados.")
        with st.form("ug_form"):
            f1, f2 = st.columns([3, 1])
            sel = f1.selectbox("Nome", names + ["Outro nome…"], key="ug_name")
            other = f1.text_input("Outro nome", placeholder="Usado quando 'Outro nome…' estiver selecionado")
            days = f2.selectbox("Período", [7, 30, 90, 180, 365], index=1, format_func=lambda d: f"{d} dias")
            srcs = st.multiselect("Fontes", list(UG_SOURCES), default=list(UG_SOURCES))
            go = st.form_submit_button("🔎 Varrer vazamentos e dark web", type="primary", **W)
        if go:
            term = (other if sel == "Outro nome…" else sel or "").strip()
            if len(term) < 3:
                st.error("Informe um nome com pelo menos 3 caracteres.")
            else:
                with st.spinner("Consultando sites de vazamento, Telegram, paste e vazamentos conhecidos…"):
                    _news_result("ug_result", call("POST", "/api/underground/search", json={
                        "term": term, "days": int(days), "sources": [UG_SOURCES[s] for s in srcs] or None}))
        if st.session_state.get("ug_result"):
            render_underground(st.session_state["ug_result"])
    with t2:
        st.caption("Cadastre os produtos usados pela empresa. O CTI busca CVEs novas no NVD, marca as exploradas "
                   "ativamente (CISA KEV) e mostra a probabilidade de exploração (EPSS).")
        _name_list("Tecnologia", "/api/underground/tech", "tech", "Tecnologia", "Ex.: Fortinet FortiGate · SAP NetWeaver · VMware ESXi",
                   "technologies")
        v1, v2 = st.columns([1, 3])
        vdays = v1.selectbox("Janela", [7, 30, 60, 120], index=1, format_func=lambda d: f"{d} dias", key="vuln_days")
        if v2.button("🔎 Buscar CVEs das tecnologias", type="primary", key="vuln_go", **W):
            with st.spinner("Consultando NVD, CISA KEV e EPSS…"):
                _news_result("vuln_result", call("GET", "/api/underground/vulns", params={"days": int(vdays)}))
        if st.session_state.get("vuln_result"):
            render_vulns(st.session_state["vuln_result"])
    with t3:
        st.caption("Canais **públicos** do Telegram (ex.: grupos hacktivistas, canais de vazamento e de notícias de "
                   "segurança). O CTI lê a pré-visualização pública de cada canal e procura o nome nas mensagens recentes. "
                   "Nenhuma conta é usada e nada é enviado.")
        _name_list("Canal", "/api/underground/channels", "tg", "@ do canal ou link t.me", "@canal_exemplo  ·  https://t.me/canal_exemplo",
                   "channels")
    with t4:
        h1, h2 = st.columns([2, 1])
        hterm = h1.selectbox("Nome", ["Todos"] + names, key="ug_hist_term")
        hsrc = h2.selectbox("Fonte", ["Todas"] + list(UG_LABELS), format_func=lambda v: UG_LABELS.get(v, v), key="ug_hist_src")
        params = {"limit": 1000}
        if hterm != "Todos":
            params["term"] = hterm
        if hsrc != "Todas":
            params["source"] = hsrc
        hist = pd.DataFrame((call("GET", "/api/underground/history", params=params, quiet=True) or {}).get("items", []))
        if hist.empty:
            st.info("Nenhum sinal salvo ainda.")
        else:
            hist["source"] = hist["source"].map(lambda v: UG_LABELS.get(v, v))
            st.dataframe(hist[["first_seen", "term", "severity", "source", "title", "date", "link"]], hide_index=True, height=480,
                         **W, column_config={"first_seen": "Visto em (UTC)", "term": "Nome", "severity": "Risco",
                                             "source": "Fonte", "title": "Sinal", "date": "Data (UTC)",
                                             "link": st.column_config.LinkColumn("Link", display_text="abrir")})

# ============================================================================ takedown
TD_STATUS_ICON = {"novo": "🆕", "enviado": "📤", "aguardando resposta": "⏳", "removido": "✅", "recusado": "⛔", "reaberto": "🔁"}


def open_takedown(term: str, item: dict, key: str) -> None:
    """Botão para abrir caso de takedown a partir de um item suspeito (perfil, página ou site)."""
    kind = "site" if item.get("kind") == "site" else "profile"
    target = item.get("link") or item.get("handle") or ""
    if kind == "site":
        target = item.get("handle") or target
    ev = [f"Sinais do CTI: {' · '.join(item.get('flags') or [])}" if item.get("flags") else "",
          f"Nome exibido: {item.get('name')}" if item.get("name") else "",
          f"Link: {item.get('link')}" if item.get("link") else "",
          f"Criado em: {str(item.get('created_at'))[:10]}" if item.get("created_at") else "",
          f"Detalhes: {item.get('text')}" if item.get("text") else ""]
    if st.button("🚫 Abrir takedown", key=key):
        with st.spinner("Abrindo caso e buscando contatos de abuso…"):
            case = call("POST", "/api/takedown/cases", json={
                "term": term, "target": target, "kind": kind, "platform": item.get("platform", ""),
                "severity": item.get("severity", "médio"), "evidence": [e for e in ev if e],
                "first_seen": item.get("first_seen") or item.get("created_at"), "source_id": item.get("id")})
        if case:
            st.session_state["td_case"] = case["id"]
            st.success(f"Caso #{case['id']} aberto. Abra a página **🚫 Takedown** para gerar o e-mail.")


def _td_case_view(case_id: int) -> None:
    case = call("GET", f"/api/takedown/cases/{case_id}")
    if not case:
        return
    st.markdown(f"### {TD_STATUS_ICON.get(case['status'], '')} Caso #{case['id']} · {case['target']}")
    st.markdown(f'{pill(case["severity"], SEV.get(case["severity"], "#4f8cff"))} **{case["platform"]}** · nome monitorado '
                f'**{case["term"]}** · status **{case["status"]}** · aberto em {case["created_at"][:10]}', unsafe_allow_html=True)
    c1, c2 = st.columns([1.1, 1])
    with c1:
        st.markdown("#### 📌 Evidências")
        for e in case.get("evidence") or ["Nenhuma evidência registrada."]:
            st.markdown(f"- {e}")
        ct = case.get("contacts") or {}
        if case["kind"] == "site":
            st.markdown("#### 🌐 Registro e hospedagem")
            st.markdown(f"- Domínio: `{ct.get('domain') or '—'}` · registrado em {str(ct.get('registered_at') or '—')[:10]}\n"
                        f"- Registrador: **{ct.get('registrar') or 'não identificado'}**\n"
                        f"- Hospedagem: **{', '.join(ct.get('hosting') or []) or 'não identificada'}**\n"
                        f"- IPs: {', '.join(ct.get('ips') or []) or 'não resolve'}\n"
                        f"- E-mails de abuso: {', '.join(ct.get('abuse_emails') or []) or 'não encontrados'}")
            if ct.get("errors"):
                st.caption("Avisos: " + "; ".join(ct["errors"]))
    with c2:
        st.markdown("#### 📨 Onde denunciar")
        for ch in case.get("channels", []):
            st.markdown(f"- [{ch['label']}]({ch['url']})" if ch.get("url") else f"- {ch['label']}")
        st.markdown("#### 🔄 Atualizar status")
        with st.form(f"td_status_{case_id}"):
            s1, s2 = st.columns([1, 2])
            new = s1.selectbox("Status", list(TD_STATUS_ICON), index=list(TD_STATUS_ICON).index(case["status"]))
            note = s2.text_input("Anotação", placeholder="Ex.: e-mail enviado ao registrador; protocolo 12345")
            if st.form_submit_button("Salvar status", **W):
                call("POST", f"/api/takedown/cases/{case_id}/status", json={"status": new, "note": note})
                st.rerun()
        if case["kind"] == "site" and st.button("🔍 Verificar se o domínio ainda está no ar", key=f"td_re_{case_id}"):
            r = call("POST", f"/api/takedown/cases/{case_id}/recheck")
            if r:
                (st.warning if r["online"] else st.success)(r["note"].capitalize() + ".")
    st.markdown("#### ✉️ E-mail de denúncia")
    tpls = (call("GET", "/api/takedown/templates", quiet=True) or {}).get("templates", [])
    if not tpls:
        st.info("Nenhum template cadastrado. Crie um na aba **Templates de e-mail**.")
    else:
        prefer = [t for t in tpls if t["kind"] == case["kind"]] + [t for t in tpls if t["kind"] != case["kind"]]
        tid = st.selectbox("Template", [t["id"] for t in prefer], format_func=lambda i: next(t["name"] for t in tpls if t["id"] == i),
                           key=f"td_tpl_{case_id}")
        mail = call("GET", f"/api/takedown/cases/{case_id}/email", params={"template_id": tid})
        if mail:
            st.text_input("Para", ", ".join(mail["to"]) or "(use os canais acima)", key=f"td_to_{case_id}_{tid}")
            st.text_input("Assunto", mail["subject"], key=f"td_sub_{case_id}_{tid}")
            st.text_area("Corpo (copie e cole no Outlook)", mail["body"], height=360, key=f"td_body_{case_id}_{tid}")
            b1, b2 = st.columns(2)
            b1.link_button("📧 Abrir no e-mail", mail["mailto"], **W)
            if b2.button("📤 Marcar como enviado", key=f"td_sent_{case_id}", **W):
                call("POST", f"/api/takedown/cases/{case_id}/status",
                     json={"status": "enviado", "note": f"E-mail enviado com o template '{mail['template']}' para {', '.join(mail['to']) or 'canal da plataforma'}"})
                st.rerun()
            if len(mail["body"]) >= 1800:
                st.caption("O corpo é longo para o link de e-mail: o link abre só com destinatário e assunto; cole o corpo copiado acima.")
    with st.expander(f"🕓 Histórico do caso ({len(case.get('events', []))})"):
        for e in case.get("events", []):
            st.markdown(f"- `{e['created_at'][:16].replace('T', ' ')}` **{e['action']}** — {e['note']}")
    st.download_button("⬇️ Exportar caso (JSON)", json.dumps(case, ensure_ascii=False, indent=2).encode("utf-8"),
                       f"cti_takedown_caso_{case_id}.json", "application/json", key=f"td_dl_{case_id}")


def page_takedown(health, sources):
    hero("🚫 Takedown", "Pedidos de remoção de perfis falsos, páginas e sites de phishing: contatos de abuso, evidências, "
         "e-mails a partir de templates e acompanhamento de cada caso. O envio é sempre feito por você.")
    t1, t2, t3, t4 = st.tabs(["📋 Casos", "➕ Novo caso", "✉️ Templates de e-mail", "⚙️ Dados do remetente"])
    with t1:
        f1, f2 = st.columns([1, 2])
        flt = f1.selectbox("Mostrar", ["abertos", "todos"] + list(TD_STATUS_ICON), key="td_flt")
        data = call("GET", "/api/takedown/cases", params={} if flt == "todos" else {"status": flt}, quiet=True) or {}
        cases = data.get("cases", [])
        allc = (call("GET", "/api/takedown/cases", quiet=True) or {}).get("cases", [])
        k = st.columns(4)
        kpi(k[0], "Casos abertos", sum(c["status"] in ("novo", "enviado", "aguardando resposta", "reaberto") for c in allc), "em andamento", "#ff3b5c")
        kpi(k[1], "Aguardando resposta", sum(c["status"] in ("enviado", "aguardando resposta") for c in allc), "denúncias enviadas", "#ffb020")
        kpi(k[2], "Removidos", sum(c["status"] == "removido" for c in allc), "takedowns concluídos", "#3ddc97")
        kpi(k[3], "Recusados", sum(c["status"] == "recusado" for c in allc), "reavaliar ou escalar", "#9b5cff")
        st.write("")
        if not cases:
            st.info("Nenhum caso. Abra um em **Novo caso** ou pelo botão **🚫 Abrir takedown** nas redes sociais.")
        else:
            df = pd.DataFrame(cases)
            df["status"] = df["status"].map(lambda s: f"{TD_STATUS_ICON.get(s, '')} {s}")
            st.dataframe(df[["id", "status", "severity", "platform", "target", "term", "created_at", "updated_at"]], hide_index=True, **W,
                         column_config={"id": "#", "status": "Status", "severity": "Risco", "platform": "Plataforma", "target": "Alvo",
                                        "term": "Nome", "created_at": "Aberto (UTC)", "updated_at": "Atualizado (UTC)"})
            ids = [c["id"] for c in cases]
            cur = st.session_state.get("td_case")
            sel = st.selectbox("Abrir caso", ids, index=ids.index(cur) if cur in ids else 0,
                               format_func=lambda i: next(f"#{c['id']} · {c['target']}" for c in cases if c["id"] == i), key="td_sel")
            st.divider()
            _td_case_view(sel)
    with t2:
        names = [t["term"] for t in (call("GET", "/api/news/terms", quiet=True) or {}).get("terms", [])]
        with st.form("td_new"):
            n1, n2, n3 = st.columns([1.2, 1, 1])
            term = n1.selectbox("Nome monitorado", names or ["—"])
            kind = n2.selectbox("Tipo", ["site", "profile", "post", "paste", "other"], format_func=lambda k: {
                "site": "Site / domínio", "profile": "Perfil ou página", "post": "Publicação", "paste": "Paste / código", "other": "Outro"}[k])
            platform = n3.selectbox("Plataforma", ["Site", "Instagram", "Facebook", "TikTok", "LinkedIn", "X", "YouTube", "Reddit",
                                                   "GitHub", "Bluesky", "Mastodon", "Telegram", "Outro"])
            target = st.text_input("URL, domínio ou perfil", placeholder="empresa-login.com  ·  https://www.instagram.com/perfil_falso")
            sev = st.select_slider("Risco", ["baixo", "médio", "alto"], value="médio")
            evid = st.text_area("Evidências (uma por linha)", placeholder="Usa logotipo e nome da empresa\nPágina pede login e senha")
            go = st.form_submit_button("🚫 Abrir caso de takedown", type="primary", **W)
        if go:
            if not names:
                st.error("Cadastre antes o nome em **Monitoramento de marca**.")
            else:
                with st.spinner("Abrindo caso e buscando contatos de abuso…"):
                    case = call("POST", "/api/takedown/cases", json={"term": term, "target": target.strip(), "kind": kind,
                                                                    "platform": platform, "severity": sev,
                                                                    "evidence": [l.strip() for l in evid.splitlines() if l.strip()]})
                if case:
                    st.session_state["td_case"] = case["id"]
                    st.success(f"Caso #{case['id']} aberto. Veja em **Casos**.")
    with t3:
        tdata = call("GET", "/api/takedown/templates", quiet=True) or {}
        tpls, variables = tdata.get("templates", []), tdata.get("variables", {})
        st.caption("Os templates ficam salvos no banco local. Use as variáveis entre chaves; elas são preenchidas com os dados "
                   "do caso e do remetente quando o e-mail é gerado.")
        with st.expander("📖 Variáveis disponíveis"):
            st.markdown("\n".join(f"- `{{{k}}}` — {v}" for k, v in variables.items()))
        opts = [None] + [t["id"] for t in tpls]
        pick = st.selectbox("Template", opts, format_func=lambda i: "➕ Novo template" if i is None else next(t["name"] for t in tpls if t["id"] == i),
                            key="td_tpl_pick")
        cur = next((t for t in tpls if t["id"] == pick), {"name": "", "subject": "", "body": "", "lang": "pt", "kind": "site"})
        with st.form(f"td_tpl_form_{pick}"):
            e1, e2, e3 = st.columns([2, 1, 1])
            name = e1.text_input("Nome do template", cur["name"])
            lang = e2.selectbox("Idioma", ["pt", "en", "es"], index=["pt", "en", "es"].index(cur["lang"]))
            kind = e3.selectbox("Usado para", ["site", "profile", "post", "paste", "other"],
                                index=["site", "profile", "post", "paste", "other"].index(cur["kind"]))
            subject = st.text_input("Assunto", cur["subject"])
            body = st.text_area("Corpo do e-mail", cur["body"], height=380)
            s1, s2 = st.columns(2)
            save = s1.form_submit_button("💾 Salvar template", type="primary", **W)
            delete = s2.form_submit_button("🗑️ Excluir template", **W) if pick else False
        if save:
            if call("POST", "/api/takedown/templates", json={"id": pick, "name": name, "subject": subject, "body": body,
                                                           "lang": lang, "kind": kind}):
                st.success("Template salvo.")
                st.rerun()
        if delete:
            call("DELETE", f"/api/takedown/templates/{pick}")
            st.rerun()
    with t4:
        cfg = call("GET", "/api/takedown/settings", quiet=True) or {}
        st.caption("Esses dados preenchem as variáveis {empresa}, {site_oficial}, {remetente}, {cargo}, {email_contato} e {telefone}.")
        with st.form("td_settings"):
            a1, a2 = st.columns(2)
            vals = {"empresa": a1.text_input("Empresa", cfg.get("empresa", "")),
                    "site_oficial": a2.text_input("Site oficial", cfg.get("site_oficial", ""), placeholder="https://www.empresa.com.br"),
                    "remetente": a1.text_input("Seu nome", cfg.get("remetente", "")),
                    "cargo": a2.text_input("Cargo", cfg.get("cargo", "")),
                    "email_contato": a1.text_input("E-mail de contato", cfg.get("email_contato", "")),
                    "telefone": a2.text_input("Telefone", cfg.get("telefone", ""))}
            if st.form_submit_button("💾 Salvar", type="primary", **W):
                if call("POST", "/api/takedown/settings", json=vals):
                    st.success("Dados do remetente salvos.")

# ============================================================================ alertas oficiais e contexto da internet
ALERT_LABELS = {"certbr": "CERT.br", "ctir": "CTIR Gov", "cisc": "CISC Gov.br", "certeu": "CERT-EU", "cvenow": "cve.now"}


def page_alerts(health, sources):
    hero("📡 Alertas e contexto", "Alertas oficiais de CERT.br, CTIR Gov, CISC, CERT-EU e CVEs críticos do cve.now, cruzados com as "
         "tecnologias da empresa, e quedas e ataques na internet por país (IODA e Cloudflare Radar).")
    if health and not health.get("external_lookups"):
        st.warning("Consultas externas estão **desativadas**. Defina `CTI_EXTERNAL_LOOKUPS=true` no `.env` e reinicie.")
    t1, t2 = st.tabs(["🛎️ Alertas oficiais", "🌍 Internet: quedas e ataques"])
    with t1:
        a1, a2 = st.columns([3, 1])
        pick = a1.multiselect("Fontes", list(ALERT_LABELS), default=list(ALERT_LABELS), format_func=lambda k: ALERT_LABELS[k],
                              key="al_src")
        if a2.button("🔄 Atualizar alertas", type="primary", key="al_go", **W):
            with st.spinner("Lendo alertas oficiais…"):
                _news_result("alerts_result", call("GET", "/api/alerts", params={"sources": ",".join(pick)}))
        res = st.session_state.get("alerts_result")
        if not res:
            st.info("Clique em **Atualizar alertas**. Cadastre as tecnologias da empresa em **Vazamentos e dark web → "
                    "Vulnerabilidades** para destacar os alertas que afetam vocês.")
        else:
            stt = res.get("sources", {})
            st.markdown("  ".join(f"{'🟢' if v.get('status') == 'ok' else '🔴'} {ALERT_LABELS.get(k, k)} ({v.get('count', 0)})"
                                  for k, v in stt.items()))
            errs = [f"{ALERT_LABELS.get(k, k)}: {v.get('error')} ({v.get('url')})" for k, v in stt.items() if v.get("status") != "ok"]
            if errs:
                st.caption("Fontes com falha (ajuste o endereço com CTI_ALERT_URL_<FONTE> no .env se mudou): " + "; ".join(errs))
            sm = res.get("summary", {})
            k = st.columns(4)
            kpi(k[0], "Alertas", res.get("total", 0), "nas fontes selecionadas", "#4f8cff")
            kpi(k[1], "Críticos", sm.get("alto", 0), "crítico, explorado ou zero-day", "#ff3b5c")
            kpi(k[2], "Afetam suas tecnologias", sm.get("com_tecnologia", 0), "pelas tecnologias cadastradas", "#ff8a3d")
            kpi(k[3], "CVEs citadas", sm.get("cves", 0), "distintas", "#9b5cff")
            st.write("")
            items = res.get("items", [])
            mine = [i for i in items if i.get("technologies")]
            if mine:
                st.markdown("#### 🎯 Alertas que citam as tecnologias da empresa")
                for i in mine[:10]:
                    t = i["title"].replace("[", "(").replace("]", ")")
                    head = f"[{t}]({i['link']})" if i.get("link") else t
                    st.markdown(f'{pill(i["severity"], SEV[i["severity"]])} **{i["source_label"]}** · {head}  \n'
                                f'<span class="muted">{", ".join(i["technologies"])} · {", ".join(i["cves"]) or "sem CVE no título"}</span>',
                                unsafe_allow_html=True)
            df = pd.DataFrame(items)
            if not df.empty:
                df["cves"] = df["cves"].apply(lambda c: ", ".join(c) if isinstance(c, list) else "")
                df["technologies"] = df["technologies"].apply(lambda c: ", ".join(c) if isinstance(c, list) else "")
                st.dataframe(df[["published", "severity", "source_label", "title", "cves", "technologies", "link"]], hide_index=True,
                             height=460, **W, column_config={"published": "Data (UTC)", "severity": "Prioridade", "source_label": "Fonte",
                                                             "title": "Alerta", "cves": "CVEs", "technologies": "Suas tecnologias",
                                                             "link": st.column_config.LinkColumn("Link", display_text="abrir")})
                st.download_button("⬇️ Exportar alertas (JSON)", json.dumps(res, ensure_ascii=False, indent=2).encode("utf-8"),
                                   "cti_alertas.json", "application/json", key="al_dl")
    with t2:
        b1, b2, b3 = st.columns([1, 1, 1])
        country = b1.text_input("País (2 letras)", "BR", max_chars=2, key="net_cc")
        days = b2.selectbox("Período", [1, 7, 14, 28], index=1, format_func=lambda d: f"{d} dia(s)", key="net_days")
        if b3.button("🔄 Consultar", type="primary", key="net_go", **W):
            with st.spinner("Consultando IODA e Cloudflare Radar…"):
                _news_result("net_result", call("GET", "/api/internet", params={"country": country.upper(), "days": int(days)}))
        res = st.session_state.get("net_result")
        if not res:
            st.info("Mostra quedas de conectividade (IODA, sem chave) e quedas e ataques DDoS (Cloudflare Radar, token gratuito "
                    "em Configurações). Útil para saber se um problema é seu, do provedor ou da internet no país.")
        else:
            stt = res.get("sources", {})
            st.markdown("  ".join(f"{SOCIAL_STATUS.get(v.get('status'), '⚪')} {k} ({v.get('count', 0)})" for k, v in stt.items()))
            pend = [f"{k}: {v.get('error')}" for k, v in stt.items() if v.get("status") != "ok"]
            if pend:
                st.caption("; ".join(pend))
            ev = pd.DataFrame(res.get("events", []))
            k = st.columns(3)
            kpi(k[0], "Eventos de queda", len(ev), f"{res.get('country')} · {res.get('days')} dias", "#ff8a3d")
            kpi(k[1], "IODA", stt.get("ioda", {}).get("count", 0), "quedas detectadas", "#4f8cff")
            kpi(k[2], "Cloudflare Radar", stt.get("cloudflare", {}).get("count", 0), "quedas anotadas", "#9b5cff")
            st.write("")
            if ev.empty:
                st.success("Nenhuma queda registrada no período.")
            else:
                st.dataframe(ev[["start", "source", "where", "duration_min", "detail", "link"]], hide_index=True, **W, column_config={
                    "start": "Início (UTC)", "source": "Fonte", "where": "Onde", "duration_min": "Duração (min)", "detail": "Detalhe",
                    "link": st.column_config.LinkColumn("Link", display_text="abrir")})
            att = res.get("attacks") or {}
            if att.get("layer3_protocol") or att.get("layer7_mitigation"):
                st.markdown("#### 🛡️ Ataques DDoS (Cloudflare Radar)")
                c1, c2 = st.columns(2)
                for col, key, title in ((c1, "layer3_protocol", "Camada 3/4 por protocolo (%)"), (c2, "layer7_mitigation", "Camada 7 por mitigação (%)")):
                    data = pd.DataFrame([{"Item": kk, "%": float(v)} for kk, v in (att.get(key) or {}).items()
                                         if str(v).replace(".", "", 1).isdigit()])
                    with col:
                        st.markdown(f"**{title}**")
                        if not data.empty:
                            st.altair_chart(themed(alt.Chart(data).mark_bar(cornerRadiusEnd=4, color="#ff8a3d").encode(
                                x="%:Q", y=alt.Y("Item:N", sort="-x", title=None), tooltip=["Item", "%"]).properties(height=220)), **W)

# ============================================================================ feeds públicos
@st.cache_data(ttl=3600, show_spinner=False)
def kev_df() -> pd.DataFrame:
    response = requests.get(CISA_KEV, timeout=30, headers={"User-Agent": "CTI-Dashboard"})
    response.raise_for_status()
    df = pd.DataFrame(response.json().get("vulnerabilities", []))
    df["dateAdded"] = pd.to_datetime(df["dateAdded"], errors="coerce")
    df["dueDate"] = pd.to_datetime(df["dueDate"], errors="coerce")
    return df


@st.cache_data(ttl=86400, show_spinner=False)
def mitre_df() -> pd.DataFrame:
    response = requests.get(MITRE, timeout=120, headers={"User-Agent": "CTI-Dashboard"})
    response.raise_for_status()
    rows = []
    for obj in response.json().get("objects", []):
        if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        ext = next((r.get("external_id") for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        tactics = [p.get("phase_name", "").replace("-", " ").title() for p in obj.get("kill_chain_phases", [])]
        rows.append({"ID": ext, "Técnica": obj.get("name"), "Táticas": ", ".join(tactics),
                     "Plataformas": ", ".join(obj.get("x_mitre_platforms", [])), "Subtécnica": "." in ext,
                     "URL": f"https://attack.mitre.org/techniques/{ext.replace('.', '/')}/"})
    return pd.DataFrame(rows).sort_values("ID")


def kev_or_none():
    try:
        return kev_df()
    except Exception:  # noqa: BLE001 - feed opcional
        return None


# ============================================================================ páginas
def page_overview(health, sources):
    hero("🛡️ Central de Threat Intelligence",
         f"Visão consolidada de investigações, risco e ameaças exploradas · {datetime.now().strftime('%d/%m/%Y %H:%M')}")
    data = call("GET", "/api/stats?days=30") or {}
    by_v = data.get("by_verdict", {})
    kev = kev_or_none()
    active = sum(1 for s in (sources or {}).get("sources", []) if s.get("configured"))
    total_src = len((sources or {}).get("sources", [])) or 14
    c = st.columns(5)
    kpi(c[0], "IOCs investigados", data.get("total", 0), f"{data.get('last_7_days', 0)} nos últimos 7 dias", "#4f8cff")
    kpi(c[1], "Risco alto", by_v.get("alto", 0), f"{by_v.get('médio', 0)} de risco médio", "#ff3b5c")
    kpi(c[2], "Fontes disponíveis", f"{active}/{total_src}",
        "consultas externas ativas" if health and health.get("external_lookups") else "consultas externas desativadas", "#3ddc97")
    if kev is not None:
        kev30 = int((kev["dateAdded"] >= pd.Timestamp.now() - pd.Timedelta(days=30)).sum())
        ransom = int((kev.get("knownRansomwareCampaignUse", pd.Series(dtype=str)) == "Known").sum())
    else:
        kev30, ransom = "—", "—"
    kpi(c[3], "Novas CVEs exploradas", kev30, "CISA KEV · últimos 30 dias", "#ff8a3d")
    kpi(c[4], "Perguntas ao agente", data.get("agent_questions", 0), f"modo {health.get('ai_mode', '—') if health else '—'}", "#9b5cff")
    st.write("")

    left, right = st.columns([1.7, 1])
    with left:
        st.markdown("#### 📈 Investigações nos últimos 30 dias")
        tl = pd.DataFrame(data.get("timeline", []))
        if tl.empty:
            st.info("Nenhuma investigação no período. Comece em **Análise de IOC**.")
        else:
            tl["day"] = pd.to_datetime(tl["day"])
            ch = alt.Chart(tl).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
                x=alt.X("day:T", title=None), y=alt.Y("count:Q", title="IOCs"),
                color=alt.Color("verdict:N", title="Risco", scale=alt.Scale(domain=VERDICTS, range=VERDICT_COLORS)),
                tooltip=[alt.Tooltip("day:T", title="Dia"), alt.Tooltip("verdict:N", title="Risco"),
                         alt.Tooltip("count:Q", title="Qtd")]).properties(height=290)
            st.altair_chart(themed(ch), **W)
    with right:
        st.markdown("#### 🎯 Distribuição de risco")
        dv = pd.DataFrame([{"verdict": k, "count": v} for k, v in by_v.items()])
        if not dv.empty:
            donut = alt.Chart(dv).mark_arc(innerRadius=72, cornerRadius=4).encode(
                theta="count:Q", color=alt.Color("verdict:N", title=None,
                                                 scale=alt.Scale(domain=VERDICTS, range=VERDICT_COLORS)),
                tooltip=["verdict", "count"]).properties(height=290)
            st.altair_chart(themed(donut), **W)

    left, mid, right = st.columns([1.3, 0.7, 1.1])
    with left:
        st.markdown("#### 🚨 Indicadores prioritários")
        top = pd.DataFrame(data.get("top", []))
        if not top.empty:
            top["indicator_type"] = top["indicator_type"].map(lambda t: TYPE_LABELS.get(t, t))
            st.dataframe(top[["id", "indicator", "indicator_type", "score", "verdict"]], hide_index=True, **W,
                         column_config={"id": "#", "indicator": "Indicador", "indicator_type": "Tipo", "verdict": "Risco",
                                        "score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")})
    with mid:
        st.markdown("#### 🧩 Por tipo")
        bt = pd.DataFrame([{"Tipo": TYPE_LABELS.get(k, k), "Qtd": v} for k, v in data.get("by_type", {}).items()])
        if not bt.empty:
            st.altair_chart(themed(alt.Chart(bt).mark_bar(cornerRadiusEnd=4, color="#4f8cff").encode(
                x=alt.X("Qtd:Q", title=None), y=alt.Y("Tipo:N", sort="-x", title=None), tooltip=["Tipo", "Qtd"])
                .properties(height=260)), **W)
    with right:
        st.markdown("#### 🔥 Últimas CVEs exploradas")
        if kev is not None:
            recent = kev.sort_values("dateAdded", ascending=False).head(8)
            st.dataframe(recent[["cveID", "vendorProject", "product", "dateAdded"]], hide_index=True, **W,
                         column_config={"cveID": "CVE", "vendorProject": "Fabricante", "product": "Produto",
                                        "dateAdded": st.column_config.DateColumn("Incluída", format="DD/MM/YYYY")})
        else:
            st.warning("Feed CISA KEV indisponível (verifique internet/proxy).")


def page_analyze(health, sources):
    hero("🔎 Análise de IOC", "IP, domínio, URL, hash (MD5/SHA1/SHA256) ou CVE, inclusive defanged (hxxp://, exemplo[.]com), "
         "até 20 por vez. Hashes são verificados no Hybrid Analysis e no MalwareBazaar, com a família e as amostras relacionadas.")
    if health and not health.get("external_lookups"):
        st.warning("Consultas externas estão **desativadas**. A análise usará apenas a classificação local. "
                   "Para ativar, defina `CTI_EXTERNAL_LOOKUPS=true` no arquivo `.env` e reinicie.")
    if sources and sources.get("vault_initialized") and not sources.get("vault_unlocked"):
        st.info("🔒 O cofre está bloqueado nesta execução da API. Entre em **Configurações** com a senha "
                "administrativa para liberar as chaves das fontes.")
    tab_ioc, tab_mb = st.tabs(["🔎 Investigar IOC", "🦠 Famílias e amostras (MalwareBazaar)"])
    with tab_mb:
        bazaar_explorer(health, sources)
    with tab_ioc:
        _analyze_form()


def _analyze_form() -> None:
    with st.form("analyze"):
        raw = st.text_area("Indicadores (um por linha)", height=120, placeholder="185.220.101.47\nexemplo[.]com\nCVE-2024-3094")
        go = st.form_submit_button("⚡ Investigar", type="primary", **W)
    if go:
        items = [line.strip() for line in (raw or "").splitlines() if line.strip()][:20]
        results, progress = [], st.progress(0.0, text="Consultando fontes…")
        for i, item in enumerate(items, 1):
            result = call("POST", "/api/ioc/analyze", quiet=True, json={"indicator": item})
            if result:
                results.append(result)
            else:
                st.warning(f"`{item[:120]}` não foi analisado: indicador não reconhecido ou API indisponível.")
            progress.progress(i / max(len(items), 1), text=f"{i}/{len(items)} indicadores analisados")
        progress.empty()
        st.session_state["last_results"] = results
        if results:
            st.session_state["agent_investigation"] = results[-1].get("investigation_id")
    results = st.session_state.get("last_results", [])
    if len(results) > 1:
        summary = pd.DataFrame([{"Indicador": r["indicator"]["value"], "Tipo": TYPE_LABELS.get(r["indicator"]["type"]),
                                 "Score": r["risk"]["score"], "Risco": r["risk"]["verdict"]} for r in results])
        st.dataframe(summary.sort_values("Score", ascending=False), hide_index=True, **W, column_config={
            "Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")})
    for result in sorted(results, key=lambda r: r["risk"]["score"], reverse=True):
        render_investigation(result)


def page_correlate(health, sources):
    hero("🔗 Correlação de eventos", "Cruze IOCs com eventos exportados de EDR, firewall, proxy, DNS ou SIEM "
         "(JSON ou CSV). Processamento local, nada é enviado para fora.")
    left, right = st.columns([1, 1])
    with left:
        use_hist = st.toggle("Incluir IOCs de risco médio/alto do histórico", value=True)
        hist_iocs = []
        if use_hist:
            items = call("GET", "/api/investigations?limit=500", quiet=True) or []
            hist_iocs = sorted({i["indicator"] for i in items if i.get("verdict") in ("alto", "médio")})
            st.caption(f"{len(hist_iocs)} IOCs do histórico serão incluídos.")
        manual = st.text_area("IOCs adicionais (um por linha)", height=140)
    with right:
        uploaded = st.file_uploader("Arquivo de eventos", type=["json", "csv"])
        st.caption("JSON: lista de objetos (ou {\"events\": [...]}) · CSV com cabeçalho.")
    indicators = "\n".join(dict.fromkeys([*hist_iocs, *[l.strip() for l in (manual or "").splitlines() if l.strip()]]))
    if st.button("🔗 Correlacionar", type="primary", disabled=not (indicators and uploaded), **W) and indicators and uploaded:
        result = call("POST", "/api/correlate/upload", data={"indicators": indicators},
                      files={"file": (uploaded.name, uploaded.getvalue(), uploaded.type or "application/octet-stream")})
        if result:
            st.session_state["corr"] = result
    result = st.session_state.get("corr")
    if not result:
        return
    matches = result.get("matches", [])
    if result.get("ignored"):
        st.info(f"{len(result['ignored'])} linha(s) ignorada(s) por não serem IOCs válidos: " + ", ".join(result["ignored"][:10]))
    c = st.columns(3)
    kpi(c[0], "Eventos analisados", result.get("events", "—"), "no arquivo enviado", "#4f8cff")
    kpi(c[1], "Correspondências", result.get("count", 0), "IOC encontrado em evento", "#ff3b5c" if matches else "#3ddc97")
    kpi(c[2], "IOCs distintos", len({m["indicator"]["value"] for m in matches}), "com ocorrência", "#9b5cff")
    st.write("")
    if matches:
        df = pd.DataFrame([{"Evento": m["event_index"], "Campo": m["field"], "IOC": m["indicator"]["value"],
                            "Tipo": TYPE_LABELS.get(m["indicator"]["type"], m["indicator"]["type"]),
                            "Origem": m.get("source")} for m in matches])
        l, r = st.columns([2, 1])
        l.dataframe(df, hide_index=True, height=380, **W)
        top = df["IOC"].value_counts().head(10).reset_index()
        top.columns = ["IOC", "Ocorrências"]
        r.altair_chart(themed(alt.Chart(top).mark_bar(cornerRadiusEnd=4, color="#ff3b5c").encode(
            x="Ocorrências:Q", y=alt.Y("IOC:N", sort="-x", title=None), tooltip=["IOC", "Ocorrências"]).properties(height=360)), **W)
        st.download_button("⬇️ Exportar correlação (JSON)", json.dumps(result, ensure_ascii=False, indent=2),
                           "cti_correlacao.json", "application/json")
        st.warning("Correspondência indica contato com o indicador, não comprometimento. Valide horário e contexto.")
    else:
        st.success("Nenhuma correspondência encontrada.")


def page_agent(health, sources):
    mode = (health or {}).get("ai_mode", "local")
    hero("🤖 Agente de IA", f"Investigação assistida com base nas evidências registradas · modo **{mode}** "
         f"({'envia contexto sanitizado ao provedor configurado' if mode == 'external' else 'nenhum dado sai do ambiente'}).")
    items = call("GET", "/api/investigations?limit=200", quiet=True) or []
    options = {0: "Sem investigação associada"}
    options.update({i["id"]: f"#{i['id']} · {i['indicator']} · risco {i['verdict']} ({i['score']})" for i in items})
    current = st.session_state.get("agent_investigation") or 0
    keys = list(options)
    inv_id = st.selectbox("Investigação de contexto", keys, index=keys.index(current) if current in keys else 0,
                          format_func=lambda k: options[k])
    st.session_state["agent_investigation"] = inv_id
    history = st.session_state.setdefault("chat", [])
    if st.button("🧹 Limpar conversa"):
        history.clear()
    for msg in history:
        with st.chat_message(msg["role"], avatar="🧑‍💻" if msg["role"] == "user" else "🛡️"):
            st.markdown(msg["content"])
    question = st.chat_input("Pergunte ao agente — ex.: quais evidências devo validar primeiro?")
    if question:
        history.append({"role": "user", "content": question})
        with st.chat_message("user", avatar="🧑‍💻"):
            st.markdown(question)
        with st.chat_message("assistant", avatar="🛡️"):
            with st.spinner("Analisando evidências…"):
                result = call("POST", "/api/agent/chat", json={"question": question, "investigation_id": int(inv_id) or None})
            answer = result["answer"] if result else "Não foi possível obter resposta do agente."
            st.markdown(answer)
            if result:
                st.caption(f"Modo: {result['mode']} · Dados enviados externamente: {'sim' if result['external_data_sent'] else 'não'}")
        history.append({"role": "assistant", "content": answer})


def page_kev(health, sources):
    hero("🚨 Vulnerabilidades exploradas", "Catálogo CISA Known Exploited Vulnerabilities, com filtros e tendências.")
    kev = kev_or_none()
    if kev is None:
        st.warning("Feed indisponível. Verifique internet, DNS e proxy.")
        return
    f1, f2, f3, f4 = st.columns([2, 2, 1.2, 1.1])
    term = f1.text_input("Buscar CVE, produto ou descrição")
    vendors = f2.multiselect("Fabricantes", sorted(kev["vendorProject"].dropna().unique()))
    period = f3.selectbox("Período", ["Tudo", "7 dias", "30 dias", "90 dias", "1 ano"], index=2)
    ransom_only = f4.toggle("Só ransomware")
    df = kev
    if term:
        cols = [c for c in ["cveID", "vendorProject", "product", "vulnerabilityName", "shortDescription"] if c in df]
        df = df[df[cols].astype(str).agg(" ".join, axis=1).str.contains(term, case=False, regex=False)]
    if vendors:
        df = df[df["vendorProject"].isin(vendors)]
    days = {"7 dias": 7, "30 dias": 30, "90 dias": 90, "1 ano": 365}.get(period)
    if days:
        df = df[df["dateAdded"] >= pd.Timestamp.now() - pd.Timedelta(days=days)]
    has_ransom = "knownRansomwareCampaignUse" in df
    if ransom_only and has_ransom:
        df = df[df["knownRansomwareCampaignUse"] == "Known"]
    c = st.columns(4)
    kpi(c[0], "CVEs filtradas", len(df), f"de {len(kev)} no catálogo", "#4f8cff")
    kpi(c[1], "Fabricantes", df["vendorProject"].nunique(), "distintos", "#9b5cff")
    kpi(c[2], "Prazo CISA vencido", int((df["dueDate"] < pd.Timestamp.now()).sum()), "referência federal EUA", "#ff8a3d")
    kpi(c[3], "Ligadas a ransomware", int((df["knownRansomwareCampaignUse"] == "Known").sum()) if has_ransom else 0,
        "uso conhecido", "#ff3b5c")
    st.write("")
    l, r = st.columns(2)
    with l:
        st.markdown("#### Top fabricantes")
        top = df["vendorProject"].value_counts().head(12).reset_index()
        top.columns = ["Fabricante", "CVEs"]
        st.altair_chart(themed(alt.Chart(top).mark_bar(cornerRadiusEnd=4, color="#4f8cff").encode(
            x="CVEs:Q", y=alt.Y("Fabricante:N", sort="-x", title=None), tooltip=["Fabricante", "CVEs"]).properties(height=320)), **W)
    with r:
        st.markdown("#### Inclusões por mês (catálogo completo)")
        m = kev.dropna(subset=["dateAdded"]).set_index("dateAdded").resample("MS").size().reset_index(name="CVEs").tail(24)
        st.altair_chart(themed(alt.Chart(m).mark_area(line={"color": "#9b5cff"}, color="#9b5cff", opacity=0.35).encode(
            x=alt.X("dateAdded:T", title=None), y="CVEs:Q", tooltip=["dateAdded:T", "CVEs"]).properties(height=320)), **W)
    show = df.sort_values("dateAdded", ascending=False).head(500).assign(NVD=lambda x: "https://nvd.nist.gov/vuln/detail/" + x["cveID"])
    cols = ["cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "dueDate", "knownRansomwareCampaignUse", "NVD"]
    st.dataframe(show[[c for c in cols if c in show]], hide_index=True, height=420, **W, column_config={
        "cveID": "CVE", "vendorProject": "Fabricante", "product": "Produto", "vulnerabilityName": "Vulnerabilidade",
        "dateAdded": st.column_config.DateColumn("Incluída", format="DD/MM/YYYY"),
        "dueDate": st.column_config.DateColumn("Prazo CISA", format="DD/MM/YYYY"),
        "knownRansomwareCampaignUse": "Ransomware", "NVD": st.column_config.LinkColumn("NVD", display_text="abrir")})
    st.download_button("⬇️ Exportar seleção (JSON)", show.to_json(orient="records", date_format="iso", force_ascii=False),
                       "cti_kev.json", "application/json")
    st.caption("Exploração conhecida não significa que o seu ambiente esteja vulnerável; valide inventário e versões.")


def page_mitre(health, sources):
    hero("🧭 MITRE ATT&CK Enterprise", "Explore técnicas por tática e plataforma para classificar investigações.")
    if not st.session_state.get("mitre_loaded"):
        if not st.button("Carregar catálogo ATT&CK (arquivo grande, cache de 24h)", type="primary"):
            return
        st.session_state["mitre_loaded"] = True
    try:
        with st.spinner("Carregando ATT&CK…"):
            df = mitre_df()
    except Exception as exc:  # noqa: BLE001
        st.warning(f"Não foi possível carregar o ATT&CK: {type(exc).__name__}.")
        return
    tactics = sorted({t.strip() for v in df["Táticas"] for t in v.split(",") if t.strip()})
    platforms = sorted({p.strip() for v in df["Plataformas"] for p in v.split(",") if p.strip()})
    f1, f2, f3, f4 = st.columns([2, 2, 2, 1])
    term = f1.text_input("Buscar ID ou técnica")
    tsel = f2.multiselect("Táticas", tactics)
    psel = f3.multiselect("Plataformas", platforms)
    subs = f4.toggle("Subtécnicas", value=True)
    view = df if subs else df[~df["Subtécnica"]]
    if term:
        view = view[view[["ID", "Técnica"]].astype(str).agg(" ".join, axis=1).str.contains(term, case=False, regex=False)]
    if tsel:
        view = view[view["Táticas"].apply(lambda v: any(t in v for t in tsel))]
    if psel:
        view = view[view["Plataformas"].apply(lambda v: any(p in v for p in psel))]
    counts = view.assign(T=view["Táticas"].str.split(", ")).explode("T").groupby("T").size().reset_index(name="Técnicas")
    st.altair_chart(themed(alt.Chart(counts).mark_bar(cornerRadiusEnd=4, color="#3ddc97").encode(
        x="Técnicas:Q", y=alt.Y("T:N", sort="-x", title=None), tooltip=["T", "Técnicas"]).properties(height=340)), **W)
    st.dataframe(view.drop(columns=["Subtécnica"]), hide_index=True, height=420, **W,
                 column_config={"URL": st.column_config.LinkColumn("Referência", display_text="abrir")})


def page_history(health, sources):
    hero("📚 Histórico de investigações", "Pesquise, filtre, abra os detalhes e exporte em JSON.")
    items = call("GET", "/api/investigations?limit=500") or []
    if not items:
        st.info("Nenhuma investigação registrada.")
        return
    df = pd.DataFrame(items)
    df["created_at"] = pd.to_datetime(df["created_at"], utc=True, errors="coerce").dt.tz_convert("America/Sao_Paulo").dt.tz_localize(None)
    df["tipo"] = df["indicator_type"].map(lambda t: TYPE_LABELS.get(t, t))
    f1, f2, f3 = st.columns([2, 2, 2])
    term = f1.text_input("Buscar indicador")
    types = f2.multiselect("Tipo", sorted(df["tipo"].dropna().unique()))
    levels = f3.multiselect("Risco", VERDICTS)
    view = df
    if term:
        view = view[view["indicator"].str.contains(term, case=False, regex=False)]
    if types:
        view = view[view["tipo"].isin(types)]
    if levels:
        view = view[view["verdict"].isin(levels)]
    st.dataframe(view[["id", "created_at", "indicator", "tipo", "score", "verdict"]], hide_index=True, height=380, **W,
                 column_config={"id": "#", "created_at": st.column_config.DatetimeColumn("Data", format="DD/MM/YYYY HH:mm"),
                                "indicator": "Indicador", "tipo": "Tipo", "verdict": "Risco",
                                "score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d")})
    st.download_button("⬇️ Exportar lista filtrada (JSON)",
                       view.drop(columns=["tipo"]).to_json(orient="records", date_format="iso", force_ascii=False),
                       "cti_investigacoes.json", "application/json")
    st.markdown("#### Detalhes")
    pick = st.selectbox("Abrir investigação", view["id"].tolist(),
                        format_func=lambda i: f"#{i} · {df.loc[df['id'] == i, 'indicator'].iloc[0]}")
    if pick:
        item = call("GET", f"/api/investigations/{int(pick)}")
        if item:
            render_investigation({"investigation_id": item["id"],
                                  "indicator": {"value": item["indicator"], "type": item["indicator_type"]},
                                  "risk": {"score": item["score"], "verdict": item["verdict"], "reasons": [item["summary"]],
                                           "disclaimer": ""},
                                  "evidence": item.get("evidence", {})})


def page_settings(health, sources):
    hero("🔑 Configurações e cofre de credenciais", "Chaves criptografadas em repouso. A senha administrativa e "
         "os valores das chaves nunca são armazenados em texto nem exibidos.")
    c = st.columns(4)
    kpi(c[0], "API", (health or {}).get("status", "offline").upper(), f"versão {(health or {}).get('version', '—')}",
        "#3ddc97" if health else "#ff3b5c")
    kpi(c[1], "Consultas externas", "Ativas" if (health or {}).get("external_lookups") else "Desativadas",
        "CTI_EXTERNAL_LOOKUPS no .env", "#4f8cff")
    kpi(c[2], "Cofre", "Desbloqueado" if (sources or {}).get("vault_unlocked") else "Bloqueado",
        "inicializado" if (sources or {}).get("vault_initialized") else "não inicializado", "#9b5cff")
    kpi(c[3], "Agente de IA", (health or {}).get("ai_mode", "—"), "CTI_AI_MODE no .env", "#ff8a3d")
    st.write("")
    vault_status = call("GET", "/api/admin/vault/status")
    token = st.session_state.get("admin_token", "")
    if vault_status and not vault_status.get("initialized"):
        st.warning("Cofre ainda não inicializado. Crie uma senha administrativa forte (mínimo de 12 caracteres).")
        with st.form("init_vault"):
            p1 = st.text_input("Nova senha administrativa", type="password")
            p2 = st.text_input("Confirmar senha", type="password")
            ok = st.form_submit_button("Inicializar cofre", type="primary")
        if ok:
            if not p1 or p1 != p2:
                st.error("As senhas não conferem.")
            else:
                result = call("POST", "/api/admin/vault/initialize", json={"password": p1})
                if result:
                    st.session_state["admin_token"] = result["admin_token"]
                    st.rerun()
        return
    if not token:
        with st.form("login"):
            password = st.text_input("Senha administrativa", type="password")
            ok = st.form_submit_button("🔓 Entrar como administrador", type="primary")
        if ok and password:
            result = call("POST", "/api/admin/login", json={"password": password})
            if result:
                st.session_state["admin_token"] = result["admin_token"]
                st.rerun()
        st.caption("A sessão administrativa expira após 15 minutos sem uso. Ao entrar, o cofre é liberado para as consultas.")
        return
    headers = {"X-Admin-Token": token}
    secrets = call("GET", "/api/admin/secrets", headers=headers, quiet=True)
    if secrets is None:
        st.session_state.pop("admin_token", None)
        st.warning("Sessão administrativa expirada. Entre novamente.")
        return
    st.markdown("#### Credenciais das fontes")
    cols = st.columns(3)
    for i, s in enumerate(secrets):
        ok = s["configured"]
        upd = (s.get("updated_at") or "")[:16].replace("T", " ")
        cols[i % 3].markdown(
            f'<div class="src"><h4>{"🟢" if ok else "⚪"} {s["label"]}</h4><div class="st">{s["name"]}</div>'
            f'<div class="hl">{"Configurada " + s["masked"] if ok else "Não configurada"}</div>'
            f'<div class="st">{("Atualizada em " + upd + " UTC") if upd else ""}</div></div>', unsafe_allow_html=True)
    st.markdown("#### Gerenciar chave")
    labels = {s["label"]: s["name"] for s in secrets}
    with st.form("secret_form", clear_on_submit=True):
        f1, f2 = st.columns([1, 2])
        selected_label = f1.selectbox("Conector", list(labels))
        new_value = f2.text_input("Nova chave", type="password", autocomplete="off")
        b1, b2, b3 = st.columns(3)
        save = b1.form_submit_button("💾 Salvar/atualizar", type="primary", **W)
        test = b2.form_submit_button("🧪 Testar chave salva", **W)
        remove = b3.form_submit_button("🗑️ Remover chave", **W)
        confirm = st.checkbox("Confirmo a remoção (necessário apenas para remover)")
    selected = labels[selected_label]
    if save:
        if not new_value:
            st.error("Informe a nova chave.")
        elif call("PUT", f"/api/admin/secrets/{selected}", headers=headers, json={"value": new_value}):
            st.success(f"Chave de {selected_label} armazenada no cofre.")
            st.rerun()
    if test:
        result = call("POST", f"/api/admin/secrets/{selected}/test", headers=headers)
        if result:
            st.success(f"{selected_label}: {result['message']}")
    if remove:
        if not confirm:
            st.error("Marque a confirmação para remover.")
        elif call("DELETE", f"/api/admin/secrets/{selected}", headers=headers):
            st.success(f"Chave de {selected_label} removida.")
            st.rerun()
    if st.button("🔒 Encerrar sessão administrativa"):
        call("POST", "/api/admin/logout", headers=headers, quiet=True)
        st.session_state.pop("admin_token", None)
        st.rerun()


# ============================================================================ SpiderFoot (v2.2.0)
def spiderfoot_lookalikes_tab(names: list[str]) -> None:
    st.caption("Domínios parecidos importados de escaneamentos do SpiderFoot (página 🕷️ SpiderFoot). 🆕 indica o que "
               "apareceu desde a importação anterior; a primeira importação de um nome forma a linha de base.")
    opts = ["Todos"] + names
    sel = st.selectbox("Nome", opts, key="sf_la_term")
    data = call("GET", "/api/spiderfoot/lookalikes", quiet=True,
                params={"term": sel} if sel != "Todos" else None) or {}
    items = data.get("items", [])
    if not items:
        st.info("Nenhum domínio parecido importado. Rode um escaneamento passivo e use **Importar** na página 🕷️ SpiderFoot.")
        return
    c = st.columns(4)
    kpi(c[0], "Domínios parecidos", len(items), "importados do SpiderFoot", "#4f8cff")
    kpi(c[1], "Novos", sum(1 for i in items if i.get("new")), "desde a importação anterior", "#ffb020")
    kpi(c[2], "Risco alto", sum(1 for i in items if i.get("severity") == "alto"), "palavras de phishing ou novos", "#ff3b5c")
    kpi(c[3], "Oficiais", sum(1 for i in items if i.get("official")), "marcados pela equipe", "#3ddc97")
    df = pd.DataFrame(items)
    df = df.assign(new=df["new"].map(lambda x: "🆕" if x else ""), flags=df["flags"].apply(_flags))
    cols = [c for c in ["new", "severity", "handle", "term", "classification", "flags", "first_seen"] if c in df.columns]
    st.dataframe(df[cols], hide_index=True, **W, column_config={
        "new": "", "severity": "Risco", "handle": "Domínio", "term": "Nome", "classification": "Classificação",
        "flags": "Sinais", "first_seen": "Primeira detecção (UTC)"})
    suspects = [i for i in items if not i.get("official")]
    if suspects:
        idx = st.selectbox("Domínio", list(range(len(suspects))), key="sf_la_pick",
                           format_func=lambda n: f'{"🆕 " if suspects[n].get("new") else ""}{suspects[n]["handle"]} · {suspects[n]["severity"]}')
        item = dict(suspects[idx], platform="SpiderFoot")
        b1, b2 = st.columns(2)
        if b1.button("✅ Marcar como oficial", key="sf_la_off", **W):
            if call("POST", "/api/social/official", json={"term": item["term"], "value": item["handle"]}):
                st.success("Marcado como oficial.")
                st.rerun()
        with b2:
            open_takedown(item["term"], item, "sf_la_td")
    st.download_button("⬇️ Exportar domínios parecidos (JSON)", json.dumps(items, ensure_ascii=False, indent=2).encode("utf-8"),
                       "cti_spiderfoot_dominios_parecidos.json", "application/json", key="sf_la_dl")


def page_spiderfoot(health, sources):
    hero("🕷️ SpiderFoot (OSINT)", "Instância externa do SpiderFoot 4.0. Perfil passivo por padrão; o perfil ativo fica "
         "bloqueado salvo liberação no .env, escopo autorizado e confirmação de administrador.")
    status = call("GET", "/api/spiderfoot/status") or {}
    if not status:
        return
    c = st.columns(4)
    kpi(c[0], "Conector", status.get("status", "—"), status.get("url", ""), "#3ddc97" if status.get("enabled") else "#ff3b5c")
    kpi(c[1], "Perfil padrão", "Passivo", f"{len(status['profiles']['passivo']['modules'])} módulos", "#4f8cff")
    kpi(c[2], "Perfil ativo", "Liberado" if status.get("allow_active") else "Bloqueado", "exige escopo autorizado, admin e confirmação", "#ff8a3d")
    kpi(c[3], "Escopo autorizado", status.get("scope_count", 0), "domínios", "#9b5cff")
    last = status.get("last_run") or {}
    st.caption(f"Última execução: {str(last.get('at') or '—')[:19].replace('T', ' ')} · "
               f"{last.get('action', '—')} · {'sucesso' if last.get('ok') else 'falha' if last else '—'} {last.get('detail', '')}")
    if status.get("url_error"):
        st.error(status["url_error"])
    if st.button("🔌 Testar conexão"):
        res = call("POST", "/api/spiderfoot/test")
        if res:
            st.success(res["message"])
    t1, t2, t3 = st.tabs(["🚀 Novo escaneamento", "📋 Escaneamentos", "🛡️ Escopo autorizado"])
    token = st.session_state.get("admin_token", "")
    headers = {"X-Admin-Token": token} if token else {}
    with t1:
        with st.form("sf_start"):
            f1, f2, f3 = st.columns([2, 2, 1])
            target = f1.text_input("Domínio alvo", placeholder="dominio-da-empresa.com.br")
            term = f2.text_input("Nome monitorado (opcional)")
            profile = f3.selectbox("Perfil", ["passivo", "ativo"], index=0)
            confirm = st.checkbox("Confirmo que o alvo é meu ou da minha organização e a varredura está autorizada (perfil ativo)")
            typed = st.text_input("Perfil ativo: digite o nome exato do alvo para confirmar")
            go = st.form_submit_button("Iniciar escaneamento", type="primary")
        st.caption("Módulos passivos: " + ", ".join(status["profiles"]["passivo"]["modules"]))
        if go:
            body = {"target": target.strip(), "profile": profile, "confirm_active": bool(confirm),
                    "confirm_target": typed.strip() or None}
            if term.strip():
                body["term"] = term.strip()
            res = call("POST", "/api/spiderfoot/scans", json=body, headers=headers)
            if res:
                st.success(f"Escaneamento {res['scan_id']} iniciado ({res['profile']}, {len(res['modules'])} módulos).")
    with t2:
        data = call("GET", "/api/spiderfoot/scans") or {}
        if (data.get("remote") or {}).get("ok") is False:
            st.warning("SpiderFoot indisponível; exibindo o histórico local. " + str(data["remote"].get("error", "")))
        scans = data.get("scans", [])
        if not scans:
            st.info("Nenhum escaneamento registrado.")
        else:
            st.dataframe(pd.DataFrame(scans)[["scan_id", "name", "target", "profile", "status", "events", "imported_at"]],
                         hide_index=True, **W)
            sid = st.selectbox("Escaneamento", [s["scan_id"] for s in scans], key="sf_scan_pick")
            b = st.columns(5)
            action = None
            for col, (name, label) in zip(b, [("status", "Estado"), ("results", "Resultados"), ("correlations", "Correlações"),
                                              ("import", "Importar"), ("stop", "Parar")]):
                if col.button(label, key=f"sf_{name}", **W):
                    action = name
            if action == "status":
                st.json(call("GET", f"/api/spiderfoot/scans/{sid}") or {})
            elif action == "results":
                res = call("GET", f"/api/spiderfoot/scans/{sid}/results")
                if res:
                    st.write(res["summary"])
                    st.dataframe(pd.DataFrame([{**{k: f[k] for k in ("type", "content", "classification", "confidence")},
                                                "severity": f["metadata"]["severity"]} for f in res["findings"]]),
                                 hide_index=True, **W)
                    st.download_button("⬇️ Exportar resultados (JSON)", json.dumps(res, ensure_ascii=False, indent=2).encode("utf-8"),
                                       f"cti_spiderfoot_{safe_name(sid)}.json", "application/json")
            elif action == "correlations":
                res = call("GET", f"/api/spiderfoot/scans/{sid}/correlations")
                if res:
                    st.dataframe(pd.DataFrame(res["correlations"]), hide_index=True, **W)
            elif action == "import":
                res = call("POST", f"/api/spiderfoot/scans/{sid}/import", json={})
                if res:
                    st.success(f"{res['brand']['imported']} domínios parecidos, {res['investigations']['imported']} IOCs e "
                               f"{res['posture']['assets']} ativos importados para {res['term']}.")
            elif action == "stop":
                res = call("POST", f"/api/spiderfoot/scans/{sid}/stop")
                if res:
                    st.success(res["message"])
    with t3:
        scope = (call("GET", "/api/spiderfoot/scope", quiet=True) or {}).get("scope", [])
        if scope:
            st.dataframe(pd.DataFrame(scope), hide_index=True, **W)
        if not token:
            st.info("Entre como administrador em 🔑 Configurações para alterar o escopo.")
        else:
            with st.form("sf_scope", clear_on_submit=True):
                d1, d2, d3 = st.columns([2, 2, 1])
                dom = d1.text_input("Domínio autorizado")
                note = d2.text_input("Autorização / observação")
                add = d3.form_submit_button("Adicionar", **W)
            if add and dom.strip():
                if call("POST", "/api/spiderfoot/scope", json={"domain": dom.strip(), "note": note}, headers=headers):
                    st.rerun()
            if scope:
                rm = st.selectbox("Remover do escopo", [s["domain"] for s in scope], key="sf_scope_rm")
                if st.button("🗑️ Remover", key="sf_scope_rm_btn"):
                    if call("DELETE", "/api/spiderfoot/scope", params={"domain": rm}, headers=headers):
                        st.rerun()


# ============================================================================ postura de segurança externa
def page_posture(health, sources):
    hero("🌐 External Security Posture", "Score de 0 a 100, ativos externos, CVEs publicamente associadas, DNS, TLS e evolução histórica.")
    status = call("GET", "/api/posture/status", quiet=True) or {}
    if not health or not health.get("external_lookups"):
        st.warning("As consultas externas estão desativadas. Defina CTI_EXTERNAL_LOOKUPS=true e reinicie a plataforma.")
    st.caption("Descoberta passiva por Certificate Transparency, resolução DNS, handshake TLS e Shodan InternetDB. "
               "Não há exploração nem varredura de portas. A nota é calculada exclusivamente pela metodologia própria do CTI.")

    with st.form("posture_scan_form"):
        c1, c2 = st.columns([3.2, .8])
        domain = c1.text_input("Domínio raiz", placeholder="empresa.com.br")
        submitted = c2.form_submit_button("Analisar", **W)
    if submitted:
        with st.spinner("Descobrindo ativos e avaliando exposição externa..."):
            result = call("POST", "/api/posture/scan", json={"domain": domain, "provider": "local", "save_target": True})
        if result:
            st.session_state["posture_result"] = result
            st.success(f"Análise concluída: {result['domain']} · score {result['score']}/100 ({result['grade']}).")

    targets = (call("GET", "/api/posture/targets", quiet=True) or {}).get("targets", [])
    tab_now, tab_history, tab_targets, tab_method = st.tabs(["🎯 Postura atual", "📈 Histórico e tendências", "🛰️ Monitoramento", "📐 Metodologia"])

    with tab_now:
        result = st.session_state.get("posture_result")
        domains = [t["domain"] for t in targets]
        if domains:
            default = domains.index(result["domain"]) if result and result.get("domain") in domains else 0
            chosen = st.selectbox("Domínio", domains, index=default, key="posture_domain_now")
            if not result or result.get("domain") != chosen:
                result = call("GET", f"/api/posture/latest/{chosen}", quiet=True)
        if not result:
            st.info("Cadastre e analise um domínio para criar a linha de base de postura externa.")
        else:
            score = int(result.get("score", 0))
            score_color = "#3ddc97" if score >= 80 else "#ffb020" if score >= 60 else "#ff3b5c"
            cols = st.columns(5)
            kpi(cols[0], "Pontuação própria", f"{score}/100", f"Nota {result.get('grade', '—')}", score_color)
            kpi(cols[1], "Ativos externos", result.get("asset_count", 0), "CT + DNS", "#4f8cff")
            kpi(cols[2], "CVEs expostas", result.get("cve_count", 0), "indexadas publicamente", "#ff3b5c")
            kpi(cols[3], "Achados", result.get("finding_count", 0), "priorizar críticos/altos", "#ffb020")
            kpi(cols[4], "Metodologia", "CTI própria", result.get("completed_at", "")[:10], "#9b5cff")
            st.markdown(f'<div class="panel"><div class="sec">Postura de {html.escape(result["domain"])}</div>'
                        f'<div class="gauge"><div style="width:{score}%;background:{score_color}"></div></div>'
                        f'<div class="muted">{html.escape(result.get("methodology", ""))}</div></div>', unsafe_allow_html=True)

            scan_id = result.get("scan_id")
            findings = result.get("findings") or ((call("GET", f"/api/posture/scans/{scan_id}/findings", quiet=True) or {}).get("findings", []) if scan_id else [])
            assets = result.get("assets") or ((call("GET", f"/api/posture/scans/{scan_id}/assets", quiet=True) or {}).get("assets", []) if scan_id else [])
            ftab, atab, dtab = st.tabs([f"⚠️ Achados ({len(findings)})", f"🛰️ Ativos ({len(assets)})", "🌐 DNS e score"])
            with ftab:
                if findings:
                    rows = [{"Severidade": f.get("severity", "").upper(), "Categoria": f.get("category"),
                             "Achado": f.get("title"), "Ativo": f.get("asset"), "Detalhe": f.get("detail"),
                             "Recomendação": f.get("remediation")} for f in findings]
                    st.dataframe(rows, hide_index=True, **W)
                    st.download_button("Baixar achados JSON", json.dumps(findings, ensure_ascii=False, indent=2),
                                       f"posture_{safe_name(result['domain'])}_findings.json", "application/json")
                else:
                    st.success("Nenhum achado foi registrado nesta análise.")
            with atab:
                rows = []
                for a in assets:
                    tls = (a.get("details") or {}).get("tls") or {}
                    rows.append({"Ativo": a.get("asset"), "Fonte": a.get("source"), "IPs": ", ".join(a.get("ips") or []),
                                 "TLS": tls.get("protocol") or ("inválido" if tls.get("valid") is False else "não detectado"),
                                 "Validade (dias)": tls.get("days_remaining")})
                st.dataframe(rows, hide_index=True, **W)
            with dtab:
                dns = result.get("dns") or {}
                if dns:
                    st.dataframe([{"Controle": key, "Valores": " | ".join(value) if isinstance(value, list) else str(value)}
                                  for key, value in dns.items()], hide_index=True, **W)
                factors = result.get("score_factors") or {}
                if factors:
                    frame = pd.DataFrame([{"Fator": k.replace("_", " ").title(), "Dedução": v} for k, v in factors.items()])
                    chart = alt.Chart(frame).mark_bar(cornerRadiusEnd=5, color="#ffb020").encode(
                        x=alt.X("Dedução:Q", title="Pontos deduzidos"), y=alt.Y("Fator:N", sort="-x", title=""), tooltip=["Fator", "Dedução"])
                    st.altair_chart(themed(chart), **W)

    with tab_history:
        selected_domain = st.selectbox("Domínio do histórico", [""] + [t["domain"] for t in targets],
                                       format_func=lambda x: x or "Todos", key="posture_hist_domain")
        hist = (call("GET", "/api/posture/history", params={"domain": selected_domain or None, "days": 365}, quiet=True) or {}).get("history", [])
        if hist:
            frame = pd.DataFrame(hist)
            frame["completed_at"] = pd.to_datetime(frame["completed_at"], errors="coerce")
            chart = alt.Chart(frame).mark_line(point=True).encode(
                x=alt.X("completed_at:T", title="Data"), y=alt.Y("score:Q", scale=alt.Scale(domain=[0, 100]), title="Pontuação própria"),
                color=alt.Color("domain:N", title="Domínio"), tooltip=["domain", "completed_at:T", "score", "grade", "asset_count", "cve_count"])
            st.altair_chart(themed(chart), **W)
            st.dataframe(frame[["completed_at", "domain", "score", "grade", "provider", "asset_count", "cve_count", "finding_count"]], hide_index=True, **W)
        else:
            st.info("O histórico será formado a cada execução manual ou agendada.")

    with tab_targets:
        c1, c2 = st.columns([1, 3])
        if c1.button("▶ Executar todos agora", **W):
            with st.spinner("Analisando domínios monitorados..."):
                batch = call("POST", "/api/posture/watchlist/run")
            if batch:
                st.success(f"Monitoramento concluído para {batch.get('targets', 0)} domínio(s).")
                st.dataframe(batch.get("results", []), hide_index=True, **W)
        interval = status.get("monitor_interval_minutes", 0)
        c2.info(f"Monitor interno: {'a cada ' + str(interval) + ' minutos' if interval else 'desativado; use python -m cti posture-watch no Agendador/cron'}.")
        if targets:
            st.dataframe([{"Domínio": t["domain"], "Metodologia": "CTI própria", "Último score": t.get("latest_score"),
                           "Nota": t.get("latest_grade"), "Última análise": t.get("last_scan")} for t in targets], hide_index=True, **W)
        else:
            st.info("Nenhum domínio monitorado.")

    with tab_method:
        st.markdown("""
        **Pontuação própria:** começa em 100 e aplica deduções limitadas por categoria: DNS (DMARC, SPF, CAA e DNSSEC),
        TLS (validade e expiração), serviços de alto risco publicamente indexados, CVEs associadas no Shodan InternetDB e tamanho da superfície.

        **Limites:** associação pública de uma CVE não comprova vulnerabilidade. Todo achado precisa ser validado pelo proprietário do ativo.
        A descoberta usa certificados públicos e pode não encontrar ativos sem certificado ou fora do domínio monitorado.
        """)


# ============================================================================ base de conhecimento (v2.3.0)
def page_knowledge(health, sources):
    hero("🕸️ Base de conhecimento", "Objetos STIX 2.1, relações e proveniência. O grafo interativo, a matriz ATT&CK por ator/IOC e "
         "o ransomware.live ficam no dashboard HTML principal (/dashboard).")
    stats = call("GET", "/api/knowledge/stats", quiet=True) or {}
    k = st.columns(4)
    kpi(k[0], "Objetos", stats.get("objects", 0), "SDOs e SCOs")
    kpi(k[1], "Relações", stats.get("relationships", 0), f"{stats.get('unverified_relationships', 0)} não verificadas", "#9b5cff")
    kpi(k[2], "Relatórios", stats.get("reports", 0), "proveniência", "#3ddc97")
    kpi(k[3], "Avistamentos", stats.get("sightings", 0), "IOCs vistos no ambiente", "#ff3b5c")
    q = st.text_input("Buscar (hash, IP, domínio, URL, CVE, ID do ATT&CK ou nome)", key="kb_q")
    if not q:
        st.info("Digite um termo para buscar na base de conhecimento.")
        return
    res = call("GET", "/api/knowledge/objects", params={"q": q, "limit": 50}) or {}
    items = res.get("items", [])
    if not items:
        st.warning("Nada encontrado. Investigue o IOC na Análise de IOC ou importe dados no dashboard HTML.")
        return
    st.dataframe(pd.DataFrame(items)[["name", "type", "confidence", "tlp", "degree", "origin"]], hide_index=True, **W)
    pick = st.selectbox("Objeto", [i["id"] for i in items], format_func=lambda i: next(f"{x['name']} ({x['type']})" for x in items if x["id"] == i),
                        key="kb_pick")
    nb = call("GET", f"/api/knowledge/objects/{pick}/neighbors", params={"limit": 100}) or {}
    names = {n["id"]: n["name"] for n in nb.get("nodes", [])}
    rows = [{"relação": e["label"], "origem": names.get(e["source"], e["source"]), "destino": names.get(e["target"], e["target"]),
             "situação": e["status"], "confiança": e["confidence"], "id": e["id"]} for e in nb.get("edges", [])]
    st.markdown("#### Relações")
    if rows:
        st.dataframe(pd.DataFrame(rows).drop(columns=["id"]), hide_index=True, **W)
    else:
        st.caption("Sem relações.")
    prov = call("GET", f"/api/knowledge/provenance/{pick}", quiet=True) or {}
    st.markdown(f"#### De onde veio isso? — {prov.get('status', '—')}")
    st.caption(prov.get("explanation", ""))
    if prov.get("sources"):
        st.dataframe(pd.DataFrame(prov["sources"])[["report", "source", "published", "confidence", "evidence"]], hide_index=True, **W)
    mx = call("GET", "/api/knowledge/matrix", params={"object_id": pick, "only_highlighted": True}, quiet=True)
    if mx and mx.get("highlighted"):
        st.markdown("#### Técnicas ATT&CK ligadas")
        st.dataframe(pd.DataFrame(mx["highlighted"])[["technique", "name", "evidence"]], hide_index=True, **W)


def login_gate() -> bool:
    """Tela de login do Streamlit (a API exige sessão desde a v2.3.0)."""
    boot = call("GET", "/api/auth/bootstrap-status", quiet=True)
    if boot is None:
        return True  # API fora do ar: a página mostra o aviso padrão
    if not boot.get("auth_enabled"):
        return True
    if st.session_state.get("auth_user"):
        return True
    st.markdown('<div class="hero"><h1>🛡️ CTI — Entrar</h1><p>Acesso restrito — uso autorizado. Use o mesmo usuário do dashboard HTML.</p></div>',
                unsafe_allow_html=True)
    if boot.get("needs_bootstrap"):
        port = os.getenv("CTI_API_PORT", "8091")
        st.warning(f"Primeiro acesso ao EASY CTI: abra http://127.0.0.1:{port}/ — o próprio dashboard HTML vai pedir para criar o usuário "
                   "administrador e a senha (alternativa: `python -m cti user-add <usuario> --admin`).")
    with st.form("login"):
        user = st.text_input("Usuário")
        pw = st.text_input("Senha", type="password")
        go = st.form_submit_button("Entrar", type="primary")
    if go:
        r = call("POST", "/api/auth/login", quiet=True, json={"username": user, "password": pw})
        if r and r.get("csrf_token"):
            st.session_state["csrf"], st.session_state["auth_user"] = r["csrf_token"], r["user"]
            st.rerun()
        else:
            st.error("Usuário ou senha inválidos (ou acesso temporariamente bloqueado).")
    return False


# ============================================================================ navegação
PAGES = {"📊 Visão executiva": page_overview, "🔎 Análise de IOC": page_analyze,
         "📰 Monitoramento de marca": page_news,
         "🕵️ Vazamentos e dark web": page_underground,
         "🚫 Takedown": page_takedown,
         "📡 Alertas e contexto": page_alerts,
         "🌐 External Security Posture": page_posture,
         "🔗 Correlação de eventos": page_correlate, "🤖 Agente de IA": page_agent,
         "🚨 Vulnerabilidades (KEV)": page_kev, "🧭 MITRE ATT&CK": page_mitre,
         "📚 Histórico": page_history, "🕸️ Base de conhecimento": page_knowledge, "🕷️ SpiderFoot": page_spiderfoot, "🔑 Configurações": page_settings}

health = call("GET", "/health", quiet=True)
if health and not login_gate():
    st.stop()
sources = call("GET", "/api/sources", quiet=True)

with st.sidebar:
    st.markdown("## 🛡️ CTI")
    st.caption(f"Threat Intelligence Platform · v{(health or {}).get('version', '—')}")
    if st.session_state.get("page") == "🦠 MalwareBazaar":  # página incorporada à Análise de IOC na v1.8.0
        st.session_state["page"] = "🔎 Análise de IOC"
    if st.session_state.get("nav_target") in PAGES:
        st.session_state["page"] = st.session_state.pop("nav_target")
    if st.session_state.get("page") not in PAGES:
        st.session_state["page"] = next(iter(PAGES))
    st.radio("Navegação", list(PAGES), key="page", label_visibility="collapsed")
    st.divider()
    if health:
        st.markdown(f"🟢 **API online** · consultas externas {'ativas' if health.get('external_lookups') else 'desativadas'}")
    else:
        st.markdown("🔴 **API offline**")
    if sources:
        st.markdown(f"{'🔓' if sources.get('vault_unlocked') else '🔒'} Cofre {'liberado' if sources.get('vault_unlocked') else 'bloqueado'}")
        st.markdown("**Fontes**")
        for s in sources.get("sources", []):
            dot = "🟢" if s.get("configured") else ("⚪" if s.get("configured") is None else "⚫")
            st.markdown(f"{dot} {SOURCE_LABELS.get(s['name'], s['name'])}")
    if st.session_state.get("auth_user"):
        st.caption(f"👤 {st.session_state['auth_user'].get('username')} · {st.session_state['auth_user'].get('role')}")
        if st.button("Sair", key="logout"):
            call("POST", "/api/auth/logout", quiet=True)
            st.session_state["auth_user"], st.session_state["csrf"] = None, None
            st.rerun()
    st.divider()
    st.caption("Resultados são sinais para investigação. A plataforma não confirma incidentes nem executa bloqueios.")

if not health:
    st.error("A API do CTI não está respondendo em " + API + ". Inicie a plataforma pelo script de start e recarregue a página.")
PAGES[st.session_state["page"]](health, sources)
