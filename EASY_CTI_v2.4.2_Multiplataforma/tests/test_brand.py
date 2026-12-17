"""v2.4.2: marca EASY CTI — só nomes exibidos mudam (pacote `cti`, `python -m cti`, CTI_*, índices cti-* e ids da tela de login ficam)."""
from pathlib import Path

from fastapi.testclient import TestClient

from cti import __version__, auth
from cti.api import app

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"


def test_brand_in_login_dashboard_and_assets():
    login = (DOCS / f"CTI_v{__version__}_Login.html").read_text(encoding="utf-8")
    for needle in ("<title>EASY CTI v2.4.2 · Entrar</title>", "Entrar no EASY CTI", "EASY CTI · Threat Intelligence",
                   'class="lg-mark"><svg', 'rel="icon" type="image/svg+xml"', "Primeiro acesso — crie o administrador",
                   'id="lgForm"', 'id="lgUser"', 'id="lgPass"', 'id="lgConfirm"'):
        assert needle in login, needle
    assert "Entrar no CTI'" not in login and ">Entrar no CTI<" not in login
    html = (DOCS / f"CTI_v{__version__}_Dashboard_Completo.html").read_text(encoding="utf-8")
    for needle in ("<title>EASY CTI v2.4.2 · Dashboard integrado</title>", '<strong class="brand-word"><span>EASY</span> CTI</strong>',
                   "Threat Intelligence · v2.4.2", 'class="shield brand-mark"', "EASY CTI v2.4.2 · Dashboard HTML", '<span class="crumb-brand">EASY CTI</span> / <b id="crumb">'):
        assert needle in html, needle
    assert "<strong>CTI</strong>" not in html and "🛡️</div><div><strong>" not in html
    brand = DOCS / "brand"
    for name in ("easy-cti-logo.svg", "easy-cti-mark.svg", "favicon.svg", "favicon.ico", "easy-cti-mark-512.png"):
        assert (brand / name).is_file(), name
    svg = (brand / "easy-cti-logo.svg").read_text(encoding="utf-8")
    assert "EASY" in svg and "CTI" in svg and "http://" not in svg.replace("http://www.w3.org/2000/svg", "")
    assert (brand / "favicon.ico").read_bytes()[:4] == b"\x00\x00\x01\x00"


def test_brand_served_by_api_and_favicon_public():
    assert app.title == "EASY CTI API"
    auth.create_user("admin.marca", "Frase-senha-da-marca-2026", "admin")
    with TestClient(app) as client:
        h = client.get("/health").json()
        assert h["product"] == "EASY CTI" and h["version"] == __version__
        for path, ctype in (("/favicon.ico", "image/x-icon"), ("/favicon.svg", "image/svg+xml")):
            r = client.get(path)
            assert r.status_code == 200 and r.headers["content-type"].startswith(ctype), path
        page = client.get("/login")
        assert page.status_code == 200 and "Entrar no EASY CTI" in page.text


def test_technical_names_unchanged():
    src = (ROOT / "cti" / "cli.py").read_text(encoding="utf-8")
    assert 'prog="cti"' in src and (ROOT / "cti" / "__main__.py").is_file()
    assert (ROOT / "start_ubuntu.sh").is_file() and (ROOT / "start_windows.cmd").is_file()
    from cti.storage import es_client
    assert es_client.config()["prefix"] == "cti-"
