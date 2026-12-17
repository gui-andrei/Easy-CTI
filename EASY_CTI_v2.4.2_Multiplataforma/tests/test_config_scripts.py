from pathlib import Path
import pytest
from cti.config import settings
ROOT=Path(__file__).resolve().parent.parent

def test_remote_block(monkeypatch):
    monkeypatch.setenv('CTI_HOST','0.0.0.0'); monkeypatch.setenv('CTI_ALLOW_REMOTE','false')
    with pytest.raises(RuntimeError): settings().validate_network_binding()

def test_remote_explicit(monkeypatch):
    monkeypatch.setenv('CTI_HOST','0.0.0.0'); monkeypatch.setenv('CTI_ALLOW_REMOTE','true')
    settings().validate_network_binding()

def test_ubuntu_scripts_present():
    for f in ['install_ubuntu.sh','scripts/start_ubuntu.sh','scripts/stop_ubuntu.sh']: assert (ROOT/f).is_file()

def test_windows_scripts_present():
    for f in ['install_windows.ps1','scripts/start_windows.ps1','scripts/stop_windows.ps1']: assert (ROOT/f).is_file()

def test_windows_security_controls():
    text=(ROOT/'scripts/start_windows.ps1').read_text()
    assert 'CTI_ALLOW_REMOTE' in text and 'RedirectStandardError' in text and 'admin_token' not in text

def test_no_plaintext_api_keys_in_env_example():
    text=(ROOT/'.env.example').read_text()
    assert 'VT_API_KEY=' not in text and 'ABUSEIPDB_API_KEY=' not in text


def test_powershell_scripts_have_utf8_bom():
    """Windows PowerShell 5.1 lê .ps1 sem BOM como ANSI: acentos e travessões quebram as strings."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    files = sorted(root.glob("*.ps1")) + sorted((root / "scripts").glob("*.ps1"))
    assert files
    for f in files:
        assert f.read_bytes().startswith(b"\xef\xbb\xbf"), f"{f.name} precisa ser salvo em UTF-8 com BOM"


def test_start_scripts_refuse_other_running_version():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    ps = (root / "scripts" / "start_windows.ps1").read_text(encoding="utf-8-sig")
    sh = (root / "scripts" / "start_ubuntu.sh").read_text(encoding="utf-8")
    assert "$ExpectedVersion" in ps and "Outra versão do EASY CTI" in ps
    assert "EXPECTED_VERSION" in sh and "outra versão do EASY CTI" in sh
