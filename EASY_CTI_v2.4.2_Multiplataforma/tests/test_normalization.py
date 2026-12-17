import pytest
from cti.normalization import normalize, extract_iocs, refang, virustotal_url_id

@pytest.mark.parametrize("raw,value,kind", [
("8.8.8.8","8.8.8.8","ipv4"),("2001:4860:4860::8888","2001:4860:4860::8888","ipv6"),
("Example.COM.","example.com","domain"),("evil[.]example","evil.example","domain"),
("hxxps://Example[.]com/a?x=1","https://example.com/a?x=1","url"),
("44d88612fea8a8f36de82e1278abb02f","44d88612fea8a8f36de82e1278abb02f","md5"),
("a"*40,"a"*40,"sha1"),("B"*64,"b"*64,"sha256"),("cve-2024-3094","CVE-2024-3094","cve")])
def test_normalize(raw,value,kind):
    got=normalize(raw); assert (got.value,got.type)==(value,kind)

@pytest.mark.parametrize("value", ["", "not an ioc", "ftp://example.com", "999.999.999.999", "localhost"])
def test_invalid(value):
    with pytest.raises(ValueError): normalize(value)

def test_refang(): assert refang("hxxp://a[.]com") == "http://a.com"
def test_extract_deduplicates():
    items=extract_iocs("8.8.8.8 and 8.8.8.8 plus evil[.]example")
    assert {(x.type,x.value) for x in items}=={("ipv4","8.8.8.8"),("domain","evil.example")}
def test_vt_url_id_has_no_padding(): assert "=" not in virustotal_url_id("https://example.com/")
