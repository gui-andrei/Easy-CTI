from fastapi.testclient import TestClient
from cti.api import app
from cti.integrations.base import ConnectorResult
from cti.integrations.connectors import VirusTotal


def client(): return TestClient(app)

def test_health():
    with client() as c: assert c.get('/health').json()['status']=='ok'

def test_analyze_and_history():
    with client() as c:
        r=c.post('/api/ioc/analyze',json={'indicator':'example[.]com'})
        assert r.status_code==200 and r.json()['indicator']['value']=='example.com'
        assert len(c.get('/api/investigations').json())==1

def test_bad_ioc():
    with client() as c: assert c.post('/api/ioc/analyze',json={'indicator':'bad'}).status_code==422

def test_correlation():
    body={'indicators':['8.8.8.8'],'events':[{'source':'x','ip':'8.8.8.8'}]}
    with client() as c: assert c.post('/api/correlate',json=body).json()['count']==1

def test_agent_local():
    with client() as c:
        inv=c.post('/api/ioc/analyze',json={'indicator':'example.com'}).json()['investigation_id']
        r=c.post('/api/agent/chat',json={'question':'Avalie','investigation_id':inv})
        assert r.status_code==200 and r.json()['mode']=='local' and not r.json()['external_data_sent']

def test_vault_admin_crud_never_returns_secret():
    secret='my-real-secret-value-123'
    with client() as c:
        init=c.post('/api/admin/vault/initialize',json={'password':'senha-muito-forte-123'})
        token=init.json()['admin_token']; headers={'X-Admin-Token':token}
        saved=c.put('/api/admin/secrets/VT_API_KEY',headers=headers,json={'value':secret})
        listed=c.get('/api/admin/secrets',headers=headers)
        combined=saved.text+listed.text
        assert secret not in combined and '••••••••' in combined
        assert c.delete('/api/admin/secrets/VT_API_KEY',headers=headers).status_code==200

def test_vault_requires_admin():
    with client() as c: assert c.get('/api/admin/secrets').status_code==401

def test_bad_admin_login_generic_error():
    with client() as c:
        c.post('/api/admin/vault/initialize',json={'password':'senha-muito-forte-123'})
        r=c.post('/api/admin/login',json={'password':'senha-totalmente-errada'})
        assert r.status_code==401 and 'senha-muito' not in r.text

def test_key_test_is_sanitized(monkeypatch):
    def fake(self,ioc): return ConnectorResult('virustotal','ok',{'private':'data'})
    monkeypatch.setattr(VirusTotal,'lookup',fake)
    secret='my-real-secret-value-123'
    with client() as c:
        token=c.post('/api/admin/vault/initialize',json={'password':'senha-muito-forte-123'}).json()['admin_token']; h={'X-Admin-Token':token}
        c.put('/api/admin/secrets/VT_API_KEY',headers=h,json={'value':secret})
        r=c.post('/api/admin/secrets/VT_API_KEY/test',headers=h)
        assert r.status_code==200 and secret not in r.text and 'private' not in r.text

def test_stats_endpoint():
    with client() as c:
        c.post('/api/ioc/analyze',json={'indicator':'example.com'})
        s=c.get('/api/stats').json()
        assert s['total']==1 and 'timeline' in s and 'by_verdict' in s

def test_sources_never_exposes_secrets():
    secret='my-real-secret-value-123'
    with client() as c:
        token=c.post('/api/admin/vault/initialize',json={'password':'senha-muito-forte-123'}).json()['admin_token']
        c.put('/api/admin/secrets/VT_API_KEY',headers={'X-Admin-Token':token},json={'value':secret})
        r=c.get('/api/sources')
        body=r.json()
        assert r.status_code==200 and secret not in r.text and body['vault_unlocked'] is True
        vt=next(s for s in body['sources'] if s['name']=='virustotal')
        assert vt['configured'] is True

def test_bazaar_feed_disabled_returns_409():
    with client() as c:
        assert c.get('/api/malwarebazaar/recent').status_code==409

def test_bazaar_search_bad_kind_422(monkeypatch):
    monkeypatch.setenv('CTI_EXTERNAL_LOOKUPS','true')
    with client() as c:
        assert c.get('/api/malwarebazaar/search',params={'kind':'x','value':'y'}).status_code in (422,423)
