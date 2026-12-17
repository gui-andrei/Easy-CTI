"""Endpoints das versões 1.4 a 1.7: notícias, redes, vazamentos e takedown."""
from fastapi.testclient import TestClient
from cti.api import app


def client(): return TestClient(app)


def test_external_lookups_disabled_return_409():
    with client() as c:
        assert c.post('/api/news/search', json={'term': 'Exemplomarca'}).status_code == 409
        assert c.post('/api/social/search', json={'term': 'Exemplomarca'}).status_code == 409
        assert c.post('/api/underground/search', json={'term': 'Exemplomarca'}).status_code == 409
        assert c.get('/api/underground/vulns').status_code == 409


def test_input_validation_422():
    with client() as c:
        assert c.post('/api/news/search', json={'term': 'ab'}).status_code == 422
        assert c.post('/api/news/search', json={'term': 'Exemplomarca', 'days': 999}).status_code == 422
        assert c.post('/api/news/terms', json={'term': 'x' * 121}).status_code == 422
        assert c.post('/api/underground/channels', json={'name': 'a b c ;'}).status_code == 422
        assert c.post('/api/takedown/templates', json={'name': 'Mau', 'subject': 's', 'body': 'Corpo com {segredo} aqui'}).status_code == 422
        assert c.post('/api/takedown/cases', json={'term': 'Exemplomarca', 'target': 'x'}).status_code == 422
        assert c.post('/api/takedown/settings', json={'email_contato': 'invalido'}).status_code == 422


def test_terms_feeds_official_channels_tech_crud():
    with client() as c:
        assert c.post('/api/news/terms', json={'term': 'Exemplomarca'}).status_code == 200
        assert [t['term'] for t in c.get('/api/news/terms').json()['terms']] == ['Exemplomarca']
        assert c.post('/api/social/official', json={'term': 'Exemplomarca', 'value': 'exemplomarca.com.br'}).status_code == 200
        assert c.get('/api/social/official').json()['official'][0]['value'] == 'exemplomarca.com.br'
        assert c.post('/api/underground/channels', json={'name': '@canal_exemplo'}).json()['name'] == 'canal_exemplo'
        assert c.post('/api/underground/tech', json={'name': 'Fortinet FortiGate'}).status_code == 200
        assert c.delete('/api/underground/tech', params={'name': 'Fortinet FortiGate'}).json() == {'removed': True}
        assert c.delete('/api/news/terms', params={'term': 'Exemplomarca'}).json() == {'removed': True}


def test_takedown_flow_via_api():
    with client() as c:
        assert c.post('/api/takedown/settings', json={'empresa': 'Empresa Exemplo', 'email_contato': 'seg@exemplo.com'}).status_code == 200
        case = c.post('/api/takedown/cases', json={'term': 'Exemplomarca', 'target': '@exemplomarca_fake', 'kind': 'profile',
                                                   'platform': 'Instagram', 'evidence': ['usa o logotipo']}).json()
        cid = case['id']
        assert c.get(f'/api/takedown/cases/{cid}').json()['target'] == '@exemplomarca_fake'
        tpls = c.get('/api/takedown/templates').json()['templates']
        tid = next(t['id'] for t in tpls if t['kind'] == 'profile')
        mail = c.get(f'/api/takedown/cases/{cid}/email', params={'template_id': tid}).json()
        assert 'Empresa Exemplo' in mail['body'] and '@exemplomarca_fake' in mail['body']
        assert c.post(f'/api/takedown/cases/{cid}/status', json={'status': 'enviado', 'note': 'protocolo 1'}).json()['status'] == 'enviado'
        assert c.post(f'/api/takedown/cases/{cid}/status', json={'status': 'xpto'}).status_code == 422
        assert c.post(f'/api/takedown/cases/{cid}/recheck').status_code == 422
        assert c.get('/api/takedown/cases/9999').status_code == 404
        assert c.get(f'/api/takedown/cases/{cid}/email', params={'template_id': 9999}).status_code == 404
        assert len(c.get('/api/takedown/cases', params={'status': 'abertos'}).json()['cases']) == 1
