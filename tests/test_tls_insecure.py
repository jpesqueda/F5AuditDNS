"""--insecure must reach every REST call, even when REQUESTS_CA_BUNDLE is set."""
from f5auditdns.client import F5ReadOnlyClient


class _Resp:
    status_code = 200
    headers: dict = {}
    text = "{}"

    def json(self):
        return {"token": {"token": "t"}}


def _recording(seen):
    def call(url, **kw):
        seen.append(kw.get("verify"))
        return _Resp()
    return call


def test_login_and_get_pass_verify_false(monkeypatch):
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/nonexistent/ca.pem")
    client = F5ReadOnlyClient(host="h", username="u", password="p", verify_tls=False)
    seen: list = []
    monkeypatch.setattr(client._session, "post", _recording(seen))
    monkeypatch.setattr(client._session, "get", _recording(seen))
    client.login()
    client.get("/mgmt/tm/gtm/server")
    assert seen and all(v is False for v in seen)


def test_verify_defaults_to_true():
    assert F5ReadOnlyClient(host="h", username="u", password="p")._verify_tls is True
