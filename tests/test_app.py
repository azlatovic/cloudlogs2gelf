import base64
import json
import secrets
import stat

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from cloudlogs2gelf import certs, m365
from cloudlogs2gelf.config import Config
from cloudlogs2gelf.store import Store
from cloudlogs2gelf.web import create_app

BASE = "https://testserver"
ORIGIN = {"Origin": BASE}
PASSWORD = secrets.token_urlsafe(16)
TENANT = "11111111-1111-1111-1111-111111111111"
CLIENT = "22222222-2222-2222-2222-222222222222"


@pytest.fixture
def config(tmp_path):
    return Config(data_dir=tmp_path / "data")


def client_for(app):
    return TestClient(app, base_url=BASE, headers=ORIGIN, follow_redirects=False)


@pytest.fixture
def app(config):
    return create_app(config)


@pytest.fixture
def admin(app):
    client = client_for(app)
    form = {"code": app.state.auth.setup_code, "password": PASSWORD, "repeat": PASSWORD}
    assert client.post("/setup", data=form).status_code == 303
    return client


def test_m365_certificate_survives_restart(config):
    first = create_app(config).state.pair
    thumbprint = first.thumbprint
    assert create_app(config).state.pair.thumbprint == thumbprint
    assert stat.S_IMODE(first.key_path.stat().st_mode) == 0o600


def test_half_a_pair_is_refused_not_replaced(config):
    pair = certs.ensure_m365(config.cert_dir)
    key = pair.key_path.read_bytes()
    pair.cert_path.unlink()
    with pytest.raises(certs.CertificateError):
        certs.ensure_m365(config.cert_dir)
    assert pair.key_path.read_bytes() == key


def test_https_certificate_follows_the_names(config):
    old = certs.ensure_https(config.cert_dir, ("localhost",)).thumbprint
    assert certs.ensure_https(config.cert_dir, ("localhost",)).thumbprint == old
    renewed = certs.ensure_https(config.cert_dir, ("localhost", "10.0.0.5"))
    assert renewed.thumbprint != old


def test_everything_needs_sign_in(app):
    client = client_for(app)
    for path in ("/", "/setup-m365.ps1", "/login"):
        assert client.get(path).headers["location"] == "/setup"
    assert client.post("/m365", data={}).headers["location"] == "/setup"


def test_setup_needs_the_code_and_works_once(app):
    client = client_for(app)
    form = {"code": "WRONG", "password": PASSWORD, "repeat": PASSWORD}
    assert client.post("/setup", data=form).status_code == 400
    form["code"] = app.state.auth.setup_code
    assert client.post("/setup", data=form).status_code == 303
    assert client.get("/").status_code == 200
    assert client_for(app).post("/setup", data=form).headers["location"] == "/login"


def test_sign_in_and_out(app, admin):
    other = client_for(app)
    assert other.post("/login", data={"password": "no"}).status_code == 401
    assert other.post("/login", data={"password": PASSWORD}).status_code == 303
    assert other.get("/").status_code == 200
    old = other.cookies["__Host-cl2g"]
    other.post("/logout")
    other.cookies.set("__Host-cl2g", old)
    assert other.get("/").status_code == 303


def test_guessing_is_limited(app, admin):
    other = client_for(app)
    codes = [other.post("/login", data={"password": "no"}).status_code for _ in range(11)]
    assert codes == [401] * 10 + [429]
    assert admin.get("/").status_code == 200


def test_cross_site_post_is_refused(admin):
    for origin in ("https://evil.example", "null", ""):
        assert admin.post("/m365", data={}, headers={"Origin": origin}).status_code == 403


def test_script_holds_the_certificate_and_no_key(app, admin):
    response = admin.get("/setup-m365.ps1")
    text = response.content.decode("utf-8-sig")
    assert "@@" not in text and "PRIVATE" not in text
    encoded = text.split("$Certificate = '")[1].split("'")[0]
    assert x509.load_der_x509_certificate(base64.b64decode(encoded)) == app.state.pair.certificate


def test_bad_ids_are_rejected_and_escaped(admin):
    response = admin.post("/m365", data={"tenant_id": '"><script>', "client_id": CLIENT})
    assert response.status_code == 400
    assert "<script>" not in response.text


def fake_token(*roles):
    payload = base64.urlsafe_b64encode(json.dumps({"roles": roles}).encode()).decode()
    return {"access_token": f"x.{payload.rstrip('=')}.x"}


@pytest.mark.parametrize(
    ("token", "status", "ok", "text"),
    [
        (fake_token("ActivityFeed.Read"), 200, True, "Connected"),
        (fake_token("ActivityFeed.Read"), 401, False, "401"),
        (fake_token(), 200, False, "permission is missing"),
        ({"error": "x", "error_codes": [700027]}, 200, False, "does not have this certificate"),
        ({"error": "odd", "error_description": "AADSTS1: odd"}, 200, False, "AADSTS1: odd"),
    ],
)
def test_connection_results(admin, config, monkeypatch, token, status, ok, text):
    class Response:
        status_code = status
        text = "body"

    Response.ok = status < 400
    monkeypatch.setattr(m365, "get_token", lambda *_: token)
    monkeypatch.setattr(m365.requests, "get", lambda *_, **__: Response())
    admin.post("/m365", data={"tenant_id": TENANT, "client_id": CLIENT})
    page = admin.get("/").text
    assert text in page and TENANT in page
    assert Store(config.database).get("m365_test_ok") == ("1" if ok else "0")


def test_msal_accepts_our_certificate(config, monkeypatch):
    """Runs the real signing code. Only the network is replaced."""
    import jwt
    import msal

    pair = certs.ensure_m365(config.cert_dir)
    seen = {}

    class Http:
        def get(self, url, **_):
            root = f"https://login.microsoftonline.com/{TENANT}"
            return Reply({
                "issuer": f"{root}/v2.0",
                "authorization_endpoint": f"{root}/authorize",
                "token_endpoint": f"{root}/token",
                "tenant_discovery_endpoint": f"{root}/v2.0/.well-known/openid-configuration",
            })

        def post(self, url, data=None, **_):
            seen.update(data)
            return Reply({"access_token": "a.b.c", "expires_in": 3600, "token_type": "Bearer"})

        def close(self):
            pass

    class Reply:
        status_code, headers = 200, {}

        def __init__(self, body):
            self.text = json.dumps(body)

        def raise_for_status(self):
            pass

    original = msal.ConfidentialClientApplication

    def offline(*args, timeout=None, **kwargs):
        return original(*args, http_client=Http(), **kwargs)

    monkeypatch.setattr(m365.msal, "ConfidentialClientApplication", offline)
    assert m365.get_token(pair, TENANT, CLIENT)["access_token"] == "a.b.c"
    assertion = seen["client_assertion"]
    algorithm = jwt.get_unverified_header(assertion)["alg"]
    claims = jwt.decode(
        assertion, pair.certificate.public_key(), [algorithm], options={"verify_aud": False}
    )
    assert claims["iss"] == CLIENT


def test_collection_settings_and_refetch(app, admin, config):
    form = {"action": "save", "group": ["signin", "bogus"], "source_name": " <b>Test</b>  Ltd "}
    assert admin.post("/collect", data=form).status_code == 303
    assert admin.post("/refetch", data={"days": "7"}).status_code == 303
    store = Store(config.database)
    assert store.get("groups") == "signin" and store.get("refetch_days") == "7"
    page = admin.get("/").text
    assert "&lt;b&gt;Test&lt;/b&gt; Ltd" in page and "Requested." in page
    pack = admin.get("/cloudlogs2gelf-content-pack.json").json()
    assert pack["parameters"][1]["default_value"] == 12202


def test_tenant_name_is_required_and_stable(admin, config):
    store = Store(config.database)
    assert admin.post("/collect", data={"action": "start"}).status_code == 400
    assert store.get("collect") is None
    admin.post("/collect", data={"action": "save", "source_name": "Example Ltd"})
    other = {"action": "save", "source_name": "Other"}
    assert admin.post("/collect", data=other).status_code == 400
    assert store.get("source_name") == "Example Ltd"
    assert admin.post("/collect", data=other | {"rename": "yes"}).status_code == 303
    assert store.get("source_name") == "Other"


def test_input_listens_where_a_graylog_in_a_container_can_be_reached(tmp_path, monkeypatch):
    monkeypatch.setenv("CL2G_DATA_DIR", str(tmp_path / "data"))
    assert Config.from_env().graylog_listen == "127.0.0.1"
    monkeypatch.setenv("CL2G_GRAYLOG_LISTEN", "0.0.0.0")
    app = create_app(Config.from_env())
    client = client_for(app)
    client.post("/setup", data={"code": app.state.auth.setup_code, "password": PASSWORD, "repeat": PASSWORD})
    pack = client.get("/cloudlogs2gelf-content-pack.json").json()
    assert pack["parameters"][0]["default_value"] == "0.0.0.0"


def test_mail_recipients_go_into_the_content_pack(admin):
    def recipients():
        pack = admin.get("/cloudlogs2gelf-content-pack.json").json()
        return pack["rev"], [e["data"]["config"]["email_recipients"] for e in pack["entities"] if e["type"]["name"] == "notification"]
    rev, to = recipients()
    assert to == []
    assert admin.post("/mail", data={"mail_to": "nobody"}).status_code == 400
    admin.post("/mail", data={"mail_to": "a@example.com, b@example.com"})
    assert recipients() == (rev + 1, [["a@example.com", "b@example.com"]])
    admin.post("/mail", data={"mail_to": "a@example.com b@example.com"})
    assert recipients()[0] == rev + 1
    assert "a@example.com" in admin.get("/").text


def test_change_password(app, admin, config, monkeypatch):
    from cloudlogs2gelf import __main__ as cli

    other = client_for(app)
    new = PASSWORD + "2"
    form = {"current": PASSWORD, "password": new, "repeat": new}
    assert other.post("/password", data=form).headers["location"] == "/login"
    assert other.post("/login", data={"password": PASSWORD}).status_code == 303
    assert admin.post("/password", data=form | {"current": "wrong"}).status_code == 400
    assert admin.post("/password", data=form | {"repeat": "x"}).status_code == 400
    assert admin.post("/password", data=form | {"password": "x", "repeat": "x"}).status_code == 400
    assert other.get("/").status_code == 200
    changed = admin.post("/password", data=form)
    assert changed.status_code == 200 and "Password changed" in changed.text
    assert admin.get("/").status_code == 200 and other.get("/").status_code == 303
    assert other.post("/login", data={"password": PASSWORD}).status_code == 401
    assert other.post("/login", data={"password": new}).status_code == 303

    # the command line, while the server runs
    monkeypatch.setattr(cli.Config, "from_env", lambda: config)
    monkeypatch.setattr(cli.sys, "argv", ["cloudlogs2gelf", "set-password"])
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: new + "3")
    assert cli.main() == 0
    assert admin.get("/").status_code == 303 and other.get("/").status_code == 303
    assert other.post("/login", data={"password": new + "3"}).status_code == 303


def test_update_from_the_page(app, admin, tmp_path, monkeypatch):
    from cloudlogs2gelf import update

    updates = app.state.updates
    updates.request, updates.status = tmp_path / "request" / "update", tmp_path / "status"
    files = {
        "cloudlogs2gelf/__init__.py": '__version__ = "99.1.0"\n',
        "CHANGELOG.md": "# Changelog\n\n## 99.1.0 - x\n- <b>new</b>\n\n## 0.1.0 - x\n- ancient\n",
    }
    asked = []
    monkeypatch.setattr(update, "_get", lambda name: asked.append(name) or files[name])
    assert client_for(app).post("/update", data={"action": "install"}).headers["location"] == "/login"
    assert "Look for a new version" in admin.get("/").text and not asked
    assert admin.post("/update", data={"action": "check"}).status_code == 303
    page = admin.get("/").text
    assert "99.1.0" in page and "&lt;b&gt;new" in page and "ancient" not in page
    assert admin.post("/update", data={"action": "install"}).status_code == 409
    for name in ("request", "status"):
        (tmp_path / name).mkdir()
    (tmp_path / "status" / "ready").touch()
    assert admin.post("/update", data={"action": "install"}).status_code == 303
    assert updates.request.exists()
    assert 'http-equiv="refresh"' in admin.get("/").text
