"""The admin interface."""

import json
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, certs, contentpack, events, gelf, m365
from .auth import MIN_PASSWORD, SESSION_SECONDS, Auth, password_error
from .collector import Collector, enabled_groups
from .config import Config
from .store import Store
from .update import Updates

COOKIE = "__Host-cl2g"
MAIL_ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&*+/=?^_`|~-]{1,64}@[A-Za-z0-9.-]{1,190}")
ASSETS = Path(__file__).parent / "assets"
PUBLIC = {"/login", "/setup", "/healthz"}
HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    # Not "no-referrer": that makes browsers send "Origin: null" with forms.
    "Referrer-Policy": "same-origin",
}


def create_app(config: Config) -> FastAPI:
    config.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(config.database)
    auth = Auth(store)
    pair = certs.ensure_m365(config.cert_dir)
    collector = Collector(store, pair)
    updates = Updates()
    templates = Jinja2Templates(ASSETS)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        print(f"cloudlogs2gelf {__version__} is ready.", flush=True)
        if auth.setup_code:
            print(f"Setup code: {auth.setup_code}", flush=True)
        collector.start()
        yield
        collector.stop()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.auth = auth
    app.state.store = store
    app.state.pair = pair
    app.state.collector = collector
    app.state.updates = updates
    app.mount("/static", StaticFiles(directory=ASSETS / "static"))

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if request.method not in ("GET", "HEAD"):
            origin = urlsplit(request.headers.get("origin", ""))
            if not origin.netloc or origin.netloc != request.headers.get("host"):
                return PlainTextResponse("Cross-site request refused.", 403)
        open_path = path in PUBLIC or path.startswith("/static/")
        if not open_path and not auth.valid_session(request.cookies.get(COOKIE)):
            response: Response = redirect("/login" if auth.configured else "/setup")
        else:
            response = await call_next(request)
        response.headers.update(HEADERS)
        if not path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def redirect(path: str) -> RedirectResponse:
        return RedirectResponse(path, 303)

    def page(request: Request, name: str, status: int = 200, **values) -> Response:
        return templates.TemplateResponse(
            request, name, {"version": __version__, **values}, status_code=status
        )

    def set_cookie(response: Response, token: str) -> None:
        response.set_cookie(
            COOKIE, token, max_age=SESSION_SECONDS, secure=True, httponly=True, samesite="strict"
        )

    def signed_in(token: str) -> Response:
        response = redirect("/")
        set_cookie(response, token)
        return response

    def moment(value: str | None) -> str | None:
        return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M UTC") if value else None

    def home(request: Request, status: int = 200, **values) -> Response:
        last_test = store.get("m365_test_message")
        context = {
            "tenant_id": store.get("m365_tenant_id", ""),
            "client_id": store.get("m365_client_id", ""),
            "test": last_test,
            "test_ok": store.get("m365_test_ok") == "1",
            "test_time": store.get("m365_test_time"),
            "thumbprint": pair.thumbprint,
            "expires": pair.expires.date().isoformat(),
            "days_left": pair.days_left,
            "gelf_url": store.get("gelf_url", gelf.DEFAULT_URL),
            "gelf_test": store.get("gelf_test_message"),
            "gelf_ok": store.get("gelf_test_ok") == "1",
            "source_name": store.get("source_name", ""),
            "mail_to": ", ".join(store.get("mail_to", "").split()),
            "refetching": store.get("refetch_days"),
            "groups": events.GROUPS,
            "chosen": enabled_groups(store),
            "active": collector.active,
            "busy": collector.busy,
            "minimum": MIN_PASSWORD,
            "update": updates.view(),
            "last_success": moment(store.get("last_success")),
            "last_error": store.get("last_error"),
            "last_gap": store.get("last_gap"),
            "events_sent": int(store.get("events_sent", "0")),
            "events_skipped": int(store.get("events_skipped", "0")),
        }
        return page(request, "home.html", status, **(context | values))

    @app.get("/healthz")
    def healthz() -> PlainTextResponse:
        return PlainTextResponse("ok")

    @app.get("/setup")
    def setup_form(request: Request):
        if auth.configured:
            return redirect("/login")
        return page(request, "setup.html", minimum=MIN_PASSWORD)

    @app.post("/setup")
    def setup(
        request: Request,
        code: Annotated[str, Form()] = "",
        password: Annotated[str, Form()] = "",
        repeat: Annotated[str, Form()] = "",
    ):
        if auth.configured:
            return redirect("/login")
        error, status = None, 400
        if auth.blocked():
            error, status = "Too many attempts. Wait five minutes.", 429
        elif password_error(password):
            error = password_error(password)
        elif password != repeat:
            error = "The passwords do not match."
        elif not auth.claim(code, password):
            error = "The setup code is not correct."
        if error:
            return page(request, "setup.html", status, minimum=MIN_PASSWORD, error=error)
        return signed_in(auth.open_session())

    @app.get("/login")
    def login_form(request: Request):
        if not auth.configured:
            return redirect("/setup")
        return page(request, "login.html")

    @app.post("/login")
    def login(request: Request, password: Annotated[str, Form()] = ""):
        if not auth.configured:
            return redirect("/setup")
        if auth.blocked():
            return page(
                request, "login.html", 429, error="Too many attempts. Wait five minutes."
            )
        token = auth.login(password[:256])
        if token is None:
            return page(request, "login.html", 401, error="The password is not correct.")
        return signed_in(token)

    @app.post("/password")
    def change_password(
        request: Request,
        current: Annotated[str, Form()] = "",
        password: Annotated[str, Form()] = "",
        repeat: Annotated[str, Form()] = "",
    ):
        token, status = None, 400
        if auth.blocked():
            error, status = "Too many attempts. Wait five minutes.", 429
        elif password != repeat:
            error = "The passwords do not match."
        elif not (error := password_error(password)):
            token = auth.change(current[:256], password)
            error = "The current password is not correct."
        if token is None:
            return home(request, status, error=error)
        response = home(request, password_changed=True)
        set_cookie(response, token)
        return response

    @app.post("/update")
    def update(request: Request, action: Annotated[str, Form()] = ""):
        # GitHub is asked only on a click, never by opening the page.
        if action == "install":
            if error := updates.ask():
                return home(request, 409, error=error)
        else:
            updates.check()
        return redirect("/#update")

    @app.post("/logout")
    def logout(request: Request):
        auth.close_session(request.cookies.get(COOKIE))
        response = redirect("/login")
        response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
        return response

    @app.get("/")
    def index(request: Request):
        return home(request)

    @app.get("/setup-m365.ps1")
    def script():
        # UTF-8 with a byte order mark, so every PowerShell reads it correctly.
        return Response(
            m365.setup_script(pair).encode("utf-8-sig"),
            media_type="application/octet-stream",
            headers={"Content-Disposition": 'attachment; filename="setup-m365.ps1"'},
        )

    @app.post("/m365")
    def save_and_test(
        request: Request,
        tenant_id: Annotated[str, Form()] = "",
        client_id: Annotated[str, Form()] = "",
    ):
        tenant, client = m365.parse_guid(tenant_id), m365.parse_guid(client_id)
        if not tenant or not client:
            return home(
                request,
                400,
                tenant_id=tenant_id,
                client_id=client_id,
                error="Tenant ID and Client ID must look like "
                "00000000-0000-0000-0000-000000000000.",
            )
        result = m365.test_connection(pair, tenant, client)
        store.set(
            m365_tenant_id=tenant,
            m365_client_id=client,
            m365_test_ok="1" if result.ok else "0",
            m365_test_message=result.message,
            m365_test_time=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        )
        collector.run_soon()
        return redirect("/")

    @app.get("/cloudlogs2gelf-content-pack.json")
    def pack():
        port = urlsplit(store.get("gelf_url", gelf.DEFAULT_URL)).port or 80
        return Response(
            json.dumps(contentpack.build(config.graylog_listen, port, store.get("mail_to", "").split(), int(store.get("mail_rev", "0"))), indent=2),
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": 'attachment; filename="cloudlogs2gelf-content-pack.json"'
            },
        )

    @app.post("/mail")
    def mail(request: Request, mail_to: Annotated[str, Form()] = ""):
        to = re.split(r"[\s,;]+", mail_to.strip()) if mail_to.strip() else []
        if len(to) > 20 or not all(MAIL_ADDRESS.fullmatch(a) for a in to):
            return home(request, 400, mail_to=mail_to, error="Enter mail addresses with a comma between them.")
        if to != store.get("mail_to", "").split():
            store.set(mail_to=" ".join(to), mail_rev=str(int(store.get("mail_rev", "0")) + 1))
        return redirect("/")

    @app.post("/graylog")
    def graylog(request: Request, gelf_url: Annotated[str, Form()] = ""):
        url = gelf_url.strip()
        if not gelf.valid_url(url):
            return home(request, 400, gelf_url=url, error="Enter an address like " + gelf.DEFAULT_URL)
        try:
            gelf.GelfSender(url).send(events.build(
                "cloudlogs2gelf",
                "cloudlogs2gelf connection test",
                {
                    "log_source": "m365",
                    "tenant": store.get("source_name"),
                    "tenant_id": store.get("m365_tenant_id"),
                    "event_group": "test",
                    "event_time": events.iso_utc(datetime.now(timezone.utc)),
                },
            ))
            ok, message = True, "Graylog accepted the test message."
        except (gelf.GelfError, gelf.GelfRejected) as error:
            ok, message = False, str(error)
        store.set(gelf_url=url, gelf_test_ok="1" if ok else "0", gelf_test_message=message)
        collector.run_soon()
        return redirect("/")

    @app.post("/collect")
    def collect(
        request: Request,
        action: Annotated[str, Form()] = "",
        group: Annotated[list[str] | None, Form()] = None,
        source_name: Annotated[str, Form()] = "",
        rename: Annotated[str, Form()] = "",
    ):
        name, current = " ".join(source_name.split())[:100], store.get("source_name")
        if not name:
            return home(request, 400, error="Enter the tenant name.")
        if current and name != current and rename != "yes":
            return home(
                request,
                400,
                error="The tenant name was not changed. Other systems tell companies apart by it. "
                "To change it anyway, tick the box below the name.",
            )
        chosen = [name for name in events.GROUPS if name in (group or [])]
        store.set(groups=",".join(chosen), source_name=name)
        if action in ("start", "stop"):
            store.set(collect="1" if action == "start" else "0")
        collector.run_soon()
        return redirect("/")

    @app.post("/refetch")
    def refetch(days: Annotated[str, Form()] = "1"):
        store.set(refetch_days="7" if days == "7" else "1")
        store.delete("last_gap")
        collector.run_soon()
        return redirect("/")

    return app
