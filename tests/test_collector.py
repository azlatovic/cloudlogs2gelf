"""The collector against small fake Microsoft and Graylog servers."""

import json
import re
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

import pytest

from cloudlogs2gelf import certs, contentpack, events, feed
from cloudlogs2gelf.collector import Collector
from cloudlogs2gelf.store import Store

TENANT = "11111111-1111-1111-1111-111111111111"
ENTRA, EXCHANGE = events.ENTRA, events.EXCHANGE


def sign_in(number, operation="UserLoginFailed", **more):
    return {
        "Id": f"event-{number}", "RecordType": 15, "Operation": operation,
        "CreationTime": "2026-12-24T06:15:32", "UserId": "ana@example.com",
        "ClientIP": "203.0.113.45", "ResultStatus": "Success",
        "LogonError": "InvalidUserNameOrPassword", "Workload": "AzureActiveDirectory", **more,
    }


class World:
    """State of both fakes, changed by the tests."""

    def __init__(self):
        self.now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
        self.subscribed, self.starts = {ENTRA, EXCHANGE}, []
        self.blobs = {}  # id -> (type, created, records or status code)
        self.received, self.graylog_status = [], 202
        self.graylog_limit = None
        self.page_size, self.fail_next, self.windows = 100, [], []
        self.foreign_uri = False

    def add(self, name, records, kind=ENTRA, age=timedelta(hours=1)):
        self.blobs[name] = (kind, self.now - age, records)

    @property
    def events(self):
        return [m for m in self.received if m.get("_event_group") != "collector"]

    @property
    def ids(self):
        return [m["_event_id"] for m in self.events]


@pytest.fixture
def world():
    return World()


@pytest.fixture
def collector(world, tmp_path, monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def answer(self, status, body=b"", headers=()):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/gelf":
                if world.graylog_limit is not None and len(world.received) >= world.graylog_limit:
                    return self.answer(503)
                if world.graylog_status == 202:
                    world.received.append(json.loads(data))
                return self.answer(world.graylog_status)
            kind = parse_qs(urlsplit(self.path).query)["contentType"][0]
            world.starts.append(kind)
            world.subscribed.add(kind)
            return self.answer(200, {"contentType": kind, "status": "enabled"})

        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer good"
            if world.fail_next:
                return self.answer(world.fail_next.pop(0), {"error": {"code": "AF50000", "message": "x"}},
                                   [("Retry-After", "7")])
            parts = urlsplit(self.path)
            query = {k: v[0] for k, v in parse_qs(parts.query).items()}
            if parts.path.endswith("/subscriptions/list"):
                return self.answer(200, [{"contentType": t, "status": "enabled"} for t in world.subscribed])
            if parts.path.endswith("/subscriptions/content"):
                start, end = (datetime.fromisoformat(query[k] + "+00:00") for k in ("startTime", "endTime"))
                assert end - start <= timedelta(hours=24)
                assert world.now - start <= timedelta(days=7)
                world.windows.append((query["contentType"], start, end))
                found = [n for n, (t, at, _) in world.blobs.items()
                         if t == query["contentType"] and start <= at < end]
                page = int(query.get("nextPage", 0))
                chunk = found[page * world.page_size:(page + 1) * world.page_size]
                headers = []
                if (page + 1) * world.page_size < len(found):
                    base = self.path.split("&nextPage")[0]
                    headers = [("NextPageUri", f"{feed.API}{base}&nextPage={page + 1}")]
                root = "https://evil.example" if world.foreign_uri else feed.API
                return self.answer(200, [{"contentId": n, "contentUri": f"{root}/blob/{n}",
                                          "contentCreated": world.blobs[n][1].strftime("%Y-%m-%dT%H:%M:%S.000Z")}
                                         for n in chunk], headers)
            records = world.blobs[parts.path.rsplit("/", 1)[1]][2]
            if isinstance(records, int):
                return self.answer(records, {"error": {"code": "AF20051", "message": "expired"}})
            return self.answer(200, records)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setattr(feed, "API", base)
    monkeypatch.setattr(feed, "get_token", lambda *_: {"access_token": "good", "expires_in": 3600})
    world.waits = []

    def quick_feed(pair, tenant, client, _wait):
        return feed.Feed(pair, tenant, client, world.waits.append)

    store = Store(tmp_path / "test.db")
    store.set(gelf_url=f"{base}/gelf", m365_tenant_id=TENANT, m365_client_id=TENANT, collect="1",
              source_name="Example Ltd")
    pair = certs.ensure_m365(tmp_path / "certs")
    yield Collector(store, pair, feed_factory=quick_feed, now=lambda: world.now)
    server.shutdown()


def test_forwards_once(world, collector):
    world.add("a", [sign_in(1), sign_in(2, "UserLoggedIn")])
    assert collector.run_once() and collector.run_once()
    assert world.ids == ["event-1", "event-2"]
    failed = world.events[0]
    assert failed["_outcome"] == "failure" and failed["_src_ip"] == "203.0.113.45"
    assert failed["_event_time"] == "2026-12-24T06:15:32Z" and "timestamp" not in failed
    assert "_result_status" not in failed
    assert collector.store.get("events_sent") == "2"


def test_same_event_in_two_blobs_is_sent_once(world, collector):
    world.add("a", [sign_in(1)])
    world.add("b", [sign_in(1), sign_in(2)])
    collector.run_once()
    assert world.ids == ["event-1", "event-2"]


def test_steps_of_one_sign_in_share_an_id_and_are_all_sent(world, collector):
    steps = [
        sign_in(1, ErrorNumber="50074", LogonError="UserStrongAuthClientAuthNRequiredInterrupt"),
        sign_in(1, ErrorNumber="50203", LogonError=None),
        sign_in(1, "UserLoggedIn", CreationTime="2026-12-24T06:16:01"),
    ]
    world.add("a", steps[:2])
    world.add("b", steps[2:])
    collector.run_once()
    assert [m["_outcome"] for m in world.events] == ["interrupted", "interrupted", "success"]
    assert world.events[1]["_logon_error"] == "AuthenticatorAppRegistrationPrompt"


def test_missing_user_name_is_found_by_id(world, collector):
    key = "33333333-3333-3333-3333-333333333333"
    world.add("a", [sign_in(1, UserId="Not Available", UserKey=key), sign_in(2, UserKey=key),
                    sign_in(3, UserId="Not Available", UserKey="Not Available")])
    collector.run_once()
    assert [m["_user"] for m in world.events] == ["ana@example.com", "ana@example.com", "Not Available"]


def test_fetch_again(world, collector):
    world.add("old", [sign_in(1)], age=timedelta(days=5))
    world.add("new", [sign_in(2)])
    collector.run_once()
    assert world.ids == ["event-2"]
    collector.store.set(refetch_days="7")
    world.add("fresh", [sign_in(3)], age=timedelta(minutes=1))
    assert collector.run_once() and collector.run_once()
    assert world.ids == ["event-2", "event-1", "event-2", "event-3"]
    # Never sent but old, sent before, and new since the last round.
    assert [m.get("_backfill") for m in world.events] == [None, "yes", "yes", None]
    world.now += timedelta(minutes=5)
    world.add("later", [sign_in(4)], age=timedelta(minutes=1))
    collector.run_once()
    assert world.ids[-1] == "event-4" and "_backfill" not in world.events[-1]
    assert not collector.store.get("last_gap")


def test_waits_for_the_tenant_name(world, collector):
    world.add("a", [sign_in(1)])
    collector.store.delete("source_name")
    assert not collector.run_once() and not world.ids
    assert "tenant name" in collector.store.get("last_error")
    collector.store.set(source_name="Example Ltd")
    assert collector.run_once() and world.ids == ["event-1"]


def test_every_message_keeps_the_contract(world, collector):
    messy = {"Id": "x", "RecordType": 1, "Operation": "Set-Mailbox", "CreationTime": "2026-12-24T07:15:32.1234567+01:00",
             "UserId": True, "ClientIP": "[2001:db8::1]:443", "ObjectId": {"a": [1]}, "ResultStatus": False,
             "InterSystemsId": None, "ApplicationId": ["x"], "Parameters": [{"Name": "P", "Value": [1, {"b": None}]}]}
    world.add("a", [sign_in(1), sign_in(2, ClientIP="<null>")])
    world.add("b", [messy], kind=EXCHANGE)
    collector.run_once()
    assert len(world.received) == 4
    for message in world.received:
        assert message["_tenant"] == "Example Ltd" and message["_tenant_id"] == TENANT
        assert datetime.strptime(message["_event_time"], "%Y-%m-%dT%H:%M:%SZ")
        for name, value in message.items():
            if name.startswith("_"):
                kind = events.FIELDS[name[1:]]
                assert type(value) is (int if kind == events.NUMBER else str), name
    by_id = {m.get("_event_id"): m for m in world.received}
    assert "_src_ip" not in by_id["event-2"]
    assert by_id["x"]["_src_ip"] == "2001:db8::1" and by_id["x"]["_event_time"] == "2026-12-24T06:15:32Z"


def test_agreed_names_are_not_changed():
    agreed = {"log_source", "event_group", "user", "src_ip", "operation", "outcome", "error_number",
              "logon_error", "correlation_id", "tenant", "tenant_id", "event_time", "backfill"}
    assert {name for name, kind in events.FIELDS.items() if kind == events.TEXT} >= agreed


def test_field_list_in_the_documentation_is_complete():
    text = (Path(__file__).parent.parent / "docs/FIELDS.md").read_text("utf-8")
    documented = dict(re.findall(r"^\| `(\w+)` \| (text|number) \|", text, re.M))
    assert documented == events.FIELDS


def test_large_record_fits_a_gelf_udp_message():
    message = events.to_gelf({"Operation": "x", "Big": "č" * 300_000}, "other", "t", "i")
    assert len(json.dumps(message, ensure_ascii=False).encode()) < 120_000


def test_all_pages_are_read(world, collector):
    world.page_size = 2
    for n in range(5):
        world.add(f"b{n}", [sign_in(n)])
    assert collector.run_once()
    assert len(world.ids) == 5


def test_graylog_outage_loses_and_repeats_nothing(world, collector):
    world.add("a", [sign_in(n) for n in range(6)])
    world.graylog_limit = 3  # Stops in the middle of the blob.
    assert not collector.run_once()
    assert "503" in collector.store.get("last_error")
    assert len(world.ids) == 3
    world.graylog_limit = None
    world.now += timedelta(minutes=30)
    assert collector.run_once()
    assert sorted(world.ids) == [f"event-{n}" for n in range(6)]
    assert collector.store.get("last_error") == ""


def test_catches_up_after_three_days(world, collector):
    collector.run_once()
    world.now += timedelta(days=3)
    for hours in (1, 30, 60, 71):
        world.add(f"h{hours}", [sign_in(hours)], age=timedelta(hours=hours))
    assert collector.run_once()
    assert len(world.ids) == 4 and not collector.store.get("last_gap")


def test_long_outage_is_reported_as_a_gap(world, collector):
    collector.run_once()
    world.now += timedelta(days=9)
    world.add("new", [sign_in(1)], age=timedelta(days=5))
    assert collector.run_once()
    assert world.ids == ["event-1"]
    assert "2026-12-24 12:00" in collector.store.get("last_gap")


def test_expired_content_does_not_block_the_rest(world, collector):
    world.add("gone", 400)
    world.add("fine", [sign_in(1)])
    assert collector.run_once()
    assert world.ids == ["event-1"] and "AF20051" in collector.store.get("last_gap")


def test_waits_when_microsoft_throttles(world, collector):
    world.add("a", [sign_in(1)])
    world.fail_next = [429, 503]
    assert collector.run_once()
    assert world.waits == [7, 7] and world.ids == ["event-1"]


def test_gives_up_and_retries_later(world, collector):
    world.add("a", [sign_in(1)])
    world.fail_next = [500] * 4
    assert not collector.run_once()
    assert world.received[-1]["_collector_state"] == "error"
    assert collector.run_once() and world.ids == ["event-1"]


def test_refused_message_is_skipped_and_counted(world, collector):
    world.add("a", [sign_in(1)])
    world.graylog_status = 413
    collector.run_once()
    assert collector.store.get("events_skipped") == "1"


def test_token_never_goes_to_another_host(world, collector):
    world.foreign_uri = True
    world.add("a", [sign_in(1)])
    assert not collector.run_once()
    assert "another host" in collector.store.get("last_error")


def test_subscribes_at_most_every_15_minutes(world, collector):
    world.subscribed = set()
    collector.run_once()
    assert world.starts == [ENTRA, EXCHANGE]
    world.subscribed = set()
    collector.run_once()
    assert len(world.starts) == 2
    world.now += timedelta(minutes=20)
    collector.run_once()
    assert len(world.starts) == 4


def test_groups_can_be_turned_off(world, collector):
    collector.store.set(groups="signin")
    world.add("a", [sign_in(1), {"Id": "u", "Operation": "Add user.", "RecordType": 8}])
    collector.run_once()
    assert world.ids == ["event-1"]
    assert {w[0] for w in world.windows} == {ENTRA}


# Events


@pytest.mark.parametrize(
    ("kind", "record", "group"),
    [
        (ENTRA, {"Operation": "UserLoggedIn"}, "signin"),
        (ENTRA, {"Operation": "Add user."}, "identity"),
        (ENTRA, {"Operation": "Add member to role."}, "identity"),
        (ENTRA, {"Operation": "Consent to application."}, "application"),
        (ENTRA, {"Operation": "Add app role assignment grant to user."}, "application"),
        (ENTRA, {"Operation": "Set domain authentication."}, "tenant"),
        (ENTRA, {"Operation": "Something new"}, "other"),
        (EXCHANGE, {"Operation": "Set-Mailbox", "RecordType": 1}, "exchange"),
        (EXCHANGE, {"Operation": "UpdateInboxRules", "RecordType": 2}, "exchange"),
        (EXCHANGE, {"Operation": "MailItemsAccessed", "RecordType": 50}, None),
    ],
)
def test_groups(kind, record, group):
    assert events.classify(kind, record) == group


@pytest.mark.parametrize(
    ("operation", "parameters", "expected"),
    [
        ("Add member to role.", {}, "role_assigned"),
        ("Remove member from role.", {}, None),
        ("Update application – Certificates and secrets management ", {}, "app_access"),
        ("New-InboxRule", {"ForwardTo": "x@evil.example"}, "mail_rule"),
        ("Set-Mailbox", {"ForwardingSmtpAddress": "smtp:x@evil.example"}, "mail_forwarding"),
        ("Set-Mailbox", {"ForwardingSmtpAddress": ""}, None),
        ("Set-Mailbox", {"MaxSendSize": "35 MB"}, None),
        ("Set-AdminAuditLogConfig", {"UnifiedAuditLogIngestionEnabled": "False"}, "audit_disabled"),
        ("Set-AdminAuditLogConfig", {"UnifiedAuditLogIngestionEnabled": "True"}, None),
    ],
)
def test_notable(operation, parameters, expected):
    listed = [{"Name": name, "Value": value} for name, value in parameters.items()]
    assert events.notable({"Operation": operation, "Parameters": listed}) == expected


@pytest.mark.parametrize(
    ("code", "name", "outcome"),
    [
        ("50126", "InvalidUserNameOrPassword", "failure"),
        ("50053", "IdsLocked", "failure"),
        ("53003", "BlockedByConditionalAccess", "failure"),
        ("500121", None, "failure"),
        ("12345", "SomethingNew", "failure"),
        ("12345", "SomethingNewInterrupt", "interrupted"),
        ("65001", "DelegationDoesNotExist", "interrupted"),
        ("9002341", None, "interrupted"),
    ],
)
def test_real_failures_and_extra_steps(code, name, outcome):
    record = sign_in(1, ErrorNumber=code, LogonError=name)
    assert events.to_gelf(record, "signin", "t", "i")["_outcome"] == outcome


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("203.0.113.45", "203.0.113.45"), ("203.0.113.45:51234", "203.0.113.45"),
        ("[2001:db8::1]:443", "2001:db8::1"), ("2001:db8::1", "2001:db8::1"),
        ("::ffff:203.0.113.45", "203.0.113.45"), ("fe80::1%eth0", "fe80::1"), ("", None), (None, None), ("<null>", None),
    ],
)
def test_ip(raw, clean):
    assert events.clean_ip(raw) == clean


def test_odd_records_do_not_break_the_conversion():
    odd = {"Operation": None, "Parameters": "text", "ExtendedProperties": [None, {}], "UserId": 5,
           "DeviceProperties": None, "ObjectId": "x" * 50_000}
    message = events.to_gelf(odd, "other", "t", "i")
    assert message["short_message"] and len(message["_target"]) == events.MAX_FIELD
    json.dumps(message)


# Content pack


def test_content_pack_is_consistent():
    pack = contentpack.build(port=12202)
    assert pack["parameters"][1]["default_value"] == 12202
    ids = [entity["id"] for entity in pack["entities"]]
    assert len(ids) == len(set(ids)) == 11
    text = json.dumps(pack)
    assert text == json.dumps(contentpack.build(port=12202))
    board = next(e for e in pack["entities"] if e["type"]["name"] == "dashboard")["data"]
    (query_id, state), = board["state"].items()
    query, = board["search"]["queries"]
    assert query["id"] == query_id
    searches = {s["id"] for s in query["search_types"]}
    assert {i for group in state["widget_mapping"].values() for i in group} == searches
    cells = set()
    for place in state["positions"].values():
        for col in range(place["col"], place["col"] + place["width"]):
            assert 1 <= col <= 12
            for row in range(place["row"], place["row"] + place["height"]):
                assert (col, row) not in cells
                cells.add((col, row))


def test_content_pack_only_searches_fields_we_send():
    record = sign_in(1, ApplicationId="a", ErrorNumber="1")
    change = {"Operation": "Add member to role.", "ObjectId": "o", "UserId": "u",
              "ModifiedProperties": [{"Name": "Role", "NewValue": "Admin"}]}
    sent = set(events.to_gelf(record, "signin", "t", "i")) | set(events.to_gelf(change, "identity", "t", "i"))
    known = {name.lstrip("_") for name in sent} | {"timestamp", "collector_state"}
    known |= {"what"}  # made from two of them
    for entity in contentpack.build()["entities"]:
        if entity["type"]["name"] == "event_definition":
            config = entity["data"]["config"]
            assert set(entity["data"]["field_spec"]) | set(config["group_by"]) <= known
        if entity["type"]["name"] == "dashboard":
            for widget in next(iter(entity["data"]["state"].values()))["widgets"]:
                used = set(widget["config"].get("fields", []))
                for pivot in widget["config"].get("row_pivots", []):
                    used |= set(pivot["fields"])
                assert used <= known


def _alerts_of(pack):
    return {e["data"]["title"]["@value"]: e["data"] for e in pack["entities"] if e["type"]["name"] == "event_definition"}


def test_alerts():
    alerts = _alerts_of(contentpack.build())
    assert len(alerts) == 8
    for title, data in alerts.items():
        assert ("NOT _exists_:backfill" in data["config"]["query"]["@value"]) == title.startswith("M365:")
        assert data["config"]["streams"] == [contentpack.STREAM]
        assert data["notifications"] == [] and data["is_scheduled"]["@value"]
        assert set(data["key_spec"]) <= set(data["field_spec"])


def test_alerts_by_mail():
    plain, pack = contentpack.build(), contentpack.build(mail_to=["a@example.com"], mail_rev=1)
    assert pack["rev"] == plain["rev"] + 1 and pack["id"] == plain["id"]
    note, = (e for e in pack["entities"] if e["type"]["name"] == "notification")
    assert note["data"]["config"]["email_recipients"] == ["a@example.com"]
    assert all(d["notifications"][0]["notification_id"]["@value"] == note["id"] for d in _alerts_of(pack).values())
