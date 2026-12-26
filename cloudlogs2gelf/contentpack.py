"""Build the Graylog content pack: input, stream, dashboard and alert definitions.

The layout follows the content pack model of Graylog 7.2
(org.graylog2.contentpacks.model in graylog2-server).
"""

import uuid
from typing import Any

from . import __version__

# Raise this when the content changes. Graylog keeps revisions side by side.
REVISION = 4
GRAYLOG = "7.2.0"
CREATED = "2026-12-24T12:00:00.000Z"
_NAMESPACE = uuid.UUID("6c1b7a0e-51f4-4c5e-9f3b-0c9d1f3f7a52")

DAY = 86_400
MINUTE_MS = 60_000


def _id(name: str) -> str:
    """The same name always gives the same ID, so revisions line up."""
    return str(uuid.uuid5(_NAMESPACE, name))


STREAM = _id("stream")


def _value(value: Any) -> dict:
    kind = {bool: "boolean", int: "integer", str: "string"}[type(value)]
    return {"@type": kind, "@value": value}


def _parameter(name: str) -> dict:
    return {"@type": "parameter", "@value": name}


def _entity(kind: str, version: str, name: str, data: dict) -> dict:
    return {
        "v": "1",
        "type": {"name": kind, "version": version},
        "id": STREAM if name == "stream" else _id(name),
        "data": data,
        "constraints": [{"type": "server-version", "version": f">={GRAYLOG}"}],
    }


def _input() -> dict:
    configuration = {
        "bind_address": _parameter("GELF_ADDRESS"),
        "port": _parameter("GELF_PORT"),
        "recv_buffer_size": _value(1_048_576),
        "number_worker_threads": _value(2),
        "tls_enable": _value(False),
        "tls_cert_file": _value(""),
        "tls_key_file": _value(""),
        "tls_key_password": _value(""),
        "tls_client_auth": _value("disabled"),
        "tls_client_auth_cert_file": _value(""),
        "tcp_keepalive": _value(False),
        "enable_bulk_receiving": _value(False),
        "enable_cors": _value(False),
        # Directory records can be larger than the default of 64 KB.
        "max_chunk_size": _value(2_097_152),
        "idle_writer_timeout": _value(60),
        "decompress_size_limit": _value(8_388_608),
    }
    return _entity("input", "1", "input", {
        "title": _value("cloudlogs2gelf (GELF HTTP)"),
        "configuration": configuration,
        "static_fields": {},
        "type": _value("org.graylog2.inputs.gelf.http.GELFHttpInput"),
        "global": _value(False),
        "extractors": [],
    })


def _stream() -> dict:
    return _entity("stream", "1", "stream", {
        "title": _value("Cloud: Microsoft 365"),
        "description": _value("Audit and sign-in events forwarded by cloudlogs2gelf"),
        "disabled": _value(False),
        "matching_type": _value("AND"),
        "stream_rules": [{
            "type": _value("EXACT"),
            "field": _value("log_source"),
            "value": _value("m365"),
            "inverted": _value(False),
            "description": _value("Set by cloudlogs2gelf"),
        }],
        "alert_conditions": [],
        "alarm_callbacks": [],
        "outputs": [],
        "default_stream": _value(False),
        "remove_matches": _value(False),
    })


# Dashboard

_COUNT = {"type": "count", "id": "count()", "field": None}
_BY_COUNT = [{"type": "series", "field": "count()", "direction": "Descending"}]


def _widget(
    title: str,
    query: str,
    position: tuple[int, int, int, int],
    kind: str,
    rows: list[str] = [],
    split: str | None = None,
    fields: list[str] = [],
) -> dict:
    """One widget and the search that feeds it. The two must describe the same thing."""
    common = {
        "timerange": {"type": "relative", "from": DAY},
        "query": {"type": "elasticsearch", "query_string": query},
        "streams": [STREAM],
        "filter": None,
        "filters": [],
    }
    over_time = rows == ["timestamp"]
    interval = {"type": "auto", "scaling": 1.0}
    if kind == "messages":
        search = {"type": "messages", "name": None, "limit": 150, "offset": 0, "decorators": [],
                  "sort": [{"field": "timestamp", "order": "DESC"}]}
        config = {"fields": fields, "show_message_row": False, "show_summary": True,
                  "decorators": [],
                  "sort": [{"type": "pivot", "field": "timestamp", "direction": "Descending"}]}
    else:
        if over_time:
            row_groups = [{"type": "time", "fields": rows, "interval": interval}]
            row_pivots = [{"type": "time", "fields": rows, "config": {"interval": interval}}]
        else:
            row_groups = [{"type": "values", "fields": rows, "limit": 15}] if rows else []
            row_pivots = (
                [{"type": "values", "fields": rows, "config": {"limit": 15}}] if rows else []
            )
        columns = [split] if split else []
        sort = _BY_COUNT if rows and not over_time else []
        search = {
            "type": "pivot", "name": "chart", "series": [_COUNT], "sort": sort,
            "rollup": True, "row_groups": row_groups,
            "column_groups": [{"type": "values", "fields": columns, "limit": 5}] if split else [],
        }
        config = {
            "visualization": kind, "visualization_config": None, "event_annotation": False,
            "row_pivots": row_pivots,
            "column_pivots": (
                [{"type": "values", "fields": columns, "config": {"limit": 5}}] if split else []
            ),
            "series": [{"config": {"name": "Events"}, "function": "count()"}],
            "sort": sort, "rollup": True, "formatting_settings": None,
        }
    col, row, width, height = position
    widget_id, search_id = _id(f"widget {title}"), _id(f"search {title}")
    return {
        "title": title,
        "position": {"col": col, "row": row, "width": width, "height": height},
        "widget": {
            "id": widget_id,
            "type": "messages" if kind == "messages" else "aggregation",
            "config": config,
            **common,
        },
        "search": {"id": search_id, **search, **common},
    }


def _dashboard() -> dict:
    failed = "event_group:signin AND outcome:failure"
    signed_in = "event_group:signin AND outcome:success"
    widgets = [
        _widget("Failed sign-ins", failed, (1, 1, 3, 2), "numeric"),
        _widget("Successful sign-ins", signed_in, (4, 1, 3, 2), "numeric"),
        _widget("Notable changes", "_exists_:notable", (7, 1, 3, 2), "numeric"),
        _widget("Collector errors", "event_group:collector AND collector_state:error",
                (10, 1, 3, 2), "numeric"),
        _widget("Sign-ins over time", "event_group:signin", (1, 3, 12, 4), "bar",
                rows=["timestamp"], split="outcome"),
        _widget("Failed sign-ins by user", failed, (1, 7, 6, 5), "table", rows=["user"]),
        _widget("Failed sign-ins by IP address", failed, (7, 7, 6, 5), "table", rows=["src_ip"]),
        _widget("Reasons for failure", failed, (1, 12, 6, 5), "table", rows=["logon_error"]),
        _widget("Successful sign-ins by user and IP address", signed_in, (7, 12, 6, 5), "table",
                rows=["user", "src_ip"]),
        _widget("Latest sign-ins", "event_group:signin", (1, 17, 12, 6), "messages",
                fields=["event_time", "outcome", "user", "src_ip", "logon_error"]),
        _widget("Latest notable changes", "_exists_:notable", (1, 23, 12, 6), "messages",
                fields=["event_time", "notable", "operation", "user", "target"]),
    ]
    query_id = _id("query")
    return _entity("dashboard", "2", "dashboard", {
        "type": "DASHBOARD",
        "title": _value("Microsoft 365: sign-ins and changes"),
        "summary": _value("Who signed in, from where, and what changed"),
        "description": _value("Built by cloudlogs2gelf. Times are the time of arrival; "
                              "event_time holds the time of the event in UTC."),
        "owner": "cloudlogs2gelf",
        "created_at": CREATED,
        "properties": [],
        "requires": {},
        "search": {
            "queries": [{
                "id": query_id,
                "timerange": {"type": "relative", "from": DAY},
                "query": {"type": "elasticsearch", "query_string": ""},
                "filter": None,
                "filters": [],
                "search_types": [w["search"] for w in widgets],
            }],
            "parameters": [],
            "requires": {},
            "owner": "cloudlogs2gelf",
            "created_at": CREATED,
        },
        "state": {
            query_id: {
                "titles": {
                    "tab": {"title": "Overview"},
                    "widget": {w["widget"]["id"]: w["title"] for w in widgets},
                },
                "widgets": [w["widget"] for w in widgets],
                "widget_mapping": {w["widget"]["id"]: [w["search"]["id"]] for w in widgets},
                "positions": {w["widget"]["id"]: w["position"] for w in widgets},
                "formatting": {"highlighting": []},
                "display_mode_settings": {"positions": {}},
            }
        },
    })


# Alerts

def _alert(
    title: str,
    description: str,
    query: str,
    priority: int,
    minutes: int,
    group_by: list[str] = [],
    threshold: tuple[str, int] | None = None,
    fields: tuple[str, ...] = (),
    streams: tuple[str, ...] = (STREAM,),
    enabled: bool = True,
) -> dict:
    expression = None
    if threshold:
        operator, number = threshold
        expression = {
            "expr": operator,
            "left": {"expr": "number-ref", "ref": "count()"},
            "right": {"expr": "number", "value": number},
        }
    return _entity("event_definition", "1", f"alert {title}", {
        "title": _value(title),
        "description": _value(description),
        "priority": _value(priority),
        "alert": _value(True),
        "config": {
            "type": "aggregation-v1",
            "query": _value(query),
            "query_parameters": [],
            "filters": [],
            "streams": list(streams),
            "group_by": group_by,
            "series": [_COUNT] if threshold else [],
            "conditions": {"expression": expression},
            # Equal values: every message is searched exactly once.
            "search_within_ms": minutes * MINUTE_MS,
            "execute_every_ms": minutes * MINUTE_MS,
            "use_cron_scheduling": False,
            "event_limit": 0 if threshold else 100,
        },
        "field_spec": {
            name: {
                "data_type": "string",
                "providers": [{
                    "type": "template-v1",
                    "template": f"${{source.{name}}}",
                    "require_values": False,
                }],
            }
            for name in fields
        },
        "key_spec": [],
        "notification_settings": {"grace_period_ms": 0, "backlog_size": 10},
        "notifications": [],
        "storage": [],
        "is_scheduled": _value(enabled),
    })


def _m365_alerts() -> list[dict]:
    who = ("user", "operation", "target")
    # Old events that were fetched again by hand must not raise alerts.
    new = " AND NOT _exists_:backfill"
    failed = "event_group:signin AND outcome:failure" + new
    return [
        _alert("M365: many failed sign-ins for one user",
               "10 or more failed sign-ins for the same user in 15 minutes.",
               failed, 2, 15, ["user"], (">=", 10), ("user",)),
        _alert("M365: many failed sign-ins from one IP address",
               "20 or more failed sign-ins from the same address in 15 minutes.",
               failed, 2, 15, ["src_ip"], (">=", 20), ("src_ip",)),
        _alert("M365: role assigned", "Someone was given a directory role.",
               "notable:role_assigned" + new, 3, 5, fields=who),
        _alert("M365: app consent or credential",
               "An app was given access, or received a new secret or certificate.",
               "notable:app_access" + new, 3, 5, fields=who),
        _alert("M365: mail forwarding or rule",
               "Mail forwarding was turned on, or an inbox or transport rule was created or changed.",
               "notable:(mail_forwarding OR mail_rule)" + new, 3, 5, fields=who),
        _alert("M365: auditing turned off", "Auditing was turned off for the tenant or a mailbox.",
               "notable:audit_disabled" + new, 3, 5, fields=who),
        _alert("cloudlogs2gelf: errors", "The collector reported at least 3 errors in 30 minutes.",
               "event_group:collector AND collector_state:error", 2, 30, [], (">=", 3)),
        _alert("cloudlogs2gelf: silent", "No status message from the collector in 30 minutes.",
               "event_group:collector", 2, 30, [], ("<", 1)),
    ]


def _aunox_alerts(watch_silence: bool) -> list[dict]:
    """Alerts for aunox, an optional companion that sends its findings to Graylog.

    Its messages can end up in any stream, so these search all of them. Without
    aunox, the alert for silence would never stop, so it can start disabled.
    """
    status = "log_source:aunox AND aunox_type:status"
    return [
        _alert("aunox: attack", "aunox reported an attack attempt or something more serious.",
               "log_source:aunox AND aunox_type:alarm AND aunox_level:>=2", 3, 5, streams=(),
               fields=("aunox_rule", "aunox_level_name", "aunox_target_site", "user", "src_ip",
                       "event_time", "aunox_alarm_id")),
        _alert("aunox: errors", "aunox reported at least 2 errors in 15 minutes.",
               f"{status} AND aunox_state:error", 2, 15, [], (">=", 2), streams=()),
        _alert("aunox: silent", "No status message from aunox in 15 minutes. "
               "Enable this only if aunox sends to this Graylog.",
               status, 2, 15, [], ("<", 1), streams=(), enabled=watch_silence),
    ]


def build(address: str = "127.0.0.1", port: int = 12202) -> dict:
    def parameter(name: str, kind: str, title: str, description: str, default: Any) -> dict:
        return {"name": name, "type": kind, "title": title, "description": description,
                "default_value": default}

    return {
        "v": "1",
        "id": _id("pack"),
        "rev": REVISION,
        "name": "cloudlogs2gelf: Microsoft 365",
        "summary": "Input, stream, dashboard and alerts for Microsoft 365 sign-ins and changes",
        "description": f"Generated by cloudlogs2gelf {__version__}. "
                       "Alerts have no notification attached; add your own in Graylog.",
        "vendor": "cloudlogs2gelf",
        "url": "https://github.com/azlatovic/cloudlogs2gelf",
        "created_at": CREATED,
        "server_version": GRAYLOG,
        "parameters": [
            parameter("GELF_ADDRESS", "string", "Listen address",
                      "Keep 127.0.0.1 when cloudlogs2gelf runs on this server.", address),
            parameter("GELF_PORT", "integer", "Port",
                      "Must match the Graylog address in cloudlogs2gelf.", port),
        ],
        "entities": [
            _input(), _stream(), _dashboard(), *_m365_alerts(), *_aunox_alerts(watch_silence=False)
        ],
    }
