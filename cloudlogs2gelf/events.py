"""Turn Microsoft 365 audit records into GELF messages.

Everything here is a pure function, so new record shapes are easy to test.
"""

import hashlib
import ipaddress
import json
from collections.abc import Callable
from typing import Any
from datetime import datetime, timezone
from uuid import UUID

GROUPS = {
    "signin": "Sign-ins, successful and failed",
    "identity": "Users, groups, roles and passwords",
    "application": "App registrations, consents and credentials",
    "tenant": "Tenant settings, domains and policies",
    "exchange": "Exchange settings, forwarding and inbox rules",
    "other": "Other directory events",
}

ENTRA = "Audit.AzureActiveDirectory"
EXCHANGE = "Audit.Exchange"

SIGN_INS = {"UserLoggedIn": "success", "UserLoginFailed": "failure"}
# Microsoft records every extra step of a sign-in as "UserLoginFailed". These
# steps are not failures. Codes that are not listed stay failures. The names are
# used when the record has no LogonError.
INTERRUPTS = {
    "16001": "UserAccountSelectionInvalid",
    "50058": "UserInformationNotProvided",
    "50072": "UserStrongAuthEnrollmentRequiredInterrupt",
    "50074": "UserStrongAuthClientAuthNRequiredInterrupt",
    "50076": "UserStrongAuthClientAuthNRequired",
    "50079": "UserStrongAuthEnrollmentRequired",
    "50097": "DeviceAuthenticationRequired",
    "50125": "PasswordResetRegistrationRequiredInterrupt",
    "50127": "BrokerAppNotInstalled",
    "50129": "DeviceIsNotWorkplaceJoined",
    "50140": "KmsiInterrupt",
    "50158": "ExternalSecurityChallenge",
    "50199": "CmsiInterrupt",
    "50203": "AuthenticatorAppRegistrationPrompt",
    "65001": "DelegationDoesNotExist",
    "9002341": "SingleSignOnPermissionRequired",
}
EXCHANGE_ADMIN = 1  # AuditLogRecordType

# Checked in order. The first group with a matching word wins, so "Add app role
# assignment grant to user" is an application event and not an identity event.
_ENTRA_WORDS = (
    ("application", ("application", "service principal", "consent", "app role",
                     "delegated permission", "oauth")),
    ("tenant", ("domain", "company", "policy", "partner", "federation", "tenant")),
    ("identity", ("user", "role", "password", "group", "member", "device", "authentication")),
)

MAX_FIELD = 8_000  # The search index refuses very long keyword values.
# In bytes. Graylog may pass messages on over GELF UDP, which cannot carry more
# than about 180 KB and drops larger ones without an error.
MAX_FULL = 100_000

# The message contract. Other systems rely on these names and types, so a name
# or type may only change by agreement. docs/FIELDS.md describes every field.
TEXT, NUMBER = "text", "number"
FIELDS = {
    "log_source": TEXT,
    "tenant": TEXT,
    "tenant_id": TEXT,
    "event_group": TEXT,
    "event_time": TEXT,
    "event_id": TEXT,
    "operation": TEXT,
    "outcome": TEXT,
    "user": TEXT,
    "user_id": TEXT,
    "src_ip": TEXT,
    "logon_error": TEXT,
    "error_number": TEXT,
    "correlation_id": TEXT,
    "notable": TEXT,
    "target": TEXT,
    "details": TEXT,
    "result_status": TEXT,
    "app_id": TEXT,
    "user_agent": TEXT,
    "os": TEXT,
    "browser": TEXT,
    "workload": TEXT,
    "backfill": TEXT,
    "collector_state": TEXT,
    "collector_version": TEXT,
    "events_forwarded": NUMBER,
    "certificate_days_left": NUMBER,
}


def content_types(groups: set[str]) -> list[str]:
    types = []
    if groups - {"exchange"}:
        types.append(ENTRA)
    if "exchange" in groups:
        types.append(EXCHANGE)
    return types


def classify(content_type: str, record: dict) -> str | None:
    """Return the event group, or None for records that are never forwarded."""
    operation = str(record.get("Operation", ""))
    if content_type == EXCHANGE:
        # Outlook for Windows reports inbox rules as a mailbox action, not as a
        # setting. All other mailbox actions are left out.
        if record.get("RecordType") == EXCHANGE_ADMIN or operation == "UpdateInboxRules":
            return "exchange"
        return None
    if operation in SIGN_INS:
        return "signin"
    lowered = operation.lower()
    for group, words in _ENTRA_WORDS:
        if any(word in lowered for word in words):
            return group
    return "other"


def clean_ip(value: Any) -> str | None:
    """Return the address without a port, or None if it is not an address."""
    text = str(value or "").strip()
    if text.startswith("["):
        text = text[1:].split("]")[0]
    elif text.count(":") == 1:
        text = text.split(":")[0]
    text = text.split("%")[0]  # IPv6 zone, such as fe80::1%eth0
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def iso_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def event_time(value: Any) -> str | None:
    try:
        moment = datetime.fromisoformat(str(value).strip())
    except ValueError:
        return None
    # Microsoft sends UTC without saying so.
    return iso_utc(moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc))


def build(host: str, short: str, fields: dict[str, Any], full: str | None = None) -> dict:
    """Assemble a GELF message. Every extra field ends up as text or a number.

    There is no "timestamp": Graylog then uses the time of arrival, and alerts
    that search the last minutes also see records that Microsoft delivered late.
    """
    message: dict[str, Any] = {"version": "1.1", "host": host, "short_message": short[:MAX_FIELD]}
    if full:
        message["full_message"] = full.encode("utf-8", "replace")[:MAX_FULL].decode("utf-8", "ignore")
    for name, value in fields.items():
        if FIELDS[name] == NUMBER:
            message[f"_{name}"] = int(value)
        elif _filled(value):
            message[f"_{name}"] = str(value)[:MAX_FIELD]
    return message


def _pairs(value: Any) -> dict[str, Any]:
    """[{"Name": n, "Value": v}] as a dict. NewValue is used where present."""
    if not isinstance(value, list):
        return {}
    return {
        str(item["Name"]): item.get("NewValue", item.get("Value"))
        for item in value
        if isinstance(item, dict) and item.get("Name")
    }


def fingerprint(record: dict) -> str:
    """Identify a record by its content.

    The Id is not enough: Microsoft gives the same Id to separate steps of one
    sign-in, such as the MFA prompt and the result that follows it.
    """
    text = json.dumps(record, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _outcome(record: dict, operation: str) -> str | None:
    outcome = SIGN_INS.get(operation)
    if outcome == "failure" and (
        str(record.get("ErrorNumber")) in INTERRUPTS
        or str(record.get("LogonError", "")).endswith("Interrupt")
    ):
        return "interrupted"
    return outcome


def _user_name(record: dict) -> str | None:
    """The sign-in name, also when UserId says "Not Available"."""
    candidates = [record.get("UserId")]
    if isinstance(record.get("Actor"), list):
        candidates += [a.get("ID") for a in record["Actor"] if isinstance(a, dict)]
    return next((c for c in candidates if isinstance(c, str) and "@" in c), None)


def _user_id(record: dict) -> str | None:
    try:
        return str(UUID(str(record.get("UserKey"))))
    except ValueError:
        return None


def known_user(record: dict) -> tuple[str, str] | None:
    """The user's object ID and name, when the record holds both."""
    identifier, name = _user_id(record), _user_name(record)
    return (identifier, name) if identifier and name else None


def _filled(value: Any) -> bool:
    return str(value or "").strip().lower() not in ("", "[]", "null", "none", "$null")


def notable(record: dict) -> str | None:
    """Name the kind of change that often follows an account takeover."""
    operation = str(record.get("Operation", "")).strip()
    lowered = operation.lower()
    parameters = _pairs(record.get("Parameters"))

    if lowered.startswith(("add member to role", "add eligible member to role")):
        return "role_assigned"
    if (
        lowered.startswith(
            (
                "consent to application",
                "add delegated permission grant",
                "add app role assignment to service principal",
                "add service principal credentials",
            )
        )
        or "certificates and secrets management" in lowered
    ):
        return "app_access"
    if operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules"):
        return "mail_rule"
    if operation in ("New-TransportRule", "Set-TransportRule"):
        return "mail_rule"
    if operation == "Set-Mailbox":
        if any(_filled(parameters.get(n)) for n in ("ForwardingSmtpAddress", "ForwardingAddress")):
            return "mail_forwarding"
        if str(parameters.get("AuditEnabled", "")).lower() == "false":
            return "audit_disabled"
    if operation == "Set-MailboxAuditBypassAssociation":
        return "audit_disabled"
    if operation == "Set-AdminAuditLogConfig":
        if str(parameters.get("UnifiedAuditLogIngestionEnabled", "")).lower() == "false":
            return "audit_disabled"
    return None


def _details(record: dict) -> str | None:
    """One readable line with what was changed."""
    changes = _pairs(record.get("Parameters")) or _pairs(record.get("ModifiedProperties"))
    parts = [
        f"{name}={' '.join(str(value).split())}" for name, value in changes.items() if _filled(value)
    ]
    return "; ".join(parts) or None


def to_gelf(
    record: dict,
    group: str,
    tenant: str,
    tenant_id: str,
    backfill: bool = False,
    find_user: Callable[[str], str | None] = lambda _: None,
) -> dict:
    operation = str(record.get("Operation", "unknown")).strip()
    extended = _pairs(record.get("ExtendedProperties"))
    device = _pairs(record.get("DeviceProperties"))
    outcome = _outcome(record, operation)
    user_id = _user_id(record)
    user = (
        _user_name(record) or (user_id and find_user(user_id)) or record.get("UserId") or user_id
    )
    reason = record.get("LogonError") or INTERRUPTS.get(str(record.get("ErrorNumber")))
    ip = clean_ip(record.get("ClientIP")) or clean_ip(record.get("ActorIpAddress"))
    fields = {
        "log_source": "m365",
        "tenant": tenant,
        "tenant_id": tenant_id,
        "event_group": group,
        "event_time": event_time(record.get("CreationTime")),
        "event_id": record.get("Id"),
        "operation": operation,
        # Taken from the operation. ResultStatus can say "Success" for a failed sign-in.
        "outcome": outcome,
        "user": user,
        "user_id": user_id,
        "src_ip": ip,
        "logon_error": reason if outcome else None,
        "error_number": record.get("ErrorNumber") if outcome else None,
        "result_status": None if outcome else record.get("ResultStatus"),
        "target": None if outcome else record.get("ObjectId"),
        "details": None if outcome else _details(record),
        "notable": notable(record),
        "correlation_id": record.get("InterSystemsId"),
        "app_id": record.get("ApplicationId"),
        "user_agent": extended.get("UserAgent"),
        "os": device.get("OS"),
        "browser": device.get("BrowserType"),
        "workload": record.get("Workload"),
        "backfill": "yes" if backfill else None,
    }
    summary = [operation, user, ip, fields["logon_error"], fields["target"]]
    short = " ".join(str(part) for part in summary if _filled(part))
    return build(tenant, short, fields, json.dumps(record, ensure_ascii=False))
