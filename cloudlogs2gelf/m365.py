"""Microsoft 365 source: sign-in with the certificate and the connection test."""

import base64
import json
from dataclasses import dataclass
from importlib import resources
from uuid import UUID

import msal
import requests

from . import __version__
from .certs import CertPair

API = "https://manage.office.com"
PERMISSION = "ActivityFeed.Read"
TIMEOUT = 20


@dataclass(frozen=True)
class TestResult:
    ok: bool
    message: str


def parse_guid(value: str) -> str | None:
    try:
        return str(UUID(value.strip()))
    except ValueError:
        return None


def setup_script(pair: CertPair) -> str:
    """The PowerShell script, with the public certificate filled in."""
    template = resources.files(__package__).joinpath("assets/setup-m365.ps1").read_text("utf-8")
    return (
        template.replace("@@CERTIFICATE@@", pair.der_base64)
        .replace("@@THUMBPRINT@@", pair.thumbprint)
        .replace("@@VERSION@@", __version__)
    )


def get_token(pair: CertPair, tenant_id: str, client_id: str) -> dict:
    app = msal.ConfidentialClientApplication(
        client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
        client_credential={
            "private_key": pair.key_path.read_text(),
            "public_certificate": pair.cert_path.read_text(),
        },
        timeout=TIMEOUT,
    )
    return app.acquire_token_for_client([f"{API}/.default"])


def _roles(token: str) -> list[str]:
    """Read the roles from the token. Used only to explain what is missing."""
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload)).get("roles", [])


# Entra error codes that have a clear cause and fix.
_HINTS = {
    90002: "The tenant was not found. Check the Tenant ID.",
    900023: "The tenant was not found. Check the Tenant ID.",
    700016: "The app was not found in this tenant. Check the Client ID, or run the script.",
    700027: "The app does not have this certificate. Download the script again and run it.",
    7000222: "The certificate has expired.",
}


def test_connection(pair: CertPair, tenant_id: str, client_id: str) -> TestResult:
    try:
        token = get_token(pair, tenant_id, client_id)
        if "access_token" not in token:
            for code in token.get("error_codes", []):
                if code in _HINTS:
                    return TestResult(False, _HINTS[code])
            description = token.get("error_description") or token.get("error") or "unknown error"
            return TestResult(False, f"Sign-in failed: {description.splitlines()[0]}")
        if PERMISSION not in _roles(token["access_token"]):
            return TestResult(
                False,
                f"Sign-in works, but the {PERMISSION} permission is missing. "
                "Run the script again. A new permission can take a few minutes to apply.",
            )
        response = requests.get(
            f"{API}/api/v1.0/{tenant_id}/activity/feed/subscriptions/list",
            params={"PublisherIdentifier": tenant_id},
            headers={"Authorization": f"Bearer {token['access_token']}"},
            timeout=TIMEOUT,
        )
    except ValueError as error:
        # MSAL raises this when the tenant does not exist.
        return TestResult(False, f"Sign-in failed. Check the Tenant ID. ({str(error)[:200]})")
    except requests.RequestException as error:
        return TestResult(False, f"Microsoft could not be reached: {type(error).__name__}")
    if response.ok:
        return TestResult(True, "Connected. The app can read the audit feed.")
    return TestResult(
        False, f"The audit feed answered {response.status_code}: {response.text[:300]}"
    )
