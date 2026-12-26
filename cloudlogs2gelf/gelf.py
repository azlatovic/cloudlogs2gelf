"""Send GELF over HTTP. Graylog answers 202 for every message it accepts."""

from urllib.parse import urlsplit

import requests

DEFAULT_URL = "http://127.0.0.1:12202/gelf"
TIMEOUT = 10


class GelfError(Exception):
    """Graylog cannot take messages now. Try again later."""


class GelfRejected(Exception):
    """Graylog refused this one message. Sending it again will not help."""


def valid_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and bool(parts.hostname) and parts.port != 0
    except ValueError:
        return False


class GelfSender:
    def __init__(self, url: str):
        self.url = url
        self.session = requests.Session()
        # Graylog is a direct neighbor, never behind a proxy.
        self.session.trust_env = False

    def send(self, message: dict) -> None:
        try:
            response = self.session.post(
                self.url, json=message, timeout=TIMEOUT, allow_redirects=False
            )
        except requests.RequestException as error:
            raise GelfError(
                f"Graylog does not answer at {self.url} ({type(error).__name__})."
            ) from error
        if response.status_code == 202:
            return
        if response.status_code in (400, 413):
            raise GelfRejected(f"Graylog refused a message ({response.status_code}).")
        raise GelfError(f"Graylog answered {response.status_code} at {self.url}, expected 202.")
