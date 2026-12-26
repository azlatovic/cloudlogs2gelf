"""Client for the Office 365 Management Activity API."""

import time
from collections.abc import Callable, Iterator
from datetime import datetime
from urllib.parse import urlsplit

import requests

from .certs import CertPair
from .m365 import API, TIMEOUT, get_token

ATTEMPTS = 4
MAX_WAIT = 60


class FeedError(Exception):
    def __init__(self, message: str, code: str = ""):
        super().__init__(message)
        self.code = code


class Feed:
    def __init__(
        self, pair: CertPair, tenant_id: str, client_id: str, wait: Callable[[float], object]
    ):
        self.pair, self.tenant_id, self.client_id = pair, tenant_id, client_id
        self.wait = wait  # Returns early when the collector is asked to stop.
        self.root = f"{API}/api/v1.0/{tenant_id}/activity/feed"
        self.session = requests.Session()
        self._token = ""
        self._token_ends = 0.0

    def _authorization(self, renew: bool = False) -> dict:
        if renew or time.monotonic() > self._token_ends:
            try:
                answer = get_token(self.pair, self.tenant_id, self.client_id)
            except (ValueError, requests.RequestException) as error:
                raise FeedError(f"Sign-in to Microsoft failed ({type(error).__name__}).") from error
            if "access_token" not in answer:
                text = answer.get("error_description") or answer.get("error") or "unknown error"
                raise FeedError(f"Sign-in to Microsoft failed: {text.splitlines()[0]}")
            self._token = answer["access_token"]
            self._token_ends = time.monotonic() + int(answer.get("expires_in", 3600)) - 300
        return {"Authorization": f"Bearer {self._token}"}

    def _call(self, method: str, url: str, params: dict | None = None) -> requests.Response:
        # Page and content addresses come from the answers. The token must only
        # ever go to Microsoft's own host.
        parts, home = urlsplit(url), urlsplit(API)
        if (parts.scheme, parts.netloc) != (home.scheme, home.netloc):
            raise FeedError(f"Microsoft returned an address on another host: {parts.netloc}")
        renewed = False
        for attempt in range(1, ATTEMPTS + 1):
            pause = 2.0**attempt
            try:
                response = self.session.request(
                    method,
                    url,
                    params=params,
                    headers=self._authorization(),
                    timeout=(TIMEOUT, 60),
                    allow_redirects=False,
                )
            except requests.RequestException as error:
                problem = FeedError(f"Microsoft could not be reached ({type(error).__name__}).")
            else:
                if response.status_code == 200:
                    return response
                if response.status_code == 401 and not renewed:
                    renewed = True
                    self._authorization(renew=True)
                    continue
                problem = self._problem(response)
                if response.status_code != 429 and response.status_code < 500:
                    raise problem
                if response.headers.get("Retry-After", "").isdigit():
                    pause = float(response.headers["Retry-After"])
            if attempt < ATTEMPTS:
                self.wait(min(pause, MAX_WAIT))
        raise problem

    @staticmethod
    def _problem(response: requests.Response) -> FeedError:
        try:
            error = response.json()["error"]
            code, text = str(error["code"]), str(error["message"])
        except (ValueError, KeyError, TypeError):
            code, text = "", response.text[:200]
        return FeedError(f"Microsoft answered {response.status_code} {code} {text}".strip(), code)

    def _json(self, response: requests.Response) -> list:
        try:
            body = response.json()
        except ValueError as error:
            raise FeedError("Microsoft sent an answer that is not valid JSON.") from error
        return body if isinstance(body, list) else []

    def enabled_types(self) -> set[str]:
        response = self._call(
            "GET", f"{self.root}/subscriptions/list", {"PublisherIdentifier": self.tenant_id}
        )
        return {i["contentType"] for i in self._json(response) if i.get("status") == "enabled"}

    def subscribe(self, content_type: str) -> None:
        self._call(
            "POST",
            f"{self.root}/subscriptions/start",
            {"contentType": content_type, "PublisherIdentifier": self.tenant_id},
        )

    def blobs(self, content_type: str, start: datetime, end: datetime) -> Iterator[dict]:
        url: str | None = f"{self.root}/subscriptions/content"
        params: dict | None = {
            "contentType": content_type,
            "PublisherIdentifier": self.tenant_id,
            "startTime": start.strftime("%Y-%m-%dT%H:%M:%S"),
            "endTime": end.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        while url:
            response = self._call("GET", url, params)
            yield from self._json(response)
            # The next address already holds the query.
            url, params = response.headers.get("NextPageUri"), None

    def records(self, content_uri: str) -> list[dict]:
        response = self._call("GET", content_uri, {"PublisherIdentifier": self.tenant_id})
        return [record for record in self._json(response) if isinstance(record, dict)]
