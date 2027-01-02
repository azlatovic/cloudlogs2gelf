"""New versions: what GitHub has, and a request to install it.

The program itself cannot update anything: that needs full rights on the server. It only leaves an empty file, and a
service of the server (installed by install.sh) runs the installer from GitHub. That service reads nothing from here,
so whoever takes over this container can ask for the newest version and for nothing else.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from pathlib import Path
from threading import Lock

from . import __version__

REPO = "azlatovic/cloudlogs2gelf"
RAW = f"https://raw.githubusercontent.com/{REPO}/main/"
NUMBER = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
HEADING = re.compile(r"^## (\d+\.\d+\.\d+)\b.*$", re.M)


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in version.split("."))


def _get(name: str) -> str:
    with urllib.request.urlopen(RAW + name, timeout=8) as r:
        return r.read(500_000).decode("utf-8", "replace")


class Updates:
    def __init__(self, folder: Path = Path("/update")):
        self.request, self.status = folder / "request" / "update", folder / "status"
        self._lock = Lock()
        self._next, self.latest, self.notes, self.error = 0.0, "", "", ""

    def check(self) -> None:
        """Ask GitHub, at most once in ten minutes."""
        with self._lock:
            if time.monotonic() < self._next:
                return
            self._next = time.monotonic() + 600
            try:
                found = re.search(r'^__version__ = "([^"]*)"', _get("cloudlogs2gelf/__init__.py"), re.M)
                if not found or not NUMBER.fullmatch(found[1]):
                    raise ValueError("no version number found")
                notes = self._news(_get("CHANGELOG.md")) if _key(found[1]) > _key(__version__) else ""
                self.latest, self.notes, self.error = found[1], notes, ""
            except (OSError, ValueError) as e:
                self.error = f"GitHub could not be asked: {e}"[:200]

    @staticmethod
    def _news(text: str) -> str:
        """The part of the change log about versions newer than this one."""
        heads = list(HEADING.finditer(text))
        new = [h for h in heads if _key(h[1]) > _key(__version__)]
        if not new:
            return ""
        end = next((h.start() for h in heads if _key(h[1]) <= _key(__version__)), len(text))
        return text[new[0].start():end].strip()[:6000]

    def view(self) -> dict:
        state, at, message = "", 0, ""
        try:
            s = json.loads((self.status / "state.json").read_text())
            state, at, message = str(s["state"]), int(s["at"]), str(s.get("message", ""))[:300]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        now = time.time()
        if state == "running" and now - at > 3900:
            state, message = "failed", "It did not finish within an hour."
        try:
            asked = self.request.stat().st_mtime
            state, message = ("asked", "") if now - asked < 60 else ("failed", "The server did not take the request.")
        except OSError:
            pass
        newer = bool(self.latest) and _key(self.latest) > _key(__version__)
        return {"version": __version__, "latest": self.latest, "newer": newer, "notes": self.notes if newer else "", "error": self.error,
                "possible": (self.status / "ready").exists(), "state": state, "at": at, "message": message}

    def ask(self) -> str:
        """Request the update. Returns why it is not possible, or nothing."""
        v = self.view()
        if not v["possible"]:
            return "This server has no update service. Run the installation command once more."
        if v["state"] in ("asked", "running"):
            return "An update is running already."
        if not v["newer"]:
            return "There is no newer version."
        try:
            self.request.unlink(missing_ok=True)
            self.request.touch()
        except OSError as e:
            return f"The request could not be left for the server: {e.strerror}"
        return ""
