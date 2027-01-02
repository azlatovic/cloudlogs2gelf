"""One administrator account, sessions in memory, and a limit on guessing."""

import base64
import hashlib
import hmac
import secrets
import time
from collections import deque
from threading import Lock

from .store import Store

PASSWORD_KEY = "admin_password"
MIN_PASSWORD, MAX_PASSWORD = 12, 256
SESSION_SECONDS = 8 * 3600
_N, _R, _P = 2**15, 8, 1


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=_N, r=_R, p=_P, maxmem=64 * 1024 * 1024, dklen=32
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${_derive(password, salt).hex()}"


def password_error(password: str) -> str | None:
    """Why this cannot be the new password."""
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters."
    return f"Use at most {MAX_PASSWORD} characters." if len(password) > MAX_PASSWORD else None


def verify_password(password: str, stored: str) -> bool:
    salt, digest = stored.split("$")
    return hmac.compare_digest(_derive(password, bytes.fromhex(salt)), bytes.fromhex(digest))


class Auth:
    def __init__(self, store: Store):
        self.store = store
        # Each session remembers the password (its hash) it was opened with. A
        # new one, also from the command line, ends them all.
        self._sessions: dict[str, tuple[float, str | None]] = {}
        self._failures: deque[float] = deque()
        self._lock = Lock()
        # Shown only in the container log, so nobody else on the network can
        # claim a fresh installation.
        self.setup_code = None if self.configured else self._new_code()

    @staticmethod
    def _new_code() -> str:
        text = base64.b32encode(secrets.token_bytes(10)).decode()
        return "-".join(text[i : i + 4] for i in range(0, 16, 4))

    @property
    def configured(self) -> bool:
        return self.store.get(PASSWORD_KEY) is not None

    def blocked(self) -> bool:
        """True after 10 failed attempts within 5 minutes."""
        with self._lock:
            limit = time.monotonic() - 300
            while self._failures and self._failures[0] < limit:
                self._failures.popleft()
            return len(self._failures) >= 10

    def _failed(self) -> None:
        with self._lock:
            self._failures.append(time.monotonic())

    def claim(self, code: str, password: str) -> bool:
        """Set the first password. Works once, and only with the setup code."""
        given = code.strip().upper().encode()
        with self._lock:
            expected = self.setup_code
            valid = expected is not None and hmac.compare_digest(given, expected.encode())
            if valid:
                self.store.set(**{PASSWORD_KEY: hash_password(password)})
                self.setup_code = None
        if not valid:
            self._failed()
        return valid

    def login(self, password: str) -> str | None:
        stored = self.store.get(PASSWORD_KEY)
        if stored is None or not verify_password(password, stored):
            self._failed()
            return None
        return self.open_session()

    def change(self, current: str, password: str) -> str | None:
        """Set a new password and return a new session, or None if `current` is wrong."""
        stored = self.store.get(PASSWORD_KEY)
        if stored is None or not verify_password(current, stored):
            self._failed()
            return None
        self.store.set(**{PASSWORD_KEY: hash_password(password)})
        return self.open_session()

    def open_session(self) -> str:
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        stored = self.store.get(PASSWORD_KEY)
        with self._lock:
            self._sessions = {t: s for t, s in self._sessions.items() if s[0] > now}
            self._sessions[token] = (now + SESSION_SECONDS, stored)
        return token

    def valid_session(self, token: str | None) -> bool:
        with self._lock:
            end, opened_with = self._sessions.get(token or "", (0, None))
        return end > time.monotonic() and opened_with == self.store.get(PASSWORD_KEY)

    def close_session(self, token: str | None) -> None:
        with self._lock:
            self._sessions.pop(token or "", None)
