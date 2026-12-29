"""Settings that come from the environment. Everything else lives in the database."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    data_dir: Path
    port: int = 8443
    bind: str = "0.0.0.0"
    # Names and addresses the browser uses to reach the interface.
    hostnames: tuple[str, ...] = ("localhost", "127.0.0.1")
    # Where Graylog's input listens. In a container it must be 0.0.0.0, or nothing reaches it.
    graylog_listen: str = "127.0.0.1"

    @classmethod
    def from_env(cls) -> "Config":
        extra = [h.strip() for h in os.getenv("CL2G_HOSTNAMES", "").split(",") if h.strip()]
        return cls(
            data_dir=Path(os.getenv("CL2G_DATA_DIR", "/data")),
            port=int(os.getenv("CL2G_PORT", "8443")),
            bind=os.getenv("CL2G_BIND", "0.0.0.0"),
            graylog_listen=os.getenv("CL2G_GRAYLOG_LISTEN") or "127.0.0.1",
            hostnames=tuple(dict.fromkeys([*extra, "localhost", "127.0.0.1"])),
        )

    @property
    def cert_dir(self) -> Path:
        return self.data_dir / "certs"

    @property
    def database(self) -> Path:
        return self.data_dir / "cloudlogs2gelf.db"
