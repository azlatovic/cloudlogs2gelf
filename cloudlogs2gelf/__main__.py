"""Command line: serve (default), script, set-password, reset-password, health."""

import argparse
import getpass
import logging
import ssl
import sys
import urllib.request

import uvicorn

from . import certs, m365
from .auth import PASSWORD_KEY, hash_password, password_error
from .config import Config
from .store import Store


def main() -> int:
    parser = argparse.ArgumentParser(prog="cloudlogs2gelf")
    parser.add_argument(
        "command",
        nargs="?",
        default="serve",
        choices=["serve", "script", "set-password", "reset-password", "health"],
    )
    command = parser.parse_args().command
    config = Config.from_env()

    if command == "script":
        sys.stdout.write(m365.setup_script(certs.ensure_m365(config.cert_dir)))
        return 0

    if command == "set-password":
        if not sys.stdin.isatty():
            sys.exit("This asks for the password, so it needs a terminal.")
        password = getpass.getpass("New password: ")
        if error := password_error(password):
            sys.exit(f"Nothing changed. {error}")
        if getpass.getpass("Repeat it: ") != password:
            sys.exit("Nothing changed. The passwords do not match.")
        Store(config.database).set(**{PASSWORD_KEY: hash_password(password)})
        print("Password changed. Everyone is signed out.")
        return 0

    if command == "reset-password":
        Store(config.database).delete(PASSWORD_KEY)
        print("Password removed. Restart the container and read the new setup code in its log.")
        return 0

    if command == "health":
        # Local check of our own self-signed certificate, so no verification.
        context = ssl._create_unverified_context()
        host = "127.0.0.1" if config.bind == "0.0.0.0" else config.bind
        url = f"https://{host}:{config.port}/healthz"
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
        )
        with opener.open(url, timeout=5) as response:
            return 0 if response.status == 200 else 1

    from .web import create_app

    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("cloudlogs2gelf").setLevel(logging.INFO)
    app = create_app(config)
    https = certs.ensure_https(config.cert_dir, config.hostnames)
    uvicorn.run(
        app,
        host=config.bind,
        port=config.port,
        ssl_keyfile=str(https.key_path),
        ssl_certfile=str(https.cert_path),
        log_level="warning",
        access_log=False,
        server_header=False,
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except certs.CertificateError as error:
        sys.exit(f"Certificate problem: {error}")
