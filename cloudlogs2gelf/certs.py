"""Certificates owned by the container.

Two separate pairs: one signs in to Microsoft 365, one serves HTTPS.
Private keys are created here and never leave the data directory.
"""

import base64
import ipaddress
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

LIFETIME = timedelta(days=730)
HTTPS_RENEW_BEFORE = timedelta(days=60)


class CertificateError(RuntimeError):
    pass


@dataclass(frozen=True)
class CertPair:
    key_path: Path
    cert_path: Path

    @property
    def certificate(self) -> x509.Certificate:
        return x509.load_pem_x509_certificate(self.cert_path.read_bytes())

    @property
    def der_base64(self) -> str:
        der = self.certificate.public_bytes(serialization.Encoding.DER)
        return base64.b64encode(der).decode()

    @property
    def thumbprint(self) -> str:
        """SHA-1 thumbprint, the form shown in the Entra admin center."""
        return self.certificate.fingerprint(hashes.SHA1()).hex().upper()

    @property
    def expires(self) -> datetime:
        return self.certificate.not_valid_after_utc

    @property
    def days_left(self) -> int:
        return (self.expires - datetime.now(timezone.utc)).days


def _write(path: Path, content: bytes, mode: int) -> None:
    """Write through a temporary file, so a crash never leaves half a key."""
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.unlink(missing_ok=True)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _san(names: tuple[str, ...]) -> list[x509.GeneralName]:
    result: list[x509.GeneralName] = []
    for name in names:
        try:
            result.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            result.append(x509.DNSName(name))
    return result


def _create(pair: CertPair, common_name: str, names: tuple[str, ...] = ()) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(timezone.utc)
    usage = ExtendedKeyUsageOID.SERVER_AUTH if names else ExtendedKeyUsageOID.CLIENT_AUTH
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + LIFETIME)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(_san(names)), critical=False)
    certificate = builder.sign(key, hashes.SHA256())
    _write(
        pair.key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        0o600,
    )
    _write(pair.cert_path, certificate.public_bytes(serialization.Encoding.PEM), 0o644)


def _check_match(pair: CertPair) -> None:
    key = serialization.load_pem_private_key(pair.key_path.read_bytes(), password=None)
    if key.public_key() != pair.certificate.public_key():
        raise CertificateError(f"{pair.key_path} does not belong to {pair.cert_path}.")


def ensure_m365(directory: Path) -> CertPair:
    """Return the Microsoft 365 pair, creating it only on the very first start.

    A damaged pair stops the start. Replacing it silently would break the
    connection to the tenant without telling anyone.
    """
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    pair = CertPair(directory / "m365.key", directory / "m365.crt")
    present = [pair.key_path.exists(), pair.cert_path.exists()]
    if not any(present):
        _create(pair, "cloudlogs2gelf")
    elif not all(present):
        raise CertificateError(
            f"Only one of {pair.key_path} and {pair.cert_path} exists. "
            "Restore the missing file from a backup, or delete both to start over."
        )
    _check_match(pair)
    return pair


def ensure_https(directory: Path, names: tuple[str, ...]) -> CertPair:
    """Return the HTTPS pair. Replace it when it nears expiry or the names change.

    A certificate supplied by the administrator (issuer differs from subject)
    is never replaced.
    """
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    pair = CertPair(directory / "https.key", directory / "https.crt")
    if pair.key_path.exists() and pair.cert_path.exists():
        certificate = pair.certificate
        if certificate.issuer != certificate.subject:
            _check_match(pair)
            return pair
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        current = set(san) == set(_san(names))
        fresh = pair.expires - datetime.now(timezone.utc) > HTTPS_RENEW_BEFORE
        if current and fresh:
            _check_match(pair)
            return pair
    _create(pair, "cloudlogs2gelf admin", names)
    return pair
