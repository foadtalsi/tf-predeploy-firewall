"""Read an extended schema pack from a signed file, for scans without network access.

A paid plan normally downloads its extended packs over HTTPS at scan time. An isolated
(air-gapped) environment cannot, so the hosted service also hands out each pack as one signed
file that is copied in by hand and passed with `--pack-file`. The scan then makes no call to
the service at all.

The file is JSON:

    {
      "format": "tfpdf-signed-pack/1",
      "header": {
        "provider": "aws",
        "pack_sha256": "<hex SHA-256 of the gzipped pack>",
        "issued_at": "2026-11-28T10:00:00Z",
        "expires_at": "2027-02-26T10:00:00Z",
        "issued_to": "<organisation name>",
        "key_id": "<which signing key>"
      },
      "signature": "<base64 Ed25519 signature>",
      "pack": "<base64 gzipped pack>"
    }

The signature covers SIGNED_PREFIX followed by the header serialised canonically (sorted keys,
no spaces, ASCII), and the header carries the pack's SHA-256. So the pack, its provider, its
expiry and its holder are all covered, and a pack cannot be moved under another header.

An expired file is not trusted for coverage, but it does not fail the scan either: the provider
falls back to the embedded pack with a warning, which is what happens online when a
subscription ends.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import ed25519

FORMAT = "tfpdf-signed-pack/1"

#: Bytes signed before the canonical header. A signature made for something else with the same
#: key can never be read as a pack signature.
SIGNED_PREFIX = FORMAT.encode() + b"\n"

#: The public keys allowed to sign packs, by key id, as hex. The matching private keys stay in
#: the hosted service (SSM /tfpdf-cloud/production/pack-signing-key). A new key is added here
#: and released before the service starts signing with it; an old one stays until every file
#: it signed has expired (90 days).
TRUSTED_PACK_KEYS: dict[str, str] = {
    "2026-11": "89bd4995bca9ffc8a4d03eafc42399415c5ef4809a15ff3658fd8c0faf7aba60",
}

#: A pack is about 0.6 MB gzipped, so a few MB of base64 JSON. The cap is generous but finite.
MAX_SIGNED_PACK_BYTES = 128 << 20

_HEADER_FIELDS = ("provider", "pack_sha256", "issued_at", "expires_at", "issued_to", "key_id")


class SignedPackError(ValueError):
    """The file is not a pack this scanner can trust: unreadable, tampered with, or signed by a
    key it does not know."""


class SignedPackExpiredError(SignedPackError):
    """The file is authentic but past its expiry date."""


@dataclass(frozen=True, slots=True)
class SignedPack:
    """A verified pack and what its header says about it."""

    provider: str
    #: The gzipped pack body, as `schema.load_with` reads it.
    data: bytes
    issued_to: str
    expires_at: dt.datetime


#: The signature the hosted service puts on a pack it serves online, in the X-Pack-Signature
#: header as "<key id>:<base64 signature>". It covers the provider and the SHA-256 of the
#: gzipped pack. Online packs used to be trusted on the strength of TLS alone, and the copy
#: cached on disk on nothing at all: a cache anyone on the runner could write decided what the
#: scan detected.
ONLINE_FORMAT = "tfpdf-online-pack/1"


def online_signed_bytes(provider: str, body: bytes) -> bytes:
    """The bytes an online pack's signature covers."""
    return f"{ONLINE_FORMAT}\n{provider}\n{hashlib.sha256(body).hexdigest()}".encode()


def verify_online_pack(
    provider: str, body: bytes, signature: str, trusted: dict[str, str] | None = None
) -> None:
    """Check an online pack's X-Pack-Signature against the keys built into the scanner. Raise
    SignedPackError when it is missing, unknown or wrong."""
    keys = TRUSTED_PACK_KEYS if trusted is None else trusted
    key_id, separator, encoded = signature.strip().partition(":")
    if not separator or not key_id or not encoded:
        raise SignedPackError("the pack carries no signature")
    public_key_hex = keys.get(key_id)
    if public_key_hex is None:
        raise SignedPackError(
            f"the pack is signed by key {key_id!r}, which this scanner does not trust"
        )
    try:
        raw_signature = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exception:
        raise SignedPackError("the pack signature is not base64") from exception
    if not ed25519.verify(
        bytes.fromhex(public_key_hex), online_signed_bytes(provider, body), raw_signature
    ):
        raise SignedPackError("the pack does not match its signature")


def canonical_header(header: dict[str, Any]) -> bytes:
    """Serialise a header the one way both the signer and this verifier agree on."""
    return json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def signed_bytes(header: dict[str, Any]) -> bytes:
    """Return exactly what the signature covers."""
    return SIGNED_PREFIX + canonical_header(header)


def _parse_time(value: str, field: str) -> dt.datetime:
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise SignedPackError(f"header field {field} is not a date: {value!r}") from error
    if parsed.tzinfo is None:
        raise SignedPackError(f"header field {field} has no time zone: {value!r}")
    return parsed


def _decode_base64(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise SignedPackError(f"{field} is not a string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise SignedPackError(f"{field} is not valid base64") from error


def read_signed_pack(
    path: Path,
    now: dt.datetime | None = None,
    trusted_keys: dict[str, str] | None = None,
) -> SignedPack:
    """Read and verify a signed pack file.

    Raise SignedPackExpiredError for an authentic file past its expiry, and SignedPackError for
    anything else that makes the file untrustworthy. The order of the checks matters: nothing in
    the file is believed before its signature has been checked, except what is needed to check
    it.
    """
    now = now or dt.datetime.now(dt.UTC)
    trusted_keys = TRUSTED_PACK_KEYS if trusted_keys is None else trusted_keys

    try:
        if path.stat().st_size > MAX_SIGNED_PACK_BYTES:
            raise SignedPackError(f"{path} is larger than {MAX_SIGNED_PACK_BYTES} bytes")
        document = json.loads(path.read_bytes())
    except OSError as error:
        raise SignedPackError(f"cannot read {path}: {error.strerror or error}") from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SignedPackError(f"{path} is not a signed pack (not JSON)") from error

    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise SignedPackError(f"{path} is not a {FORMAT} file")
    header = document.get("header")
    if not isinstance(header, dict) or set(header) != set(_HEADER_FIELDS):
        raise SignedPackError(f"{path} has a malformed header")
    if not all(isinstance(header[field], str) for field in _HEADER_FIELDS):
        raise SignedPackError(f"{path} has a header field that is not a string")

    key_id = header["key_id"]
    public_key_hex = trusted_keys.get(key_id)
    if public_key_hex is None:
        raise SignedPackError(
            f"{path} is signed with key {key_id!r}, which this scanner version does not trust"
        )
    signature = _decode_base64(document.get("signature"), "signature")
    if not ed25519.verify(bytes.fromhex(public_key_hex), signed_bytes(header), signature):
        raise SignedPackError(f"{path} has an invalid signature: it was modified or not issued")

    # From here on the header is authentic.
    pack = _decode_base64(document.get("pack"), "pack")
    if hashlib.sha256(pack).hexdigest() != header["pack_sha256"]:
        raise SignedPackError(f"{path} carries a pack that does not match its signed hash")

    expires_at = _parse_time(header["expires_at"], "expires_at")
    if now >= expires_at:
        raise SignedPackExpiredError(
            f"{path} expired on {expires_at.date().isoformat()}; download a new one"
        )

    return SignedPack(
        provider=header["provider"],
        data=pack,
        issued_to=header["issued_to"],
        expires_at=expires_at,
    )
