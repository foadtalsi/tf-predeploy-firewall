"""The schemas of the provider versions the hosted service keeps, for the upgrade check."""

from __future__ import annotations

import contextlib
import hashlib
import json
from typing import Any
from urllib.parse import quote

from .._httpjson import RawResponse, request_raw
from .client import LicensingError
from .rulepacks import RulePack, pack_cache_dir, read_cached_pack, write_cached_pack
from .signedpack import SignedPackError, verify_online_pack

_TIMEOUT = 30.0
_MAX_PACK_BYTES = 64 << 20


def available_versions(api_base: str, api_key: str, provider: str) -> dict[str, str]:
    """The versions of a provider whose schema the service has, with the SHA-256 of each pack."""
    response = _get(api_base, api_key, f"/v1/provider-versions/{quote(provider, safe='')}")
    try:
        entries = json.loads(response.body)["versions"]
        return {str(entry["version"]): str(entry["sha256"]) for entry in entries}
    except (ValueError, KeyError, TypeError) as error:
        raise LicensingError(f"the service answered something unexpected: {error}") from error


def fetch_version(api_base: str, api_key: str, provider: str, version: str, sha256: str) -> bytes:
    """The schema pack of one version, from the cache when it holds the one published."""
    # The version is part of what is signed, so one version cannot be served for another.
    name = f"{provider}@{version}"
    try:
        cache_directory = pack_cache_dir()
    except OSError:
        cache_directory = None
    cached = read_cached_pack(cache_directory, name) if cache_directory is not None else None
    if cached is not None and hashlib.sha256(cached.data).hexdigest() == sha256:
        return cached.data
    path = f"/v1/provider-versions/{quote(provider, safe='')}/{quote(version, safe='')}"
    response = _get(api_base, api_key, path)
    signature = response.header("X-Pack-Signature")
    try:
        verify_online_pack(name, response.body, signature)
    except SignedPackError as error:
        raise LicensingError(f"the schema of {name} was rejected: {error}") from error
    if cache_directory is not None:
        with contextlib.suppress(OSError):
            pack = RulePack(provider=name, data=response.body, signature=signature)
            write_cached_pack(cache_directory, name, pack)
    return response.body


def record_upgrade(api_base: str, api_key: str, document: dict[str, Any]) -> None:
    """Send the result to the dashboard."""
    response = request_raw(
        "POST",
        f"{api_base}/v1/provider-upgrades",
        {"Authorization": "Bearer " + api_key, "Content-Type": "application/json"},
        body=json.dumps(document).encode(),
        timeout=_TIMEOUT,
    )
    if response.status != 200:
        raise LicensingError(_refusal(response))


def _get(api_base: str, api_key: str, path: str) -> RawResponse:
    response = request_raw(
        "GET",
        api_base + path,
        {"Authorization": "Bearer " + api_key},
        timeout=_TIMEOUT,
        max_bytes=_MAX_PACK_BYTES,
    )
    if response.status != 200:
        raise LicensingError(_refusal(response))
    return response


def _refusal(response: RawResponse) -> str:
    """The service explains its refusals in `error`."""
    try:
        reason = json.loads(response.body)["error"]
    except (ValueError, KeyError, TypeError):
        return f"the service returned {response.status}"
    return str(reason)
