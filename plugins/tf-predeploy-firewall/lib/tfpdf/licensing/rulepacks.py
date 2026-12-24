"""Fetch licensed schema packs and overlay them on embedded coverage."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .._httpjson import RawResponse, request_raw
from .signedpack import SignedPackError, verify_online_pack

#: How long a cached pack is used without revalidating. Packs change only when
#: the provider ships a release, so revalidating each scan would spend a round
#: trip to be told "unchanged" almost every time.
PACK_CACHE_TTL_SECONDS = 24 * 60 * 60

#: Deliberately shorter than the client's default: a slow pack fetch delays
#: every PR check, and falling back to the base pack is a perfectly good
#: outcome.
PACK_FETCH_TIMEOUT = 15.0

#: A pack is ~0.6 MB. The cap is generous but finite.
_MAX_PACK_BYTES = 64 << 20


class NoPackAvailableError(RuntimeError):
    """Neither network nor cache provided an extended pack. The scan can continue with embedded
    coverage.
    """


@dataclass(slots=True)
class RulePack:
    """A downloaded or cached pack ready for schema.load_with."""

    #: The provider the pack describes ("aws").
    provider: str
    #: The gzipped pack body.
    data: bytes
    #: Whether this came from disk rather than the network.
    from_cache: bool = False
    #: Identifies this pack version.
    etag: str = ""
    #: The hosted service's signature over the pack, "<key id>:<base64>", checked against the
    #: keys built into the scanner when downloaded and every time the cached copy is read.
    signature: str = ""

    def reader(self) -> io.BytesIO:
        """Open the pack body as a reader."""
        return io.BytesIO(self.data)


def fetch_rule_pack(
    api_base: str, api_key: str, provider: str
) -> tuple[RulePack | None, Exception | None]:
    """Fetch a pack with cache fallback. Return the pack and any advisory error."""
    cache_dir: Path | None
    try:
        cache_dir = pack_cache_dir()
    except OSError:
        cache_dir = None

    cached: RulePack | None = None
    if cache_dir is not None:
        cached = read_cached_pack(cache_dir, provider)
        # A recent cache entry is used as-is: the network round trip would
        # almost always just confirm it.
        if cached is not None and cache_fresh(cache_dir, provider):
            cached.from_cache = True
            return cached, None

    try:
        fetched = _download_rule_pack(api_base, api_key, provider, cached)
        exception: Exception | None = None
    except Exception as exc:
        fetched, exception = None, exc

    if exception is None and fetched is not None:
        if cache_dir is not None:
            # A cache we cannot write is not worth failing over; the next scan
            # simply downloads again.
            with contextlib.suppress(OSError):
                write_cached_pack(cache_dir, provider, fetched)
        return fetched, None

    if exception is None and fetched is None and cached is not None:
        # 304 Not Modified: the cache is still correct, just stale-dated.
        if cache_dir is not None:
            with contextlib.suppress(OSError):
                touch_cache(cache_dir, provider)
        cached.from_cache = True
        return cached, None

    if cached is not None:
        cached.from_cache = True
        return cached, RuntimeError(f"using cached rule pack: {exception}")

    return None, exception if exception is not None else NoPackAvailableError(
        "no extended rule pack available"
    )


def _download_rule_pack(
    api_base: str, api_key: str, provider: str, cached: RulePack | None
) -> RulePack | None:
    """Return None when the server confirms the cached copy is current."""
    headers = {"Authorization": "Bearer " + api_key}
    if cached is not None and cached.etag:
        headers["If-None-Match"] = cached.etag

    response: RawResponse = request_raw(
        "GET",
        f"{api_base}/v1/rulepacks/{provider}",
        headers,
        timeout=PACK_FETCH_TIMEOUT,
        max_bytes=_MAX_PACK_BYTES,
    )

    if response.status == 304:
        return None
    if response.status in (401, 403):
        raise RuntimeError(f"rule pack refused ({response.status}) — check the license key's plan")
    if response.status == 404:
        raise RuntimeError(f'no rule pack published for provider "{provider}"')
    if response.status != 200:
        raise RuntimeError(f"rule pack service returned {response.status}")

    if not response.body:
        raise RuntimeError("rule pack service returned an empty body")

    signature = response.header("X-Pack-Signature")
    try:
        verify_online_pack(provider, response.body, signature)
    except SignedPackError as exception:
        # Not loaded: the scan falls back to the cache, or the embedded pack, with a warning.
        raise RuntimeError(f"rule pack rejected: {exception}") from exception

    etag = response.header("ETag")
    if not etag:
        etag = '"' + hashlib.sha256(response.body).hexdigest() + '"'
    return RulePack(provider=provider, data=response.body, etag=etag, signature=signature)


# ---------------------------------------------------------------------------
# On-disk cache
# ---------------------------------------------------------------------------


def _user_cache_dir() -> Path:
    """Return the platform's per-user cache directory, matching Go os.UserCacheDir."""
    # Read into a local first. `sys.platform` compared inline is special-cased
    # by type checkers, which then declare every branch but this machine's
    # unreachable — and all three branches have to stay checked.
    platform = sys.platform

    if platform == "darwin":
        home = os.environ.get("HOME")
        if not home:
            raise OSError("neither $HOME nor $XDG_CACHE_HOME is set")
        return Path(home) / "Library" / "Caches"
    if platform == "win32":
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            raise OSError("%LocalAppData% is not set")
        return Path(local)
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return Path(xdg)
    home = os.environ.get("HOME")
    if not home:
        raise OSError("neither $HOME nor $XDG_CACHE_HOME is set")
    return Path(home) / ".cache"


def cache_root() -> Path:
    """The directory holding everything the scanner caches."""
    base = os.environ.get("TFPDF_CACHE_DIR")
    return Path(base) if base else _user_cache_dir() / "tf-predeploy-firewall"


def pack_cache_dir() -> Path:
    """Return the schema-pack cache directory."""
    dir_ = cache_root() / "rulepacks"
    dir_.mkdir(parents=True, exist_ok=True)
    return dir_


def pack_file_name(provider: str, ext: str) -> str:
    """Build a safe pack filename so a configured provider cannot escape the cache directory."""
    safe = "".join(
        ch if ("a" <= ch <= "z" or "0" <= ch <= "9" or ch in "-_") else "-"
        for ch in provider.lower()
    )
    if not safe:
        safe = "unknown"
    return safe + ext


def read_cached_pack(dir_: Path, provider: str) -> RulePack | None:
    try:
        data = (dir_ / pack_file_name(provider, ".pack.gz")).read_bytes()
    except OSError:
        return None
    if not data:
        return None
    try:
        etag = (dir_ / pack_file_name(provider, ".etag")).read_text()
    except OSError:
        etag = ""
    try:
        signature = (dir_ / pack_file_name(provider, ".sig")).read_text().strip()
        verify_online_pack(provider, data, signature)
    except (OSError, SignedPackError):
        # A cached pack without a valid signature is not used, whoever wrote it: an older
        # scanner's cache, a damaged file, or one replaced on a shared runner.
        return None
    return RulePack(provider=provider, data=data, etag=etag.strip(), signature=signature)


def write_cached_pack(dir_: Path, provider: str, p: RulePack) -> None:
    pack_path = dir_ / pack_file_name(provider, ".pack.gz")
    # Write via a temp file and rename: two scans can run concurrently on the
    # same runner, and a half-written pack read by the other one would be a
    # corrupt-pack error rather than a clean miss.
    fd, tmp_name = tempfile.mkstemp(prefix="pack-", suffix=".tmp", dir=dir_)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(p.data)
        tmp.replace(pack_path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    (dir_ / pack_file_name(provider, ".etag")).write_text(p.etag)
    (dir_ / pack_file_name(provider, ".sig")).write_text(p.signature)


def cache_fresh(dir_: Path, provider: str) -> bool:
    try:
        mtime = (dir_ / pack_file_name(provider, ".pack.gz")).stat().st_mtime
    except OSError:
        return False
    return (time.time() - mtime) < PACK_CACHE_TTL_SECONDS


def touch_cache(dir_: Path, provider: str) -> None:
    now = time.time()
    os.utime(dir_ / pack_file_name(provider, ".pack.gz"), (now, now))
