"""Hosted usage, waiver, and schema-pack client tests."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from httpstub import Request, Response, StubServer
from tfpdf import licensing
from tfpdf.licensing import (
    PACK_CACHE_TTL_SECONDS,
    FindingSummary,
    LicensingError,
    ScanResult,
    cache_fresh,
    new_client,
    pack_file_name,
    signedpack,
)

# --- client.go ---------------------------------------------------------------


def test_record_scan_allowed() -> None:
    def handler(r: Request) -> Response:
        assert r.headers["Authorization"] == "Bearer test-key"
        assert r.body is not None
        assert r.body["repo_full_name"] == "acme/infra"
        return Response(body={"allowed": True})

    with StubServer(handler) as srv:
        client = new_client("test-key", srv.url)
        allowed, _ = client.record_scan(
            ScanResult(repo_full_name="acme/infra", finding_count=3, blocked=False)
        )
    assert allowed is True


def test_record_scan_sends_finding_detail() -> None:
    """Report finding details so dashboard scans do not regress to bare counts."""
    captured: dict[str, object] = {}

    def handler(r: Request) -> Response:
        captured["body"] = r.body
        return Response(body={"allowed": True})

    with StubServer(handler) as srv:
        new_client("test-key", srv.url).record_scan(
            ScanResult(
                repo_full_name="acme/infra",
                finding_count=1,
                blocked=True,
                findings=[
                    FindingSummary(
                        category="missing_lifecycle",
                        severity="critical",
                        resource="aws_db_instance.primary",
                        file_path="database.tf",
                        line=3,
                        message="missing prevent_destroy",
                    )
                ],
            )
        )

    body = captured["body"]
    assert isinstance(body, dict)
    assert len(body["findings"]) == 1
    assert body["findings"][0] == {
        "category": "missing_lifecycle",
        "severity": "critical",
        "resource": "aws_db_instance.primary",
        "file": "database.tf",
        "line": 3,
        "message": "missing prevent_destroy",
    }


def test_record_scan_omits_findings_when_there_are_none() -> None:
    """Omit the findings key for an empty result, preserving the API contract."""
    captured: dict[str, object] = {}

    def handler(r: Request) -> Response:
        captured["body"] = r.body
        return Response(body={"allowed": True})

    with StubServer(handler) as srv:
        new_client("test-key", srv.url).record_scan(ScanResult(repo_full_name="acme/infra"))

    body = captured["body"]
    assert isinstance(body, dict)
    assert "findings" not in body


def test_record_scan_quota_exceeded() -> None:
    handler = lambda r: Response(  # noqa: E731
        body={"allowed": False, "reason": "plan quota exceeded"}
    )
    with StubServer(handler) as srv:
        allowed, reason = new_client("test-key", srv.url).record_scan(
            ScanResult(repo_full_name="acme/infra")
        )
    assert allowed is False
    assert reason == "plan quota exceeded"


def test_record_scan_unauthorized() -> None:
    with (
        StubServer(lambda r: Response(status=401, body={})) as srv,
        pytest.raises(LicensingError, match="invalid or revoked API key"),
    ):
        new_client("bad-key", srv.url).record_scan(ScanResult(repo_full_name="acme/infra"))


def test_record_scan_server_error() -> None:
    with (
        StubServer(lambda r: Response(status=500, body="internal error")) as srv,
        pytest.raises(LicensingError, match="500"),
    ):
        new_client("test-key", srv.url).record_scan(ScanResult(repo_full_name="acme/infra"))


# --- policy.go ---------------------------------------------------------------


# --- waivers.go --------------------------------------------------------------


def test_get_waivers_sends_repo_query_param_and_parses_response() -> None:
    def handler(r: Request) -> Response:
        assert r.headers["Authorization"] == "Bearer test-key"
        return Response(
            body=[
                {
                    "category": "missing_lifecycle",
                    "resource": "aws_db_instance.legacy",
                    "file": "main.tf",
                    "justification": "ticketed in INFRA-42",
                }
            ]
        )

    with StubServer(handler) as srv:
        waivers = new_client("test-key", srv.url).get_waivers("acme/infra")
        assert srv.requests[0].query["repo"] == ["acme/infra"]

    assert len(waivers) == 1
    assert waivers[0].justification == "ticketed in INFRA-42"
    assert waivers[0].file_path == "main.tf", 'the wire field is "file"'


def test_get_waivers_empty_when_none_configured() -> None:
    with StubServer(lambda r: Response(body=[])) as srv:
        assert new_client("test-key", srv.url).get_waivers("acme/infra") == []


def test_get_waivers_unauthorized() -> None:
    with StubServer(lambda r: Response(status=401, body={})) as srv, pytest.raises(LicensingError):
        new_client("bad-key", srv.url).get_waivers("acme/infra")


# --- rulepacks.go ------------------------------------------------------------


_ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
_serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")
_TEST_KEY = _ed25519.Ed25519PrivateKey.generate()


def _signed(provider: str, body: bytes) -> str:
    """The X-Pack-Signature the hosted service would send, from a key trusted only in tests."""
    import base64

    signature = _TEST_KEY.sign(signedpack.online_signed_bytes(provider, body))
    return "test-key:" + base64.b64encode(signature).decode()


@pytest.fixture
def isolated_cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Isolate pack caches in temporary directories, and trust the test signing key."""
    monkeypatch.setenv("TFPDF_CACHE_DIR", str(tmp_path))
    public = _TEST_KEY.public_key().public_bytes(
        _serialization.Encoding.Raw, _serialization.PublicFormat.Raw
    )
    monkeypatch.setattr(signedpack, "TRUSTED_PACK_KEYS", {"test-key": public.hex()})
    return tmp_path / "rulepacks"


def _seed_cache(dir_: Path, provider: str, body: str, etag: str, age_seconds: float) -> None:
    dir_.mkdir(parents=True, exist_ok=True)
    pack_path = dir_ / pack_file_name(provider, ".pack.gz")
    pack_path.write_bytes(body.encode())
    (dir_ / pack_file_name(provider, ".etag")).write_text(etag)
    (dir_ / pack_file_name(provider, ".sig")).write_text(_signed(provider, body.encode()))
    when = time.time() - age_seconds
    os.utime(pack_path, (when, when))


def test_fetch_rule_pack_downloads_and_caches(isolated_cache: Path) -> None:
    def handler(r: Request) -> Response:
        assert r.headers["Authorization"] == "Bearer test-key"
        return Response(
            raw=b"PACKBODY",
            headers={"ETag": '"v1"', "X-Pack-Signature": _signed("aws", b"PACKBODY")},
        )

    with StubServer(handler) as srv:
        client = new_client("test-key", srv.url)

        pack, exception = client.fetch_rule_pack("aws")
        assert exception is None
        assert pack is not None
        assert pack.data == b"PACKBODY"
        assert pack.etag == '"v1"'
        assert not pack.from_cache, "the first fetch is not cached"

        assert (isolated_cache / "aws.pack.gz").read_bytes() == b"PACKBODY"

        # A second call inside the TTL must not hit the network at all.
        again, err2 = client.fetch_rule_pack("aws")
        assert err2 is None
        assert again is not None and again.from_cache
        assert srv.calls == 1, "the cache must serve the second call"


def test_fetch_rule_pack_revalidates_with_etag_after_ttl(isolated_cache: Path) -> None:
    seen: dict[str, str] = {}

    def handler(r: Request) -> Response:
        seen["if_none_match"] = r.headers.get("If-None-Match", "")
        return Response(status=304)

    _seed_cache(isolated_cache, "aws", "CACHEDBODY", '"v1"', 2 * PACK_CACHE_TTL_SECONDS)

    with StubServer(handler) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")

    assert exception is None
    assert seen["if_none_match"] == '"v1"'
    assert pack is not None
    assert pack.data == b"CACHEDBODY", "a 304 reuses the cached body"
    assert pack.from_cache
    # The 304 refreshed the timestamp, so the next call skips the network.
    assert cache_fresh(isolated_cache, "aws")


def test_fetch_rule_pack_falls_back_to_cache_when_service_is_down(
    isolated_cache: Path,
) -> None:
    """Use cached packs during service outages without failing the scan."""
    _seed_cache(isolated_cache, "aws", "CACHEDBODY", '"v1"', 2 * PACK_CACHE_TTL_SECONDS)

    with StubServer(lambda r: Response(status=500, raw=b"boom")) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")

    assert pack is not None, "the cached pack must be used despite the outage"
    assert pack.data == b"CACHEDBODY"
    assert pack.from_cache
    assert exception is not None, "the fallback is still reported, so the scan can warn"


def test_fetch_rule_pack_no_cache_and_service_down_returns_error(
    isolated_cache: Path,
) -> None:
    with StubServer(lambda r: Response(status=500, raw=b"boom")) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")
    assert pack is None
    assert exception is not None, "the caller turns this into a warning"


def test_fetch_rule_pack_unauthorized_is_reported_clearly(isolated_cache: Path) -> None:
    with StubServer(lambda r: Response(status=403, body={})) as srv:
        _, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")
    assert exception is not None
    assert "plan" in str(exception), "the error should point at the plan"


def test_fetch_rule_pack_empty_body_is_rejected(isolated_cache: Path) -> None:
    with StubServer(lambda r: Response(status=200, raw=b"")) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")
    assert pack is None, "an empty body must not be cached as a valid pack"
    assert exception is not None


def test_fetch_rule_pack_synthesises_etag_when_absent(isolated_cache: Path) -> None:
    """Give packs without an ETag a stable identity for later revalidation."""
    with StubServer(
        lambda r: Response(
            raw=b"PACKBODY", headers={"X-Pack-Signature": _signed("aws", b"PACKBODY")}
        )
    ) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")
    assert exception is None
    assert pack is not None and pack.etag


@pytest.mark.parametrize(
    "signature",
    ["", "test-key:" + "A" * 88, "other-key:" + "A" * 88, "not even a signature"],
)
def test_an_unsigned_or_forged_pack_is_not_loaded(isolated_cache: Path, signature: str) -> None:
    """A pack is loaded only with the hosted service's signature: TLS alone, or a proxy on the
    path, must not decide what the scan detects."""
    headers = {"X-Pack-Signature": signature} if signature else {}
    with StubServer(lambda r: Response(raw=b"PACKBODY", headers=headers)) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")

    assert pack is None
    assert exception is not None and "rejected" in str(exception)
    assert not (isolated_cache / "aws.pack.gz").exists(), "nothing unsigned is cached"


def test_a_cached_pack_changed_on_disk_is_not_used(isolated_cache: Path) -> None:
    _seed_cache(isolated_cache, "aws", "CACHEDBODY", '"v1"', 0)
    (isolated_cache / "aws.pack.gz").write_bytes(b"REPLACED-BY-SOMEONE-ELSE")

    with StubServer(lambda r: Response(status=500, raw=b"boom")) as srv:
        pack, exception = new_client("test-key", srv.url).fetch_rule_pack("aws")

    assert pack is None
    assert exception is not None


@pytest.mark.parametrize("provider", ["../../etc/passwd", "aws/../..", "", "AWS"])
def test_pack_file_name_rejects_path_traversal(provider: str) -> None:
    """Provider names must not escape the cache directory."""
    got = pack_file_name(provider, ".pack.gz")
    assert Path(got).name == got, f"{provider!r} -> {got!r} escapes its directory"
    assert "/" not in got and ".." not in got


def test_the_cache_directory_matches_the_go_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    """Preserve the historical cache location used by existing CI caches."""
    monkeypatch.delenv("TFPDF_CACHE_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", "/tmp/xdg-example")
    monkeypatch.setattr("sys.platform", "linux")

    from tfpdf.licensing.rulepacks import _user_cache_dir

    assert str(_user_cache_dir()) == "/tmp/xdg-example"

    monkeypatch.delenv("XDG_CACHE_HOME")
    monkeypatch.setenv("HOME", "/home/someone")
    assert str(_user_cache_dir()) == "/home/someone/.cache"


def test_the_module_surface_is_reachable_from_the_package() -> None:
    assert licensing.DEFAULT_API_BASE.startswith("https://")
    assert new_client("k").api_base == licensing.DEFAULT_API_BASE
    assert new_client("k", "https://self.hosted").api_base == "https://self.hosted"
