"""Signed pack files: the Ed25519 verifier, the file format, and the offline CLI mode."""

from __future__ import annotations

import base64
import datetime as dt
import gzip
import hashlib
import json
import os
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tfpdf import _httpjson
from tfpdf.cli.main import main
from tfpdf.licensing import ed25519, signedpack

cryptography = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
serialization = pytest.importorskip("cryptography.hazmat.primitives.serialization")

# RFC 8032, section 7.1, tests 1 and 2: (public key, message, signature).
RFC_8032_VECTORS = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
]

NOW = dt.datetime(2026, 11, 28, tzinfo=dt.UTC)


@pytest.mark.parametrize(("public_key", "message", "signature"), RFC_8032_VECTORS)
def test_the_rfc_vectors_verify(public_key: str, message: str, signature: str) -> None:
    assert ed25519.verify(
        bytes.fromhex(public_key), bytes.fromhex(message), bytes.fromhex(signature)
    )


@pytest.mark.parametrize(("public_key", "message", "signature"), RFC_8032_VECTORS)
def test_a_changed_message_or_signature_does_not_verify(
    public_key: str, message: str, signature: str
) -> None:
    key, signed, sig = bytes.fromhex(public_key), bytes.fromhex(message), bytes.fromhex(signature)
    flipped = bytes([sig[0] ^ 1]) + sig[1:]

    assert not ed25519.verify(key, signed + b"x", sig)
    assert not ed25519.verify(key, signed, flipped)
    assert not ed25519.verify(key, signed, sig[:63])
    assert not ed25519.verify(key[:31], signed, sig)


def test_a_non_canonical_scalar_is_refused() -> None:
    public_key, message, signature = (bytes.fromhex(part) for part in RFC_8032_VECTORS[0])
    s = int.from_bytes(signature[32:], "little") + 2**252 + 27742317777372353535851937790883648493
    malleated = signature[:32] + s.to_bytes(32, "little")

    assert not ed25519.verify(public_key, message, malleated)


def test_it_agrees_with_the_cryptography_package() -> None:
    for index in range(20):
        private_key = cryptography.Ed25519PrivateKey.generate()
        public_key = _raw_public_key(private_key)
        message = os.urandom(index * 13)
        signature = private_key.sign(message)

        assert ed25519.verify(public_key, message, signature)
        assert not ed25519.verify(public_key, message + b"\0", signature)


def _raw_public_key(private_key: Any) -> bytes:
    return bytes(
        private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    )


def _tiny_pack(resource_type: str = "aws_appflow_flow") -> bytes:
    """A minimal extended pack describing one AWS resource type."""
    document = {
        "format_version": 1,
        "id": "aws-test",
        "provider": "aws",
        "provider_version": "6.65.0",
        "resources": {resource_type: {"top_level": ["name", "description", "tags", "count"]}},
    }
    return gzip.compress(json.dumps(document).encode())


class Signer:
    """Issues signed pack files the way the hosted service does, with a throwaway key."""

    def __init__(self, key_id: str = "test-key") -> None:
        self.key_id = key_id
        self.private_key = cryptography.Ed25519PrivateKey.generate()
        self.trusted = {key_id: _raw_public_key(self.private_key).hex()}

    def document(
        self,
        pack: bytes,
        expires_at: str = "2027-02-26T00:00:00Z",
        provider: str = "aws",
    ) -> dict[str, Any]:
        header = {
            "provider": provider,
            "pack_sha256": hashlib.sha256(pack).hexdigest(),
            "issued_at": "2026-11-28T00:00:00Z",
            "expires_at": expires_at,
            "issued_to": "Acme",
            "key_id": self.key_id,
        }
        signature = self.private_key.sign(signedpack.signed_bytes(header))
        return {
            "format": signedpack.FORMAT,
            "header": header,
            "signature": base64.b64encode(signature).decode(),
            "pack": base64.b64encode(pack).decode(),
        }

    def write(self, path: Path, document: dict[str, Any]) -> Path:
        path.write_text(json.dumps(document))
        return path


@pytest.fixture
def signer() -> Signer:
    return Signer()


def test_a_signed_pack_is_read(signer: Signer, tmp_path: Path) -> None:
    pack = _tiny_pack()
    path = signer.write(tmp_path / "aws.pack.json", signer.document(pack))

    signed = signedpack.read_signed_pack(path, NOW, signer.trusted)

    assert signed.provider == "aws"
    assert signed.data == pack
    assert signed.issued_to == "Acme"


def test_a_replaced_pack_is_refused(signer: Signer, tmp_path: Path) -> None:
    document = signer.document(_tiny_pack())
    document["pack"] = base64.b64encode(_tiny_pack("aws_other_type")).decode()
    path = signer.write(tmp_path / "aws.pack.json", document)

    with pytest.raises(signedpack.SignedPackError, match="does not match its signed hash"):
        signedpack.read_signed_pack(path, NOW, signer.trusted)


def test_a_changed_header_is_refused(signer: Signer, tmp_path: Path) -> None:
    document = signer.document(_tiny_pack())
    document["header"]["expires_at"] = "2099-01-01T00:00:00Z"
    path = signer.write(tmp_path / "aws.pack.json", document)

    with pytest.raises(signedpack.SignedPackError, match="invalid signature"):
        signedpack.read_signed_pack(path, NOW, signer.trusted)


def test_a_pack_signed_by_another_key_is_refused(signer: Signer, tmp_path: Path) -> None:
    impostor = Signer(key_id=signer.key_id)
    path = impostor.write(tmp_path / "aws.pack.json", impostor.document(_tiny_pack()))

    with pytest.raises(signedpack.SignedPackError, match="invalid signature"):
        signedpack.read_signed_pack(path, NOW, signer.trusted)


def test_an_unknown_key_id_is_refused(signer: Signer, tmp_path: Path) -> None:
    path = signer.write(tmp_path / "aws.pack.json", signer.document(_tiny_pack()))

    with pytest.raises(signedpack.SignedPackError, match="does not trust"):
        signedpack.read_signed_pack(path, NOW, {})


def test_an_expired_pack_is_refused_as_expired(signer: Signer, tmp_path: Path) -> None:
    document = signer.document(_tiny_pack(), expires_at="2026-11-01T00:00:00Z")
    path = signer.write(tmp_path / "aws.pack.json", document)

    with pytest.raises(signedpack.SignedPackExpiredError, match="expired on 2026-11-01"):
        signedpack.read_signed_pack(path, NOW, signer.trusted)


@pytest.mark.parametrize("content", ["not json", "[]", '{"format": "other"}'])
def test_a_file_that_is_not_a_signed_pack_is_refused(tmp_path: Path, content: str) -> None:
    path = tmp_path / "aws.pack.json"
    path.write_text(content)

    with pytest.raises(signedpack.SignedPackError):
        signedpack.read_signed_pack(path, NOW, {})


# The offline CLI mode.


def _git(directory: Path, *arguments: str) -> None:
    subprocess.run(["git", *arguments], cwd=directory, check=True, capture_output=True)


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    directory = tmp_path / "repository"
    directory.mkdir()
    _git(directory, "init", "-q", "-b", "main")
    _git(directory, "config", "user.email", "t@e.com")
    _git(directory, "config", "user.name", "t")
    _git(directory, "commit", "-q", "--allow-empty", "-m", "base")
    (directory / "main.tf").write_text('resource "aws_appflow_flow" "a" {\n  name = "a"\n}\n')
    _git(directory, "add", "-A")
    _git(directory, "commit", "-q", "-m", "head")
    return directory


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail the test on any HTTP request, and record what was attempted."""
    attempted: list[str] = []

    def refuse(request: Any, *arguments: Any, **keywords: Any) -> Any:
        attempted.append(getattr(request, "full_url", str(request)))
        raise AssertionError("the scan tried to reach the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(_httpjson._OPENER, "open", refuse)
    return attempted


def _scan(repository: Path, *extra: str) -> int:
    return main(
        [
            "--repo-dir",
            str(repository),
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--config",
            os.devnull,
            "--format",
            "markdown",
            "--post-comment=false",
            *extra,
        ]
    )


def test_a_pack_file_scan_makes_no_network_call_even_with_a_license_key(
    signer: Signer,
    repository: Path,
    tmp_path: Path,
    no_network: list[str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(signedpack, "TRUSTED_PACK_KEYS", signer.trusted)
    pack_file = signer.write(tmp_path / "aws.pack.json", signer.document(_tiny_pack()))

    _scan(repository, "--pack-file", str(pack_file), "--license-key", "a-real-looking-key")

    output = capsys.readouterr()
    assert no_network == []
    assert "the license key is ignored" in output.err
    assert "using the signed aws pack issued to Acme" in output.err
    # The type the signed pack describes is now checked against a schema.
    assert "not checked against a provider schema" not in output.out


def test_an_untrusted_pack_file_leaves_the_embedded_coverage(
    signer: Signer,
    repository: Path,
    tmp_path: Path,
    no_network: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_file = signer.write(tmp_path / "aws.pack.json", signer.document(_tiny_pack()))

    _scan(repository, "--pack-file", str(pack_file))

    output = capsys.readouterr()
    assert no_network == []
    assert "signed pack not used" in output.err
    assert "does not trust" in output.err
    assert "1 resource(s) (1 type(s)) not checked" in output.out


def test_auto_fix_is_refused_with_a_pack_file(
    signer: Signer, repository: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack_file = signer.write(tmp_path / "aws.pack.json", signer.document(_tiny_pack()))

    exit_code = _scan(repository, "--pack-file", str(pack_file), "--autofix")

    assert exit_code == 2
    assert "--autofix needs the hosted service" in capsys.readouterr().err


def test_cloud_read_access_is_refused_with_a_pack_file(
    signer: Signer, repository: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack_file = signer.write(tmp_path / "aws.pack.json", signer.document(_tiny_pack()))

    exit_code = _scan(repository, "--pack-file", str(pack_file), "--cloud-read-access")

    assert exit_code == 2
    assert "--cloud-read-access calls the AWS APIs" in capsys.readouterr().err


def test_no_comment_is_posted_with_a_pack_file(
    signer: Signer,
    repository: Path,
    tmp_path: Path,
    no_network: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_file = signer.write(tmp_path / "aws.pack.json", signer.document(_tiny_pack()))

    main(
        [
            "--repo-dir",
            str(repository),
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--config",
            os.devnull,
            "--format",
            "markdown",
            "--post-comment=true",
            "--pack-file",
            str(pack_file),
        ]
    )

    assert no_network == []
    assert "no pull request comment is posted" in capsys.readouterr().err
