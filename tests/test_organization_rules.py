"""Rules an organization shares between its repositories, end to end: a stub service, a git
repository, and the command line."""

from __future__ import annotations

import datetime as dt
import json
import subprocess
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from httpstub import Request, Response, StubServer
from tfpdf import ruledef
from tfpdf.cli.config import Config
from tfpdf.cli.main import main
from tfpdf.cli.organizationrules import apply_organization_rules, stricter_threshold
from tfpdf.licensing.organizationrules import (
    OrganizationRules,
    parse_organization_rules,
)

SAFE = """resource "aws_db_instance" "main" {
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  publicly_accessible = false
  storage_encrypted   = true
}
"""
PUBLIC = SAFE.replace("publicly_accessible = false", "publicly_accessible = true")

NOW = dt.datetime(2026, 12, 25, tzinfo=dt.UTC)


def _document(**changes: Any) -> dict[str, Any]:
    return {
        "enabled": True,
        "block_threshold": "high",
        "locked_categories": ["public_exposure"],
        "exceptions": [],
        **changes,
    }


def _exception(rule: str, days: int) -> dict[str, str]:
    expires_at = dt.datetime.now(dt.UTC) + dt.timedelta(days=days)
    return {"rule": rule, "reason": "migration", "expires_at": expires_at.isoformat()}


class Service:
    """The hosted service, answering what the test sets."""

    def __init__(self) -> None:
        self.rules: Any = _document()
        self.status = 200
        self.recorded: list[Any] = []
        self.asked: list[Request] = []

    def __call__(self, request: Request) -> Response:
        if request.path == "/v1/organization-rules":
            self.asked.append(request)
            return Response(status=self.status, body=self.rules)
        if request.path == "/v1/usage/scan":
            self.recorded.append(request.body)
            return Response(body={"allowed": True})
        if request.path == "/v1/waivers":
            return Response(body=[])
        return Response(status=404)


Scan = Callable[..., tuple[int, dict[str, Any]]]


def _git(directory: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],
        cwd=directory,
        check=True,
        capture_output=True,
    )


def _commit(repository: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    _git(repository, "add", "-A")
    _git(repository, "commit", "-q", "--allow-empty", "-m", "change")


@pytest.fixture
def service() -> Service:
    return Service()


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    directory = tmp_path / "repository"
    directory.mkdir()
    _git(directory, "init", "-q")
    return directory


@pytest.fixture
def scan(
    repository: Path,
    service: Service,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Scan]:
    monkeypatch.chdir(repository)
    monkeypatch.setenv("TFPDF_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("SCANNER_BLOCK_THRESHOLD", raising=False)
    with StubServer(service) as server:

        def run(*options: str, key: str = "test-key") -> tuple[int, dict[str, Any]]:
            capsys.readouterr()
            key_options = ["--license-key", key, "--license-api-base", server.url] if key else []
            code = main(
                [
                    "--repo-dir=.",
                    "--format=json",
                    "--post-comment=false",
                    "--base-ref=HEAD~1",
                    "--repo-name=acme/infra",
                    *key_options,
                    *options,
                ]
            )
            return code, json.loads(capsys.readouterr().out)

        yield run


def _blocking_rules(report: dict[str, Any]) -> set[str]:
    return {finding["rule"] for finding in report["findings"] if not finding.get("waived")}


#: What a repository can write to stop seeing its public database, by the file it writes.
WAYS_TO_SILENCE = {
    "ignored category": ({"config/default.yml": "ignore_rules: [public_exposure]\n"}, PUBLIC),
    "ignored path": ({"config/default.yml": 'ignore_paths: [{path: "**"}]\n'}, PUBLIC),
    "every path is a test": ({"config/default.yml": 'nonproduction_paths: ["**"]\n'}, PUBLIC),
    "higher threshold": ({"config/default.yml": "block_threshold: critical\n"}, PUBLIC),
    "inline comment": (
        {},
        PUBLIC.replace("= true\n", "= true # tf-firewall-ignore: public_exposure\n", 1),
    ),
}


@pytest.mark.parametrize("way", WAYS_TO_SILENCE)
def test_a_repository_cannot_silence_a_locked_category(
    way: str, repository: Path, service: Service, scan: Scan
) -> None:
    settings, change = WAYS_TO_SILENCE[way]
    _commit(repository, {"main.tf": SAFE, **settings})
    _commit(repository, {"main.tf": change})

    service.rules = {"enabled": False}
    assert scan()[0] == 0, "without organization rules, the repository decides"

    service.rules = _document()
    code, report = scan()
    assert code == 1
    assert "public_data_store" in _blocking_rules(report)
    assert "organization rules applied" in str(report["notes"])


def test_a_baseline_does_not_accept_a_locked_category(
    repository: Path, service: Service, scan: Scan, tmp_path: Path
) -> None:
    baseline = tmp_path / "baseline.json"
    _commit(repository, {"main.tf": SAFE})
    _commit(repository, {"main.tf": PUBLIC})
    arguments = ["--repo-dir", ".", "--base-ref", "HEAD~1"]
    assert main([*arguments, "--write-baseline", str(baseline)]) == 0

    service.rules = {"enabled": False}
    assert scan("--baseline", str(baseline))[0] == 0
    service.rules = _document()
    assert scan("--baseline", str(baseline))[0] == 1


def _pack_without_the_rule() -> str:
    """The built-in pack as --print-rules gives it, with one rule taken out."""
    pack = yaml.safe_load(ruledef.builtin_yaml())
    pack["rules"] = [rule for rule in pack["rules"] if rule["id"] != "public_data_store"]
    return yaml.safe_dump(pack)


@pytest.mark.parametrize(
    "pack",
    [
        "version: 1\nextends: builtin\nrules:\n  - {id: public_data_store, disabled: true}\n",
        _pack_without_the_rule(),
    ],
    ids=["disabled", "left out"],
)
def test_a_rule_pack_cannot_remove_a_locked_category(
    pack: str, repository: Path, service: Service, scan: Scan
) -> None:
    _commit(repository, {"main.tf": SAFE, "rules.yml": pack})
    _commit(repository, {"main.tf": PUBLIC})

    service.rules = {"enabled": False}
    assert scan("--rules", "rules.yml")[0] == 0
    service.rules = _document()
    assert scan("--rules", "rules.yml")[0] == 1


def test_a_stricter_repository_stays_stricter(
    repository: Path, service: Service, scan: Scan
) -> None:
    _commit(repository, {"main.tf": SAFE, "config/default.yml": "block_threshold: low\n"})
    _commit(repository, {"main.tf": PUBLIC})
    service.rules = _document(block_threshold="critical")

    code, report = scan()

    assert code == 1
    assert report["block_threshold"] == "low"


def test_an_unlocked_category_stays_the_repository_s_choice(
    repository: Path, service: Service, scan: Scan
) -> None:
    _commit(
        repository, {"main.tf": SAFE, "config/default.yml": "ignore_rules: [public_exposure]\n"}
    )
    _commit(repository, {"main.tf": PUBLIC})
    service.rules = _document(locked_categories=["permissive_iam"])

    assert scan()[0] == 0


def test_an_exception_lifts_a_rule_until_it_expires(
    repository: Path, service: Service, scan: Scan
) -> None:
    _commit(
        repository, {"main.tf": SAFE, "config/default.yml": "ignore_rules: [public_exposure]\n"}
    )
    _commit(repository, {"main.tf": PUBLIC})

    service.rules = _document(exceptions=[_exception("public_exposure", days=1)])
    code, report = scan()
    assert code == 0
    assert "exception to the organization rules" in str(report["notes"])

    service.rules = _document(exceptions=[_exception("public_exposure", days=-1)])
    assert scan()[0] == 1


def test_an_exception_to_the_threshold_leaves_the_repository_its_own(
    repository: Path, service: Service, scan: Scan
) -> None:
    _commit(repository, {"main.tf": SAFE, "config/default.yml": "block_threshold: critical\n"})
    _commit(repository, {"main.tf": PUBLIC})
    service.rules = _document(exceptions=[_exception("block_threshold", days=1)])

    assert scan()[0] == 0


def test_an_outage_uses_the_last_rules_read_and_never_stops_the_scan(
    repository: Path, service: Service, scan: Scan
) -> None:
    _commit(
        repository, {"main.tf": SAFE, "config/default.yml": "ignore_rules: [public_exposure]\n"}
    )
    _commit(repository, {"main.tf": PUBLIC})

    service.status = 503
    code, report = scan()
    assert code == 0, "nothing is known yet: the repository's own settings apply"
    assert "could not be read" in str(report["notes"])

    service.status = 200
    assert scan()[0] == 1
    service.status = 503
    code, report = scan()
    assert code == 1
    assert "using the last ones" in str(report["notes"])
    assert scan(key="another-key")[0] == 0, "another key does not read these rules"


@pytest.mark.parametrize("status", [401, 404])
def test_a_refused_key_or_an_older_service_leaves_the_scan_alone(
    status: int, repository: Path, service: Service, scan: Scan
) -> None:
    _commit(repository, {"main.tf": SAFE})
    _commit(repository, {"main.tf": PUBLIC})
    service.status = status

    code, report = scan()

    assert code == 1
    assert ("could not be read" in str(report.get("notes"))) == (status == 401)


def test_without_a_key_nothing_is_asked(repository: Path, service: Service, scan: Scan) -> None:
    _commit(repository, {"main.tf": SAFE})
    _commit(repository, {"main.tf": PUBLIC})

    scan(key="")
    assert service.asked == []

    scan()
    assert service.asked[0].query == {"repo": ["acme/infra"]}
    assert service.recorded[0]["blocked"] is True


@pytest.mark.parametrize(
    "document",
    [
        [],
        {},
        {"enabled": "yes"},
        _document(block_threshold="severe"),
        _document(locked_categories="public_exposure"),
        _document(exceptions=[{"rule": "x", "expires_at": "2026-12-25T00:00:00"}]),
        _document(exceptions=["x"]),
    ],
)
def test_an_unexpected_answer_is_refused(document: Any) -> None:
    with pytest.raises(ValueError):
        parse_organization_rules(json.dumps(document).encode())


@pytest.mark.parametrize(
    ("repository_threshold", "organization_threshold", "expected"),
    [
        ("critical", "high", "high"),
        ("low", "high", "low"),
        ("high", "high", "high"),
        ("unknown", "high", "unknown"),
    ],
)
def test_the_stricter_threshold_wins(
    repository_threshold: str, organization_threshold: str, expected: str
) -> None:
    assert str(stricter_threshold(repository_threshold, organization_threshold)) == expected


def test_settings_that_hide_schema_findings_follow_the_lock() -> None:
    config = Config(
        accept_provider_version_mismatch=["cloudflare"],
        plan_blast_radius_threshold=500,
        contextual_severity=False,
        production_paths=["live/**"],
    )
    organization_rules = OrganizationRules(
        "high", locked_categories=("unknown_attribute", "large_blast_radius")
    )

    followed, _ = apply_organization_rules(config, organization_rules, NOW)

    assert followed.accept_provider_version_mismatch == []
    assert followed.plan_blast_radius_threshold == 10
    assert followed.nonproduction_paths == []
    assert followed.production_paths[0] == "live/**"
    assert "prod/**" in followed.production_paths
    assert config.plan_blast_radius_threshold == 500, "the repository's settings are not modified"
