"""What a pull request takes away without touching the resource itself: the scanner's own
settings, the module holding a database, a protection, a region."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from tfpdf import schema
from tfpdf.cli.main import main

DATABASE = """resource "aws_db_instance" "main" {
  engine              = "postgres"
  instance_class      = "db.t4g.medium"
  publicly_accessible = %s
  storage_encrypted   = true
}
"""


def _git(directory: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],
        cwd=directory,
        check=True,
        capture_output=True,
    )


def _commit(repository: Path, files: dict[str, str | None]) -> None:
    for name, text in files.items():
        path = repository / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if text is None:
            path.unlink()
        else:
            path.write_text(text)
    _git(repository, "add", "-A")
    _git(repository, "commit", "-q", "--allow-empty", "-m", "change")


def _scan(
    repository: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    *options: str,
) -> tuple[int, dict[str, object]]:
    monkeypatch.chdir(repository)
    capsys.readouterr()
    arguments = options or ("--base-ref", "HEAD~1")
    code = main(["--repo-dir", ".", "--format", "json", "--post-comment=false", *arguments])
    return code, json.loads(capsys.readouterr().out)


def _rules(report: dict[str, object]) -> set[str]:
    findings = report["findings"]
    assert isinstance(findings, list)
    return {finding["rule"] for finding in findings}


@pytest.fixture
def repository(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    return tmp_path


@pytest.mark.parametrize(
    "settings", ["ignore_rules: [public_exposure]\n", 'nonproduction_paths: ["**"]\n']
)
def test_a_change_cannot_loosen_the_settings_it_is_judged_by(
    repository: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    settings: str,
) -> None:
    _commit(repository, {"main.tf": DATABASE % "false"})
    _commit(repository, {"main.tf": DATABASE % "true", "config/default.yml": settings})

    code, report = _scan(repository, capsys, monkeypatch)

    assert code == 1
    assert "public_data_store" in _rules(report)
    assert "it applies once merged" in str(report["notes"])


def test_settings_already_on_the_base_branch_apply(
    repository: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = "ignore_rules: [public_exposure]\n"
    _commit(repository, {"main.tf": DATABASE % "false", "config/default.yml": settings})
    _commit(repository, {"main.tf": DATABASE % "true"})

    code, report = _scan(repository, capsys, monkeypatch)

    assert code == 0
    assert "public_data_store" not in _rules(report)


def test_a_modified_setting_is_read_from_the_base_branch(
    repository: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    strict = "ignore_rules: []\n"
    _commit(repository, {"main.tf": DATABASE % "false", "config/default.yml": strict})
    loose = "ignore_rules: [public_exposure]\n"
    _commit(repository, {"main.tf": DATABASE % "true", "config/default.yml": loose})

    assert _scan(repository, capsys, monkeypatch)[0] == 1
    # A full scan checks someone's own work: the file on disk is the one to use.
    assert _scan(repository, capsys, monkeypatch, "--full-repo-scan")[0] == 0


def test_a_broken_setting_still_stops_the_scan(
    repository: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _commit(repository, {"main.tf": DATABASE % "false"})
    _commit(repository, {"config/default.yml": "ignore_rules: [\n"})
    monkeypatch.chdir(repository)
    assert main(["--repo-dir", ".", "--post-comment=false", "--base-ref", "HEAD~1"]) == 2


CALL = 'module "database" {\n  source = "./modules/database"\n}\n'
MODULE = {"modules/database/main.tf": DATABASE % "false"}


def test_deleting_a_module_and_its_directory_is_reported_once(
    repository: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _commit(repository, {"main.tf": CALL, **MODULE})
    _commit(repository, {"main.tf": "", "modules/database/main.tf": None})

    code, report = _scan(repository, capsys, monkeypatch)

    findings = report["findings"]
    assert isinstance(findings, list)
    destroyed = [f for f in findings if f["rule"] == "stateful_resource_destroyed"]
    assert [finding["resource"] for finding in destroyed] == ["module.database"]
    assert "module.database.aws_db_instance.main" in destroyed[0]["message"]
    assert code == 1


def test_moving_the_directory_of_a_module_destroys_nothing(
    repository: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _commit(repository, {"main.tf": CALL, **MODULE})
    _commit(
        repository,
        {
            "main.tf": CALL.replace("modules/database", "modules/postgres"),
            "modules/database/main.tf": None,
            "modules/postgres/main.tf": DATABASE % "false",
        },
    )

    assert "stateful_resource_destroyed" not in _rules(_scan(repository, capsys, monkeypatch)[1])


def test_every_listed_type_is_critical_without_an_extended_pack() -> None:
    knowledge_base = schema.load()
    for resource_type in ("aws_cognito_user_pool", "aws_docdb_cluster", "google_alloydb_cluster"):
        assert knowledge_base.resource_schema(resource_type) is None
        assert knowledge_base.is_critical(resource_type)
    assert not knowledge_base.is_critical("aws_lb")


def test_a_domain_name_is_not_a_credential() -> None:
    from tfpdf.rules.entropy import could_be_a_secret

    assert not could_be_a_secret("desktops.example.com")[1]
    assert could_be_a_secret("Server=db;User Id=admin;Password=" + "p4ssw0rd;")[1]
    assert could_be_a_secret("correct.horse")[1]


def test_a_very_short_value_in_a_variable_file_is_not_a_credential() -> None:
    from tfpdf import tfvars

    assert tfvars.scan_file("a.tfvars", b'webhook_secret = "0"\n') == []
    value = "Tr0ub4" + "dor-7x"
    assert tfvars.scan_file("a.tfvars", f'webhook_secret = "{value}"\n'.encode())
