"""Ways a pull request could switch the scanner's checks off from inside the change itself:
an ignore directive hidden in a string, a provider constraint hidden in a comment, and a
configuration value of the wrong type. Each one is closed here."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf import ignore, providerversion, schema
from tfpdf.cli.config import ConfigError, load_config
from tfpdf.diff import ChangedFile
from tfpdf.rules import RunOptions, default_rules, run


@pytest.mark.parametrize(
    "source",
    [
        b'password = "hunter2#tf-firewall-ignore: all,"\n',
        b'password = "x // tf-firewall-ignore: all"\n',
        b"policy = <<EOT\n# tf-firewall-ignore: all\nEOT\n",
        b'name = "${var.x}#tf-firewall-ignore: all"\n',
    ],
)
def test_a_directive_inside_a_value_suppresses_nothing(source: bytes) -> None:
    assert ignore.parse_comments(source) == {}


def test_a_directive_in_a_real_comment_still_works() -> None:
    source = b'# tf-firewall-ignore: tutorial_pattern\npassword = "x"  // tf-firewall-ignore: all\n'

    assert ignore.parse_comments(source) == {
        1: {"tutorial_pattern"},
        2: {"tutorial_pattern", "all"},
        3: {"all"},
    }


def test_a_hardcoded_password_with_a_directive_in_its_value_is_reported() -> None:
    source = 'resource "aws_db_instance" "a" {\n  password = "hunter2-Secret#tf-firewall-ignore: all,"\n}\n'
    findings = run(
        [ChangedFile(path="main.tf", head_content=source.encode())], None, default_rules()
    ).findings

    assert any(f.rule_name == "hardcoded_credential" for f in findings)


def test_a_constraint_in_a_comment_is_not_read() -> None:
    source = b'# required_providers { aws = { version = "< 0.0.1" } }\n'

    assert providerversion.constraints_in(source) == {}


def _cloudflare_v4(constraint: str) -> str:
    return (
        "terraform {\n  required_providers {\n"
        f'    cloudflare = {{ source = "cloudflare/cloudflare", version = "{constraint}" }}\n'
        "  }\n}\n"
        'resource "cloudflare_zone" "z" {\n  zone = "example.com"\n'
        "  lifecycle {\n    prevent_destroy = true\n  }\n}\n"
    )


def test_a_constraint_excluding_the_schema_is_reported_not_hidden() -> None:
    files = [ChangedFile(path="main.tf", head_content=_cloudflare_v4("~> 4.0").encode())]

    findings = run(files, schema.load(), default_rules()).findings

    rules = [finding.rule_name for finding in findings]
    assert "unknown_attribute" not in rules
    assert rules.count("schema_version_mismatch") == 1


def test_an_accepted_mismatch_drops_the_findings_with_a_note_only() -> None:
    files = [ChangedFile(path="main.tf", head_content=_cloudflare_v4("~> 4.0").encode())]

    result = run(
        files,
        schema.load(),
        default_rules(),
        RunOptions(accept_provider_version_mismatch=["cloudflare"]),
    )

    assert [f.rule_name for f in result.findings] == []
    assert any("cloudflare is pinned" in note for note in result.notes)


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ("ignore_paths:\n  - path: modules/**\n    categories: credential\n", "list of strings"),
        ("ignore_paths:\n  - modules/**\n", "must be a mapping"),
        ("ignore_paths:\n  - categories: [tutorial_pattern]\n", "needs a path"),
        ("ignore_rule: [tutorial_pattern]\n", "unknown configuration key"),
        ("suggestions: maybe\n", "true or false"),
        ("plan_blast_radius_threshold: ten\n", "integer"),
    ],
)
def test_a_configuration_of_the_wrong_shape_is_refused(
    tmp_path: Path, document: str, message: str
) -> None:
    path = tmp_path / "config.yml"
    path.write_text(document)

    with pytest.raises(ConfigError, match=message):
        load_config(str(path))
