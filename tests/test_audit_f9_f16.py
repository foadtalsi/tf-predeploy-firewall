"""Regression tests for audit findings F9 through F16 (docs/audit-scanner-2026-12.md)."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tfpdf.cli.main import main as cli_main
from tfpdf.diff import ChangedFile
from tfpdf.parser import parse_file
from tfpdf.report.finding import Category
from tfpdf.rules import RunOptions, changed_attrs_for_resource, default_rules, run
from tfpdf.rules.engine import MAX_CALLS_PER_MODULE
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def test_f9_module_caller_cap_prioritises_reviewed_caller_and_emits_note(
    tmp_path: Path, kb: KnowledgeBase
) -> None:
    mod_dir = tmp_path / "modules" / "db"
    mod_dir.mkdir(parents=True)
    (mod_dir / "main.tf").write_text(
        'variable "public" { default = false }\n'
        'resource "aws_db_instance" "db" {\n'
        "  publicly_accessible = var.public\n"
        "}\n",
        encoding="utf-8",
    )
    # Create 18 callers alphabetically before `zzz_pr` so a naive slice[:16] would drop `zzz_pr`.
    for i in range(MAX_CALLS_PER_MODULE + 2):
        env_dir = tmp_path / f"env_{i:02d}"
        env_dir.mkdir()
        (env_dir / "main.tf").write_text(
            'module "db" {\n  source = "../modules/db"\n  public = false\n}\n',
            encoding="utf-8",
        )
    pr_dir = tmp_path / "zzz_pr"
    pr_dir.mkdir()
    pr_content = b'module "db" {\n  source = "../modules/db"\n  public = true\n}\n'
    (pr_dir / "main.tf").write_bytes(pr_content)

    result = run(
        [ChangedFile(path="zzz_pr/main.tf", head_content=pr_content)],
        kb,
        default_rules(),
        RunOptions(repo_dir=str(tmp_path)),
    )
    assert any(f.category is Category.PUBLIC_EXPOSURE for f in result.findings)
    assert any("caller cap" in note for note in result.notes)


def test_f10_fail_on_baseline_change_rejects_self_accepted_finding(tmp_path: Path) -> None:
    def _git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

    _git("init", "-q", "-b", "main")
    _git("config", "user.email", "t@example.com")
    _git("config", "user.name", "Test")
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    _git("add", ".")
    _git("commit", "-q", "-m", "base")

    # PR introduces a hardcoded password AND writes a baseline to accept it.
    (tmp_path / "main.tf").write_text(
        'resource "aws_db_instance" "db" {\n  password = "hunter2-SuperSecret-99"\n}\n',
        encoding="utf-8",
    )
    baseline_path = tmp_path / ".tfpdf-baseline.json"
    assert (
        cli_main(
            [
                "--repo-dir",
                str(tmp_path),
                "--full-repo-scan",
                "--post-comment=false",
                "--write-baseline",
                str(baseline_path),
            ]
        )
        == 0
    )
    _git("add", ".")
    _git("commit", "-q", "-m", "pr with self-baseline")

    code = cli_main(
        [
            "--repo-dir",
            str(tmp_path),
            "--base-ref",
            "HEAD~1",
            "--head-ref",
            "HEAD",
            "--post-comment=false",
            "--baseline",
            str(baseline_path),
            "--fail-on-baseline-change",
        ]
    )
    assert code == 2


def test_f11_changed_attrs_diffs_repeated_blocks_and_deep_nesting() -> None:
    base = parse_file(
        "sg.tf",
        b"""resource "aws_security_group" "sg" {
  ingress {
    from_port = 80
    nested {
      inner = "old"
    }
  }
  ingress {
    from_port = 443
  }
}
""",
    )[0]
    head = parse_file(
        "sg.tf",
        b"""resource "aws_security_group" "sg" {
  ingress {
    from_port = 22
    nested {
      inner = "new"
    }
  }
  ingress {
    from_port = 443
  }
}
""",
    )[0]
    changed = changed_attrs_for_resource(head, base)
    assert "ingress.from_port" in changed
    assert "ingress.nested.inner" in changed


def test_f12_repeated_nested_blocks_still_detect_forcenew_change(kb: KnowledgeBase) -> None:
    base = b"""resource "aws_instance" "web" {
  ami           = "ami-123456"
  instance_type = "t3.micro"
  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 20
  }
  ebs_block_device {
    device_name = "/dev/sdg"
    volume_size = 50
  }
}
"""
    head = b"""resource "aws_instance" "web" {
  ami           = "ami-123456"
  instance_type = "t3.micro"
  ebs_block_device {
    device_name = "/dev/sdf"
    volume_size = 20
  }
  ebs_block_device {
    device_name = "/dev/sdh"
    volume_size = 50
  }
}
"""
    result = run(
        [ChangedFile(path="ec2.tf", head_content=head, base_content=base)],
        kb,
        default_rules(),
    )
    force_new = [f for f in result.findings if f.category is Category.FORCE_NEW_CHANGE]
    assert force_new, "ForceNew change in second ebs_block_device block must be detected"


def test_f13_iam_text_fallback_ignores_commented_wildcard(kb: KnowledgeBase) -> None:
    source = b"""resource "aws_iam_policy" "p" {
  name = "p"
  policy = jsonencode({
    Version   = "2012-10-17"
    # Action = "*"
    // Principal = "*"
    Statement = var.statements
  })
}
"""
    result = run([ChangedFile(path="iam.tf", head_content=source)], kb, default_rules())
    iam_findings = [f for f in result.findings if f.category is Category.PERMISSIVE_IAM]
    assert iam_findings == []


def test_f14_isolated_secrets_in_variable_locals_and_output_are_flagged(
    kb: KnowledgeBase,
) -> None:
    source = b"""variable "db_password" {
  default = "hunter2-UnusedVar-99"
}

locals {
  api_token = "tok_live_UnusedLocal98765"
}

output "admin_secret" {
  value = "sec_live_UnusedOutput98765"
}
"""
    result = run([ChangedFile(path="vars.tf", head_content=source)], kb, default_rules())
    resources = {f.resource for f in result.findings if f.rule_name == "hardcoded_credential"}
    assert resources == {"variable.db_password", "local.api_token", "output.admin_secret"}


def test_f15_require_report_exits_2_when_sarif_write_fails(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text('resource "aws_s3_bucket" "b" {}\n', encoding="utf-8")
    # Passing a directory path as --sarif-output forces an OSError on write_bytes.
    code = cli_main(
        [
            "--repo-dir",
            str(tmp_path),
            "--full-repo-scan",
            "--post-comment=false",
            "--sarif-output",
            str(tmp_path),
            "--require-report",
        ]
    )
    assert code == 2


def test_f16_unexpected_internal_exception_exits_2_not_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import importlib

    cli_main_mod = importlib.import_module("tfpdf.cli.main")

    def boom(*_args: object, **_kwargs: object) -> int:
        raise RuntimeError("unexpected crash")

    monkeypatch.setattr(cli_main_mod, "execute_scan", boom)
    code = cli_main(["--repo-dir", str(tmp_path), "--full-repo-scan", "--post-comment=false"])
    assert code == 2
