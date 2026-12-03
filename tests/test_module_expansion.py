"""Guards resolved through variable files and local module calls.

A guard value often does not sit next to the resource: it arrives from `terraform.tfvars`, or from
the `module` block that calls a reusable module. These tests check that the scanner follows both,
names where the value was set, and keeps out values Terraform would not use.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema

DATABASE_MODULE = (
    'variable "public" {\n'
    "  type    = bool\n"
    "  default = false\n"
    "}\n"
    "\n"
    'resource "aws_db_instance" "db" {\n'
    "  publicly_accessible = var.public\n"
    "  lifecycle {\n"
    "    prevent_destroy = true\n"
    "  }\n"
    "}\n"
)


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _write(repo: Path, files: dict[str, str]) -> None:
    for relative_path, content in files.items():
        target = repo / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


def _scan(kb: KnowledgeBase, repo: Path, reviewed: list[str]) -> list[Finding]:
    """Scan the reviewed files the way the CLI does, with the repository on disk."""
    changed = [ChangedFile(path=path, head_content=(repo / path).read_bytes()) for path in reviewed]
    return run(changed, kb, default_rules(), RunOptions(repo_dir=str(repo))).findings


def _public(findings: list[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.rule_name == "public_data_store"]


def _unresolved(findings: list[Finding]) -> list[Finding]:
    return [finding for finding in findings if finding.rule_name == "unresolved_guard_value"]


ROOT_DATABASE = (
    'variable "public" {\n  type = bool\n}\n\n'
    'resource "aws_db_instance" "db" {\n'
    "  publicly_accessible = var.public\n"
    "  lifecycle {\n    prevent_destroy = true\n  }\n"
    "}\n"
)


def test_a_value_from_terraform_tfvars_is_judged(kb: KnowledgeBase, tmp_path: Path) -> None:
    _write(tmp_path, {"main.tf": ROOT_DATABASE, "terraform.tfvars": "public = true\n"})

    findings = _scan(kb, tmp_path, ["main.tf"])

    public = _public(findings)
    assert len(public) == 1
    assert public[0].file == "main.tf"
    assert public[0].line == 6
    assert _unresolved(findings) == []


def test_the_finding_names_the_variable_file(kb: KnowledgeBase, tmp_path: Path) -> None:
    _write(tmp_path, {"main.tf": ROOT_DATABASE, "terraform.tfvars": "public = true\n"})

    findings = _scan(kb, tmp_path, ["main.tf"])

    finding = _public(findings)[0]
    assert finding.message.endswith("(via var.public, set in terraform.tfvars)")
    # Writing `false` over `var.public` would cut the variable off: the value is changed where
    # it was set, so no one-click fix is offered.
    assert finding.fix is None


def test_auto_tfvars_override_terraform_tfvars_in_name_order(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {
            "main.tf": ROOT_DATABASE,
            "terraform.tfvars": "public = true\n",
            "b.auto.tfvars": "public = false\n",
        },
    )
    assert _public(_scan(kb, tmp_path, ["main.tf"])) == []

    (tmp_path / "c.auto.tfvars.json").write_text('{"public": true}')
    assert len(_public(_scan(kb, tmp_path, ["main.tf"]))) == 1


def test_a_named_variable_file_is_not_assumed(kb: KnowledgeBase, tmp_path: Path) -> None:
    """`prod.tfvars` applies only with `-var-file`; the scanner cannot know it is used."""
    _write(tmp_path, {"main.tf": ROOT_DATABASE, "prod.tfvars": "public = true\n"})

    findings = _scan(kb, tmp_path, ["main.tf"])

    assert _public(findings) == []
    assert len(_unresolved(findings)) == 1


def test_an_assignment_to_an_undeclared_variable_is_ignored(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {
            "main.tf": 'resource "aws_db_instance" "db" {\n  publicly_accessible = var.public\n}\n',
            "terraform.tfvars": "public = true\n",
        },
    )
    assert _public(_scan(kb, tmp_path, ["main.tf"])) == []


def test_a_local_built_from_a_variable_is_resolved(kb: KnowledgeBase, tmp_path: Path) -> None:
    _write(
        tmp_path,
        {
            "main.tf": (
                'variable "exposure" {\n  default = "public"\n}\n'
                "locals {\n"
                '  is_public = var.exposure == "public"\n'
                "  exposed   = local.is_public\n"
                "}\n"
                'resource "aws_db_instance" "db" {\n'
                "  publicly_accessible = local.exposed\n"
                "}\n"
            )
        },
    )
    assert len(_public(_scan(kb, tmp_path, ["main.tf"]))) == 1


def test_a_module_call_passing_the_unsafe_value_is_reported_in_the_module(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            "envs/prod/main.tf": (
                'module "db" {\n  source = "../../modules/db"\n  public = true\n}\n'
            ),
        },
    )

    findings = _scan(kb, tmp_path, ["modules/db/main.tf"])

    public = _public(findings)
    assert len(public) == 1
    assert public[0].file == "modules/db/main.tf"
    assert public[0].line == 7
    assert "(via var.public, set in module.db in envs/prod/main.tf:1)" in public[0].message


def test_only_the_call_that_passes_the_unsafe_value_is_named(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            "envs/dev/main.tf": 'module "db" {\n  source = "../../modules/db"\n  public = false\n}\n',
            "envs/prod/main.tf": 'module "db" {\n  source = "../../modules/db"\n  public = true\n}\n',
        },
    )

    public = _public(_scan(kb, tmp_path, ["modules/db/main.tf"]))

    assert len(public) == 1
    assert "envs/prod/main.tf" in public[0].message


def test_a_changed_call_reports_the_unchanged_module_it_makes_unsafe(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    """The pull request changes only the module block; the database it exposes is elsewhere."""
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            "main.tf": 'module "db" {\n  source = "./modules/db"\n  public = true\n}\n',
        },
    )

    public = _public(_scan(kb, tmp_path, ["main.tf"]))

    assert len(public) == 1
    assert public[0].file == "modules/db/main.tf"
    assert "(via var.public, set in module.db in main.tf:1)" in public[0].message


def test_a_called_module_reports_only_what_the_call_causes(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    """The module's own findings (here a missing prevent_destroy) are not the call's doing."""
    _write(
        tmp_path,
        {
            "modules/bucket/main.tf": 'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n',
            "main.tf": 'module "logs" {\n  source = "./modules/bucket"\n}\n',
        },
    )

    findings = _scan(kb, tmp_path, ["main.tf"])

    assert [finding for finding in findings if finding.file.startswith("modules/")] == []


def test_a_call_with_an_unknown_value_does_not_fall_back_to_the_default(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    """The module's default is safe, but the call replaces it with a value nobody can read."""
    unsafe_default = DATABASE_MODULE.replace("default = false", "default = true")
    _write(
        tmp_path,
        {
            "modules/db/main.tf": unsafe_default,
            "main.tf": 'module "db" {\n  source = "./modules/db"\n  public = var.anything\n}\n',
        },
    )

    findings = _scan(kb, tmp_path, ["main.tf"])

    assert [finding for finding in _public(findings) if "module.db" in finding.message] == []


def test_a_module_ignores_its_own_variable_files_when_called(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    """Terraform reads terraform.tfvars only in the root module."""
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            "modules/db/terraform.tfvars": "public = true\n",
            "main.tf": 'module "db" {\n  source = "./modules/db"\n  public = false\n}\n',
        },
    )

    findings = _scan(kb, tmp_path, ["main.tf"])

    assert [finding for finding in _public(findings) if "module.db" in finding.message] == []


@pytest.mark.parametrize(
    "source",
    [
        "terraform-aws-modules/rds/aws",
        "git::https://example.com/modules.git//db",
        "../../../outside",
    ],
)
def test_sources_outside_the_repository_are_not_read(
    kb: KnowledgeBase, tmp_path: Path, source: str
) -> None:
    repo = tmp_path / "repo"
    _write(
        tmp_path,
        {"outside/main.tf": DATABASE_MODULE.replace("default = false", "default = true")},
    )
    _write(repo, {"main.tf": f'module "db" {{\n  source = "{source}"\n  public = true\n}}\n'})

    findings = _scan(kb, repo, ["main.tf"])

    assert [finding for finding in findings if "outside" in finding.file] == []
    assert _public(findings) == []


def test_a_hidden_terraform_directory_is_not_indexed(kb: KnowledgeBase, tmp_path: Path) -> None:
    """`.terraform/modules` holds downloaded copies, not code under review."""
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            ".terraform/modules/x/main.tf": (
                'module "db" {\n  source = "../../../modules/db"\n  public = true\n}\n'
            ),
        },
    )
    assert _public(_scan(kb, tmp_path, ["modules/db/main.tf"])) == []


def test_a_call_passing_a_computed_value_adds_no_unresolved_finding(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    """`public = aws_db_subnet_group.x.id` is computed at apply time: nothing to report."""
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            "main.tf": (
                'module "db" {\n  source = "./modules/db"\n'
                "  public = aws_ssm_parameter.public.value\n}\n"
            ),
        },
    )

    findings = _scan(kb, tmp_path, ["modules/db/main.tf", "main.tf"])

    assert _unresolved(findings) == []


def test_a_finding_through_a_call_names_the_calling_file(kb: KnowledgeBase, tmp_path: Path) -> None:
    """Where the value was set decides whether the finding is about an example."""
    _write(
        tmp_path,
        {
            "modules/db/main.tf": DATABASE_MODULE,
            "examples/complete/main.tf": (
                'module "db" {\n  source = "../../modules/db"\n  public = true\n}\n'
            ),
        },
    )

    [finding] = _public(_scan(kb, tmp_path, ["modules/db/main.tf"]))

    assert finding.value_set_in == "examples/complete/main.tf"


def test_the_origin_is_named_once(kb: KnowledgeBase, tmp_path: Path) -> None:
    """A message whose own text names the origin does not get it appended a second time."""
    _write(
        tmp_path,
        {
            "main.tf": (
                'variable "db_password" {\n  type = string\n}\n'
                'resource "aws_db_instance" "db" {\n  password = var.db_password\n}\n'
            ),
            "terraform.tfvars": 'db_password = "hunter2correcthorse"\n',
        },
    )

    [finding] = [
        finding
        for finding in _scan(kb, tmp_path, ["main.tf"])
        if finding.rule_name == "hardcoded_credential"
    ]

    assert finding.message.count("set in terraform.tfvars") == 1
