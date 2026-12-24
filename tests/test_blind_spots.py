"""What the scanner used to miss, or to report wrongly, because of how the Terraform was written.

benchmarks/cases holds the labelled configurations for each rule. These tests hold what a case
cannot: the same configuration in several forms, a repository with history, and the findings that
must not come back.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tfpdf import hcl
from tfpdf.cli.main import main
from tfpdf.diff import ChangedFile
from tfpdf.hcl.diagnostics import error
from tfpdf.parser import build_scope, parse_file_with_context
from tfpdf.report.finding import Finding
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def _scan(
    kb: KnowledgeBase, repo: Path, files: dict[str, str], reviewed: list[str] | None = None
) -> list[Finding]:
    for path, content in files.items():
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text(content)
    changed = [
        ChangedFile(path=path, head_content=files[path].encode())
        for path in (reviewed or [name for name in files if name.endswith((".tf", ".tofu"))])
    ]
    return run(changed, kb, default_rules(), RunOptions(repo_dir=str(repo))).findings


def _rules(findings: list[Finding]) -> set[str]:
    return {finding.rule_name for finding in findings}


# --- values ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ('concat(["a"], ["b"])', "a,b"),
        ('join("-", ["a", "b"])', "a-b"),
        ('format("%s-%d", "a", 7)', "a-7"),
        ('tobool("true")', "true"),
        ('[for name in ["a", "b"] : upper(name)]', "A,B"),
        ('lookup({ a = "x" }, "a", "y")', "x"),
        ('merge({ a = "x" }, { a = "y" })["a"]', "y"),
        ('coalesce("", "fallback")', "fallback"),
    ],
)
def test_common_functions_are_evaluated(expression: str, expected: str) -> None:
    source = f'resource "x_y" "z" {{\n  a = {expression}\n}}\n'.encode()
    resources = parse_file_with_context("main.tf", source, build_scope({"main.tf": source}))
    attribute = resources[0].attributes["a"]
    assert attribute.is_literal
    assert attribute.raw_value == expected


def test_a_file_is_parsed_once_and_its_diagnostics_are_not_shared() -> None:
    first, first_diagnostics = hcl.parse_config(b"a = 1\n", "once.tf")
    first_diagnostics.append(error("added by a caller")[0])
    second, second_diagnostics = hcl.parse_config(b"a = 1\n", "once.tf")
    assert second is first
    assert not second_diagnostics


def test_two_generated_blocks_give_one_finding(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = (
        'resource "aws_security_group" "web" {\n'
        '  dynamic "ingress" {\n'
        "    for_each = [22, 3389]\n"
        "    content {\n"
        "      from_port   = ingress.value\n"
        "      to_port     = ingress.value\n"
        '      protocol    = "tcp"\n'
        '      cidr_blocks = ["0.0.0.0/0"]\n'
        "    }\n  }\n}\n"
    )
    found = [f for f in _scan(kb, tmp_path, {"main.tf": source}) if "open_cidr" in f.rule_name]
    assert [finding.severity for finding in found] == ["critical"]


# --- modules --------------------------------------------------------------


def test_a_called_module_is_judged_with_all_its_files(kb: KnowledgeBase, tmp_path: Path) -> None:
    """The versioning sits in another file of the module: reading one file alone reported it
    missing as soon as the module had a caller."""
    files = {
        "main.tf": 'module "storage" {\n  source = "./storage"\n}\n',
        "storage/bucket.tf": 'resource "aws_s3_bucket" "data" {\n  bucket = "acme-orders"\n}\n',
        "storage/versioning.tf": (
            'resource "aws_s3_bucket_versioning" "data" {\n'
            "  bucket = aws_s3_bucket.data.id\n"
            '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n'
        ),
    }
    assert "s3_versioning_not_enabled" not in _rules(_scan(kb, tmp_path, files))


def test_a_value_is_followed_through_two_modules(kb: KnowledgeBase, tmp_path: Path) -> None:
    files = {
        "main.tf": 'module "app" {\n  source = "./app"\n  public = true\n}\n',
        "app/main.tf": (
            'variable "public" {}\nmodule "db" {\n  source = "../db"\n  public = var.public\n}\n'
        ),
        "db/main.tf": (
            'variable "public" {\n  default = false\n}\n'
            'resource "aws_db_instance" "db" {\n  publicly_accessible = var.public\n}\n'
        ),
    }
    assert "public_data_store" in _rules(_scan(kb, tmp_path, files, reviewed=["main.tf"]))


# --- the history of the repository ----------------------------------------


def _git(repo: Path, *arguments: str) -> None:
    subprocess.run(["git", *arguments], cwd=repo, check=True, capture_output=True)


def _commit(repo: Path, files: dict[str, str | None], message: str) -> None:
    for path, content in files.items():
        if content is None:
            (repo / path).unlink()
        else:
            (repo / path).write_text(content)
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", message)


def _scan_branch(repo: Path, capsys: pytest.CaptureFixture[str]) -> str:
    main(["--repo-dir", str(repo), "--base-ref", "main", "--format", "json"])
    return capsys.readouterr().out


DATABASE = (
    'variable "engine" {}\n'
    'resource "aws_db_instance" "orders" {\n'
    "  engine         = var.engine\n"
    '  instance_class = "db.t4g.micro"\n'
    "}\n"
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q", "-b", "main")
    _commit(tmp_path, {"main.tf": DATABASE, "terraform.tfvars": 'engine = "mysql"\n'}, "base")
    _git(tmp_path, "checkout", "-qb", "change")
    return tmp_path


def test_a_replacement_caused_by_a_variable_file_is_reported(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _commit(repo, {"terraform.tfvars": 'engine = "postgres"\n'}, "switch engine")
    output = _scan_branch(repo, capsys)
    assert "force_new_change" in output
    assert "terraform.tfvars" in output


def test_a_deleted_file_reports_the_database_it_held(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _commit(repo, {"main.tf": None, "other.tf": "locals {\n  a = 1\n}\n"}, "remove")
    assert "stateful_resource_destroyed" in _scan_branch(repo, capsys)


def test_what_main_gained_since_the_branch_is_not_seen_as_removed(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The base is where the branch started, not where main is now."""
    _commit(repo, {"main.tf": DATABASE + "locals {\n  a = 1\n}\n"}, "unrelated")
    _git(repo, "checkout", "-q", "main")
    _commit(repo, {"main.tf": DATABASE + DATABASE.partition("\n")[2].replace("orders", "new")}, "m")
    _git(repo, "checkout", "-q", "change")
    assert "stateful_resource_destroyed" not in _scan_branch(repo, capsys)


# --- an argument added or removed -----------------------------------------


def _table(extra: str) -> bytes:
    return (
        'resource "aws_dynamodb_table" "t" {\n  name = "t"\n  hash_key = "id"\n' + extra + "}\n"
    ).encode()


@pytest.mark.parametrize(
    ("head", "base"), [('  range_key = "at"\n', ""), ("", '  range_key = "at"\n')]
)
def test_a_force_new_argument_added_or_removed_is_medium(
    kb: KnowledgeBase, tmp_path: Path, head: str, base: str
) -> None:
    changed = ChangedFile(path="main.tf", head_content=_table(head), base_content=_table(base))
    (tmp_path / "main.tf").write_bytes(_table(head))
    findings = run([changed], kb, default_rules(), RunOptions(repo_dir=str(tmp_path))).findings
    assert [f.severity for f in findings if f.rule_name == "force_new_change"] == ["medium"]


# --- found by scanning public repositories --------------------------------

GROUP = (
    'variable "create" {\n  type = bool\n}\n'
    'variable "create_group" {\n  type = bool\n}\n'
    'variable "rules" {\n  type = map(any)\n}\n'
    "locals {\n  create_group = var.create && var.create_group\n}\n"
    'resource "aws_security_group" "this" {\n  count = local.create_group ? 1 : 0\n}\n'
    'resource "aws_vpc_security_group_egress_rule" "this" {\n'
)


@pytest.mark.parametrize(
    "repetition",
    [
        "for_each = { for k, v in var.rules : k => v if local.create_group }",
        "count = var.create && var.create_group ? 1 : 0",
    ],
)
def test_an_index_under_the_same_condition_is_not_reported(
    kb: KnowledgeBase, tmp_path: Path, repetition: str
) -> None:
    source = GROUP + f"  {repetition}\n  security_group_id = aws_security_group.this[0].id\n}}\n"
    findings = _scan(kb, tmp_path, {"main.tf": source})
    assert "unsafe_zero_index_on_conditional" not in _rules(findings)


@pytest.mark.parametrize("repetition", ["", "count = var.create ? 1 : 0"])
def test_an_index_under_a_weaker_condition_is_reported(
    kb: KnowledgeBase, tmp_path: Path, repetition: str
) -> None:
    source = GROUP + f"  {repetition}\n  security_group_id = aws_security_group.this[0].id\n}}\n"
    findings = _scan(kb, tmp_path, {"main.tf": source})
    assert "unsafe_zero_index_on_conditional" in _rules(findings)


def test_exclusive_arguments_a_module_passes_through_do_not_conflict(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    source = (
        'variable "rules" {\n  type = map(any)\n}\n'
        'resource "aws_security_group_rule" "this" {\n'
        "  for_each                 = var.rules\n"
        "  cidr_blocks              = try(each.value.cidr_blocks, null)\n"
        "  source_security_group_id = try(each.value.source_id, null)\n"
        "}\n"
    )
    assert "conflicting_arguments" not in _rules(_scan(kb, tmp_path, {"main.tf": source}))


@pytest.mark.parametrize("extra", ["broken.tf", "main_override.tf", "broken.tf.json"])
def test_nothing_is_called_undeclared_when_a_file_cannot_be_read(
    kb: KnowledgeBase, tmp_path: Path, extra: str
) -> None:
    (tmp_path / extra).write_text("{}\n" if extra == "main_override.tf" else "variable {{{\n")
    source = 'output "a" {\n  value = var.elsewhere\n}\n'
    assert "undeclared_reference" not in _rules(_scan(kb, tmp_path, {"main.tf": source}))


def test_a_policy_file_outside_the_repository_is_not_read(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    policy = '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}'
    (tmp_path / "outside.json").write_text(policy)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "link.json").symlink_to(tmp_path / "outside.json")
    source = "".join(
        f'resource "aws_iam_policy" "p{index}" {{\n  policy = file("{path}")\n}}\n'
        for index, path in enumerate(("../outside.json", "link.json"))
    )
    assert "iam_wildcard" not in _rules(_scan(kb, repo, {"main.tf": source}))


# --- OpenTofu files -------------------------------------------------------

_PUBLIC_DATABASE = 'resource "aws_db_instance" "orders" {\n  publicly_accessible = true\n}\n'


def _git(repo: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],
        cwd=repo,
        check=True,
        capture_output=True,
    )


@pytest.mark.parametrize("mode", ["--full-repo-scan", "--staged", "--uncommitted", "refs"])
def test_tofu_files_are_scanned_in_every_mode(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], mode: str
) -> None:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "commit", "-q", "--allow-empty", "-m", "base")
    (tmp_path / "main.tofu").write_text(_PUBLIC_DATABASE)
    (tmp_path / "generated.tofu.json").write_text(
        '{"resource": {"aws_sqs_queue": {"jobs": {"nam": "jobs"}}}}\n'
    )
    _git(tmp_path, "add", "-A")
    options = [mode]
    if mode == "refs":
        _git(tmp_path, "commit", "-q", "-m", "head")
        options = ["--base-ref", "HEAD~1", "--head-ref", "HEAD"]
    main(["--repo-dir", str(tmp_path), "--format", "json", *options])
    output = capsys.readouterr().out
    assert "public_data_store" in output
    assert "generated.tofu.json" in output
    assert "unknown_attribute" in output


def test_a_tofu_file_replaces_the_tf_file_of_the_same_name(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    declarations = 'variable "size" {}\nlocals {\n  a = var.size\n}\n'
    files = {"main.tf": declarations, "main.tofu": declarations}
    found = _rules(_scan(kb, tmp_path, files))
    assert not found & {"duplicate_declaration", "duplicate_block_declaration"}


def test_a_tofu_file_shares_the_values_of_its_directory(kb: KnowledgeBase, tmp_path: Path) -> None:
    files = {
        "variables.tofu": 'variable "public" {\n  default = true\n}\n',
        "main.tf": _PUBLIC_DATABASE.replace("true", "var.public"),
    }
    found = _rules(_scan(kb, tmp_path, files))
    assert "public_data_store" in found
    assert "undeclared_reference" not in found


def test_renaming_a_file_to_tofu_destroys_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _git(tmp_path, "init", "-q")
    (tmp_path / "main.tf").write_text(_PUBLIC_DATABASE)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    _git(tmp_path, "mv", "main.tf", "main.tofu")
    main(["--repo-dir", str(tmp_path), "--format", "json", "--staged"])
    output = capsys.readouterr().out
    assert "public_data_store" in output
    assert "stateful_resource_destroyed" not in output


# --- nonsensitive ---------------------------------------------------------


@pytest.mark.parametrize(
    ("expression", "reported"),
    [
        ('nonsensitive(var.client_secret) == "" ? 1 : 0', False),
        ("null != nonsensitive(var.client_secret) ? 1 : 0", False),
        ('nonsensitive(var.client_secret != "") ? 1 : 0', False),
        ("nonsensitive(data.aws_ssm_parameter.image.value)", False),
        ("nonsensitive(data.aws_ssm_parameter.image_by_system.value)", False),
        ("nonsensitive(data.aws_ssm_parameter.token.value)", True),
        ("nonsensitive(data.aws_ssm_parameter.mixed.value)", True),
        ('nonsensitive(var.client_secret) == "" ? "" : nonsensitive(var.client_secret)', True),
    ],
)
def test_nonsensitive_is_reported_when_it_shows_a_secret(
    kb: KnowledgeBase, tmp_path: Path, expression: str, reported: bool
) -> None:
    source = f"""
variable "client_secret" {{ sensitive = true }}
variable "system" {{ default = "a" }}
locals {{
  images = {{
    a = "/aws/service/ami-amazon-linux-latest/a"
    b = "/aws/service/ami-amazon-linux-latest/b"
  }}
  mixed = {{ a = "/aws/service/a", b = "/app/token" }}
}}
data "aws_ssm_parameter" "image" {{ name = "/aws/service/ami-amazon-linux-latest/a" }}
data "aws_ssm_parameter" "image_by_system" {{ name = local.images[var.system] }}
data "aws_ssm_parameter" "mixed" {{ name = local.mixed[var.system] }}
data "aws_ssm_parameter" "token" {{ name = "/app/token" }}
output "result" {{ value = {expression} }}
"""
    found = _rules(_scan(kb, tmp_path, {"main.tf": source}))
    assert ("nonsensitive_on_secret" in found) is reported


# --- policies kept in a local ---------------------------------------------


def test_a_policy_in_a_local_of_another_file_is_read(kb: KnowledgeBase, tmp_path: Path) -> None:
    files = {
        "locals.tf": """locals {
  # The bucket's ARN is unknown before the plan, so this is judged as text.
  document = {
    Statement = [
      { Effect = "Allow", Action = "s3:GetObject", Resource = aws_s3_bucket.data.arn },
      { Effect = "Allow", Action = "*", Resource = "*" },
    ]
  }
  heredoc = <<-EOT
    {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
  EOT
}
""",
        "main.tf": """resource "aws_iam_policy" "object" {
  policy = jsonencode(local.document)
}

resource "aws_iam_policy" "text" {
  policy = local.heredoc
}
""",
    }
    findings = [f for f in _scan(kb, tmp_path, files) if f.rule_name == "iam_wildcard"]
    assert {(finding.resource, finding.line) for finding in findings} == {
        ("aws_iam_policy.object", 2),
        ("aws_iam_policy.text", 6),
    }
    assert all("through a local" in finding.message for finding in findings)


def test_every_policy_rule_reads_a_policy_in_a_local(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = """locals {
  trust = {
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::493827165034:oidc-provider/token.actions.githubusercontent.com" }
    }]
  }
  storage = { Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }] }
}

resource "aws_iam_role" "deploy" {
  name               = "deploy"
  assume_role_policy = jsonencode(local.trust)
}

resource "aws_iam_policy" "storage" {
  policy = jsonencode(local.storage)
}
"""
    rules = _rules(_scan(kb, tmp_path, {"main.tf": source}))
    assert {"iam_oidc_missing_condition", "iam_service_wildcard"} <= rules


def test_locals_that_name_each_other_end(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = """locals {
  first  = [local.second, local.second]
  second = [local.first, local.first]
}

resource "aws_iam_policy" "loop" {
  policy = jsonencode({ Statement = local.first })
}
"""
    assert "iam_wildcard" not in _rules(_scan(kb, tmp_path, {"main.tf": source}))


# --- access open to strangers ---------------------------------------------

GITHUB_SUBJECT = "token.actions.githubusercontent.com:sub"
GITHUB_AUDIENCE = "token.actions.githubusercontent.com:aud"


@pytest.mark.parametrize(
    ("condition", "reported"),
    [
        (f'StringLike = {{ "{GITHUB_SUBJECT}" = "repo:*" }}', True),
        (f'StringLike = {{ "{GITHUB_SUBJECT}" = ["repo:acme/app:*", "*"] }}', True),
        (f'StringLike = {{ "{GITHUB_SUBJECT}" = "repo:acme*/app:*" }}', True),
        (f'StringEquals = {{ "{GITHUB_AUDIENCE}" = "sts.amazonaws.com" }}', True),
        (f'StringLike = {{ "{GITHUB_SUBJECT}" = "repo:acme/*" }}', False),
        # StringEquals takes the star literally, so this admits nobody.
        (f'StringEquals = {{ "{GITHUB_SUBJECT}" = "repo:*" }}', False),
        (f'StringLike = {{ "{GITHUB_SUBJECT}" = var.subject }}', False),
        ('StringLike = { "${var.issuer}:sub" = "repo:acme/*" }', False),
        ('StringEquals = { "gitlab.com:aud" = "https://gitlab.com" }', False),
    ],
)
def test_a_github_trust_open_to_any_repository(
    kb: KnowledgeBase, tmp_path: Path, condition: str, reported: bool
) -> None:
    statement = f"""{{
    Effect    = "Allow"
    Action    = "sts:AssumeRoleWithWebIdentity"
    Principal = {{ Federated = "arn:aws:iam::493827165034:oidc-provider/x" }}
    Condition = {{ {condition} }}
  }}"""
    variables = 'variable "subject" {}\nvariable "issuer" {}\n'
    in_place = f"""{variables}resource "aws_iam_role" "deploy" {{
  assume_role_policy = jsonencode({{ Statement = [{statement}] }})
}}
"""
    in_a_local = f"""{variables}locals {{
  trust = {{ Statement = [{statement}] }}
}}
resource "aws_iam_role" "deploy" {{
  assume_role_policy = jsonencode(local.trust)
}}
"""
    for source in (in_place, in_a_local):
        rules = _rules(_scan(kb, tmp_path, {"main.tf": source}))
        assert ("iam_oidc_any_repository" in rules) is reported


def test_a_github_trust_written_as_json_is_read(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = """resource "aws_iam_role" "deploy" {
  assume_role_policy = <<-EOT
    {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
      "Principal": {"Federated": "arn:aws:iam::493827165034:oidc-provider/x"},
      "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:*"}}}]}
  EOT
}
"""
    assert "iam_oidc_any_repository" in _rules(_scan(kb, tmp_path, {"main.tf": source}))


@pytest.mark.parametrize(
    ("scope", "reported"),
    [
        ('"/subscriptions/${data.azurerm_client_config.current.subscription_id}"', True),
        ("local.subscription", True),
        ('"/providers/Microsoft.Management/managementGroups/platform"', True),
        ('"/subscriptions/${var.subscription}/resourceGroups/app"', False),
        ("var.scope", False),
    ],
)
def test_an_azure_owner_of_a_whole_subscription(
    kb: KnowledgeBase, tmp_path: Path, scope: str, reported: bool
) -> None:
    source = f"""locals {{
  subscription = data.azurerm_subscription.current.id
}}
resource "azurerm_role_assignment" "owner" {{
  scope                = {scope}
  role_definition_name = "Owner"
  principal_id         = "x"
}}
"""
    rules = _rules(_scan(kb, tmp_path, {"main.tf": source}))
    assert ("azure_owner_role_granted" in rules) is reported


# --- secrets no resource reads --------------------------------------------


def test_a_recognized_secret_is_found_wherever_it_is_kept(
    kb: KnowledgeBase, tmp_path: Path
) -> None:
    source = """locals {
  services = {
    orders = ["postgres://app:Winter-Harbor-2291@${var.host}/orders"]
  }
  template = "postgres://app:${var.word}@db.internal/orders"
  local_db = "postgres://app:Winter-Harbor-2291@localhost/orders"
  document = "postgres://app:changeme@db.internal/orders"
}

variable "queue" {
  default = "amqps://app:Winter-Harbor-2291@mq.internal:5671"
}
"""
    findings = _scan(kb, tmp_path, {"main.tf": source})
    urls = [f.resource for f in findings if f.rule_name == "credential_value_connection_url"]
    assert sorted(urls) == ["local.services", "variable.queue"]


def test_a_secret_in_a_local_is_reported_once(kb: KnowledgeBase, tmp_path: Path) -> None:
    source = """locals {
  url = "postgres://app:Winter-Harbor-2291@db.internal/orders"
}

resource "aws_lambda_function" "orders" {
  environment {
    variables = { DATABASE = local.url }
  }
}
"""
    findings = _scan(kb, tmp_path, {"main.tf": source})
    assert [f.rule_name for f in findings].count("credential_value_connection_url") == 1


@pytest.mark.parametrize(
    ("name", "reported"),
    [
        ('"/${var.environment}/db/password"', True),
        ('"/prod/db/ApiKey"', True),
        ('"/prod/db/password_length"', False),
        ("var.name", False),
    ],
)
def test_a_parameter_is_a_secret_by_its_name(
    kb: KnowledgeBase, tmp_path: Path, name: str, reported: bool
) -> None:
    source = f"""resource "aws_ssm_parameter" "stored" {{
  name  = {name}
  type  = "String"
  value = var.stored
}}
"""
    rules = _rules(_scan(kb, tmp_path, {"main.tf": source}))
    assert ("ssm_parameter_exposes_secret" in rules) is reported


@pytest.mark.parametrize(
    ("reference", "exists"),
    [
        ("aws_instance.web[0].public_ip", True),
        ("aws_instance.web[*].public_ip", True),
        ("aws_instance.web[count.index].root_block_device[0].volume_id", True),
        ("aws_instance.web[0].publik_ip", False),
        ("aws_instance.web[*].publik_ip", False),
        ('aws_instance.web["a"].publik_ip', False),
    ],
)
def test_an_attribute_read_through_an_index_is_checked(
    kb: KnowledgeBase, tmp_path: Path, reference: str, exists: bool
) -> None:
    source = (
        'resource "aws_instance" "web" {\n  count = 2\n  ami   = "ami-1"\n}\n'
        f'output "x" {{\n  value = {reference}\n}}\n'
    )
    found = _rules(_scan(kb, tmp_path, {"main.tf": source}))
    assert ("undeclared_reference" not in found) == exists
