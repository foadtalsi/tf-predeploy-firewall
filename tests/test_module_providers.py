"""Calls of a module of the repository, judged on its providers. Every case was given to Terraform."""

from __future__ import annotations

from pathlib import Path

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import RunOptions, default_rules, run
from tfpdf.schema import load as load_schema

ANNOUNCED = (
    'terraform {\n  required_providers {\n    random = {\n      source = "hashicorp/random"\n'
    "      configuration_aliases = [random.x]\n    }\n  }\n}\n"
)
PET = 'resource "random_pet" "a" {\n}\n'
PET_OF_X = 'resource "random_pet" "a" {\n  provider = random.x\n}\n'
CONFIGURED = 'provider "aws" {\n  region = "eu-west-3"\n}\n'
EMPTY = 'provider "random" {\n}\n'
EMPTY_X = 'provider "random" {\n  alias = "x"\n}\n'
CALLS_ANOTHER = 'module "inner" {\n  source = "./inner"\n}\n'


@pytest.mark.parametrize(
    ("call", "module", "inner", "expected"),
    [
        ("count = 1", CONFIGURED, "", "has count, and aws is configured inside the module"),
        ('for_each = toset(["a"])', CONFIGURED, "", "has for_each"),
        ("depends_on = [random_pet.r]", CONFIGURED, "", "has depends_on"),
        ("count = 1", CALLS_ANOTHER, CONFIGURED, "has count"),
        ("providers = { aws = aws }", CONFIGURED, "", "passes the provider aws"),
        ("", ANNOUNCED + PET_OF_X, "", "does not pass the provider random.x"),
        ("providers = { random = random }", ANNOUNCED + PET_OF_X, "", "does not pass"),
        ("", PET_OF_X, "", "does not pass the provider random.x"),
        # Terraform accepts these.
        ("count = 1", PET, "", ""),
        ("count = 1", PET + EMPTY, "", ""),
        ("count = 1", PET_OF_X + EMPTY_X, "", ""),
        ("", CONFIGURED, "", ""),
        ("providers = { random = random }", PET + EMPTY, "", ""),
        ("providers = { random.x = random }", ANNOUNCED + PET_OF_X, "", ""),
        ("providers = { random.x = random }", PET_OF_X, "", ""),
        ("", PET_OF_X + EMPTY_X, "", ""),
    ],
)
def test_the_providers_of_a_module_call(
    tmp_path: Path, call: str, module: str, inner: str, expected: str
) -> None:
    (tmp_path / "called" / "inner").mkdir(parents=True)
    (tmp_path / "called" / "main.tf").write_text(module)
    if inner:
        (tmp_path / "called" / "inner" / "main.tf").write_text(inner)
    source = (
        'resource "random_pet" "r" {\n}\n' + f'module "a" {{\n  source = "./called"\n  {call}\n}}\n'
    )
    (tmp_path / "main.tf").write_text(source)

    findings = run(
        [ChangedFile(path="main.tf", head_content=source.encode())],
        load_schema(),
        default_rules(),
        RunOptions(repo_dir=str(tmp_path)),
    ).findings

    messages = [f.message for f in findings if f.rule_name == "module_provider_refused"]
    assert len(messages) == (1 if expected else 0), messages
    assert all(expected in message for message in messages)
