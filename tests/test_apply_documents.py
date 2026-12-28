"""JSON documents AWS refuses, and those that look alike and are right."""

from __future__ import annotations

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


ARGUMENTS = {
    "aws_cloudwatch_event_rule": "event_pattern",
    "aws_ecs_task_definition": "container_definitions",
    "aws_iam_role": "assume_role_policy",
    "aws_sfn_state_machine": "definition",
    "aws_sqs_queue": "redrive_policy",
}


def reported(type_: str, document: str, kb: KnowledgeBase, beside: str = "") -> list[str]:
    argument = ARGUMENTS.get(type_, "policy")
    source = (
        f'variable "given" {{}}\nresource "{type_}" "a" {{\n{beside}\n{argument} = {document}\n}}\n'
    )
    findings = run([ChangedFile(path="main.tf", head_content=source.encode())], kb, default_rules())
    return [found.message for found in findings.findings if found.rule_name == "refused_at_apply"]


TASK = "aws_ecs_task_definition"
WEB = 'name = "web", image = "nginx", memory = 128'
STATEMENT = 'Effect = "Allow", Action = "s3:GetObject", Resource = "*"'


def policy(statement: str) -> str:
    return f'jsonencode({{ Version = "2012-10-17", Statement = [{{ {statement} }}] }})'


def images(*rules: str) -> str:
    return "jsonencode({ rules = [" + ", ".join(f"{{ {rule} }}" for rule in rules) + "] })"


@pytest.mark.parametrize(
    ("type_", "document", "expected"),
    [
        (TASK, f"jsonencode({{ {WEB} }})", "is a list of containers"),
        (TASK, 'jsonencode([{ image = "nginx", memory = 128 }])', "has no name"),
        (TASK, 'jsonencode([{ name = "web", image = "nginx" }])', "how much memory"),
        (TASK, 'jsonencode([{ name = "web", image = "nginx", memory = "128" }])', "a number"),
        (TASK, f"jsonencode([{{ {WEB}, essential = false }}])", "one essential container"),
        (TASK, f"jsonencode([{{ {WEB} }}, {{ {WEB} }}])", "two containers are named"),
        (
            TASK,
            f'jsonencode([{{ {WEB}, environment = [{{ name = "PORT", value = 80 }}] }}])',
            'write "80"',
        ),
        (
            TASK,
            f'jsonencode([{{ {WEB}, environment = [{{ key = "PORT", value = "80" }}] }}])',
            "each have a name and a value",
        ),
        (
            TASK,
            f'jsonencode([{{ {WEB}, mountPoints = [{{ sourceVolume = "data" }}] }}])',
            'no volume named "data"',
        ),
        (
            TASK,
            f'jsonencode([{{ {WEB}, dependsOn = [{{ containerName = "db" }}] }}])',
            'no container of the task is named "db"',
        ),
        ("aws_iam_policy", policy('Effect = "allow", Action = "s3:*", Resource = "*"'), "Allow or"),
        ("aws_iam_policy", policy('Effect = "Allow", Actions = "s3:*", Resource = "*"'), "Actions"),
        ("aws_iam_policy", policy('Effect = "Allow", Action = "s3:*"'), "has no Resource"),
        ("aws_iam_policy", policy('Effect = "Allow", Action = "Get", Resource = "*"'), "service"),
        ("aws_iam_policy", policy(f'Sid = "my sid", {STATEMENT}'), "letters and digits"),
        (
            "aws_iam_role",
            policy('Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2" }'),
            "ec2.amazonaws.com",
        ),
        (
            "aws_sfn_state_machine",
            'jsonencode({ StartAt = "A", States = { B = { Type = "Succeed" } } })',
            "which is no state",
        ),
        (
            "aws_sfn_state_machine",
            'jsonencode({ StartAt = "A", States = { A = { Type = "Pass" } } })',
            "neither Next nor End",
        ),
        (
            "aws_ecr_lifecycle_policy",
            images('rulePriority = 1, selection = { tagStatus = "tagged" }'),
            "tagPrefixList",
        ),
        (
            "aws_ecr_lifecycle_policy",
            images(
                'rulePriority = 1, selection = { tagStatus = "any" }',
                'rulePriority = 2, selection = { tagStatus = "untagged" }',
            ),
            "the largest rulePriority",
        ),
        ("aws_sqs_queue", "jsonencode({ deadLetterTargetArn = var.given })", "no maxReceiveCount"),
        ("aws_cloudwatch_event_rule", 'jsonencode({ source = "aws.s3" })', "a list of accepted"),
    ],
)
def test_refused(type_: str, document: str, expected: str, kb: KnowledgeBase) -> None:
    messages = reported(type_, document, kb)
    assert any(expected in message for message in messages), messages


@pytest.mark.parametrize(
    ("type_", "document"),
    [
        (TASK, f"jsonencode([{{ {WEB} }}])"),
        # ECS does not look at the case of the first letter.
        (TASK, f'jsonencode([{{ {WEB}, environment = [{{ Name = "A", Value = var.given }}] }}])'),
        # What a template is given is not what it writes.
        (TASK, 'templatefile("task.json", { IMAGE = "nginx" })'),
        (TASK, 'jsonencode([merge(var.given, { image = "nginx" })])'),
        ("aws_iam_policy", policy(STATEMENT)),
        ("aws_iam_policy", policy('effect = "Allow", action = "s3:*", resource = "*"')),
        (
            "aws_sfn_state_machine",
            'jsonencode({ StartAt = "A", States = { A = { Type = "Pass", End = true } } })',
        ),
        ("aws_cloudwatch_event_rule", 'jsonencode({ source = ["aws.s3"], detail = {} })'),
        ("aws_sqs_queue", "jsonencode({ deadLetterTargetArn = var.given, maxReceiveCount = 3 })"),
    ],
)
def test_accepted(type_: str, document: str, kb: KnowledgeBase) -> None:
    assert reported(type_, document, kb) == []


def test_ports_of_a_task_with_its_own_address(kb: KnowledgeBase) -> None:
    def ports(outside: int) -> list[str]:
        mapping = f"portMappings = [{{ containerPort = 80, hostPort = {outside} }}]"
        document = f"jsonencode([{{ {WEB}, {mapping} }}])"
        return reported(TASK, document, kb, beside='network_mode = "awsvpc"')

    assert "hostPort is containerPort" in ports(8080)[0]
    assert ports(80) == []


def test_a_volume_that_exists(kb: KnowledgeBase) -> None:
    document = f'jsonencode([{{ {WEB}, mountPoints = [{{ sourceVolume = "data" }}] }}])'
    assert reported(TASK, document, kb, beside='volume {\nname = "data"\n}') == []
