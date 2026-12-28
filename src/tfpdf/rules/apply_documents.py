"""JSON documents AWS refuses: containers of a task, policies, state machines, lifecycles.

They are read where they are written, in `jsonencode(...)` or in a JSON text. A key is said to be
missing only when every key of its object is known.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import replace

from ..hcl import Expression
from ..hcl.ast import FunctionCallExpr, LiteralValueExpr, ObjectConsExpr, TemplateExpr
from ..parser import NestedBlock, Resource
from .apply_checks import Check, Holder, Problem, has, line_of, number
from .missing_protection import value, values


def _objects(holder: Holder, name: str) -> list[NestedBlock]:
    attribute = holder.attributes.get(name)
    return attribute.objects if attribute is not None else []


def encoded_documents(resource: Resource, argument: str) -> list[NestedBlock]:
    """The objects of a JSON document written here, not those `templatefile` is given."""
    attribute = resource.attributes.get(argument)
    if attribute is None:
        return []
    is_encoded = _encoded(resource, argument) is not None
    return attribute.objects if is_encoded or attribute.is_literal else []


def _with_lowercase_keys(document: NestedBlock) -> NestedBlock:
    """ECS reads `Name` as `name`."""
    return replace(
        document,
        attributes={
            key[:1].lower() + key[1:]: replace(
                attribute, objects=[_with_lowercase_keys(held) for held in attribute.objects]
            )
            for key, attribute in document.attributes.items()
        },
    )


def _lacks(document: NestedBlock, *names: str) -> bool:
    """Whether none of these keys is in the object, and nothing in it is unknown."""
    return not document.partial and not any(name in document.attributes for name in names)


def _encoded(holder: Holder, name: str) -> Expression | None:
    """What `jsonencode` is given."""
    attribute = holder.attributes.get(name)
    expression = attribute.expression if attribute is not None else None
    if isinstance(expression, FunctionCallExpr) and expression.name == "jsonencode":
        return expression.args[0] if expression.args else None
    return None


def _is_text(holder: Holder, name: str) -> bool:
    """Whether the value is written between quotes, without a reference."""
    attribute = holder.attributes.get(name)
    expression = attribute.expression if attribute is not None else None
    if isinstance(expression, TemplateExpr):
        return expression.is_string_literal()
    return isinstance(expression, LiteralValueExpr) and isinstance(expression.value_.raw, str)


def _is_a_number_or_a_boolean(holder: Holder, name: str) -> bool:
    attribute = holder.attributes.get(name)
    expression = attribute.expression if attribute is not None else None
    if not isinstance(expression, LiteralValueExpr):
        return False
    return expression.value_.raw is not None and not isinstance(expression.value_.raw, str)


# --- containers of an ECS task --------------------------------------------

_CONTAINER_NUMBERS = ("cpu", "memory", "memoryReservation", "startTimeout", "stopTimeout")


def _task_definition(task: Resource) -> Iterator[Problem]:
    containers = [
        _with_lowercase_keys(container)
        for container in encoded_documents(task, "container_definitions")
    ]
    if isinstance(_encoded(task, "container_definitions"), ObjectConsExpr):
        yield (
            line_of(task, "container_definitions"),
            "container_definitions is a list of containers: write jsonencode([{ ... }])",
        )
        return
    for container in containers:
        yield from _container(task, container)
        yield from _mounts(task, container)
    if any(container.partial for container in containers):
        return
    names = [value(container, "name") for container in containers]
    for position, name in enumerate(names):
        if name and name in names[:position]:
            yield containers[position].range.start.line, f'two containers are named "{name}"'
    if containers and all(value(container, "essential") == "false" for container in containers):
        yield containers[0].range.start.line, "a task needs at least one essential container"
    for container in containers:
        for dependency in _objects(container, "dependsOn"):
            wanted = value(dependency, "containerName")
            if wanted and all(names) and wanted not in names:
                yield (
                    line_of(dependency, "containerName"),
                    f'no container of the task is named "{wanted}"',
                )


def _needs_execution_role(task: Resource, container: NestedBlock) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html"""
    if _objects(container, "secrets"):
        yield line_of(container, "secrets"), "reading secrets needs an execution_role_arn"
    is_fargate = "FARGATE" in values(task.attributes.get("requires_compatibilities"))
    for logs in _objects(container, "logConfiguration"):
        if is_fargate and value(logs, "logDriver") == "awslogs":
            yield (
                line_of(container, "logConfiguration"),
                "on Fargate, awslogs needs an execution_role_arn",
            )


def _container(task: Resource, container: NestedBlock) -> Iterator[Problem]:
    line = container.range.start.line
    for name in ("name", "image"):
        if _lacks(container, name):
            yield line, f"a container has no {name}"
    if _lacks(container, "memory", "memoryReservation") and "memory" not in task.attributes:
        yield line, "neither the container nor the task says how much memory it has"
    if "execution_role_arn" not in task.attributes:
        yield from _needs_execution_role(task, container)
    for name in _CONTAINER_NUMBERS:
        if _is_text(container, name):
            yield line_of(container, name), f"{name} is a number: remove the quotes"
    if _is_text(container, "essential"):
        yield line_of(container, "essential"), "essential is true or false: remove the quotes"
    for mapping in _objects(container, "portMappings"):
        for name in ("containerPort", "hostPort"):
            if _is_text(mapping, name):
                yield line_of(mapping, name), f"{name} is a number: remove the quotes"
        inside, outside = number(mapping, "containerPort"), number(mapping, "hostPort")
        if value(task, "network_mode") == "awsvpc" and inside and outside and inside != outside:
            yield (
                line_of(mapping, "hostPort"),
                f'with network_mode = "awsvpc", hostPort is containerPort, {inside}',
            )
    for name in ("environment", "secrets"):
        for entry in _objects(container, name):
            wanted = "value" if name == "environment" else "valueFrom"
            if _lacks(entry, "name") or _lacks(entry, wanted):
                yield (
                    entry.range.start.line,
                    f"{name} is a list of objects that each have a name and a {wanted}",
                )
            elif name == "environment" and _is_a_number_or_a_boolean(entry, "value"):
                yield (
                    line_of(entry, "value"),
                    f'the value of a variable is a text: write "{value(entry, "value")}"',
                )
    for logs in _objects(container, "logConfiguration"):
        if value(logs, "logDriver") != "awslogs":
            continue
        for options in _objects(logs, "options"):
            for name in ("awslogs-group", "awslogs-region"):
                if _lacks(options, name):
                    yield options.range.start.line, f"the awslogs driver needs {name}"


def _mounts(task: Resource, container: NestedBlock) -> Iterator[Problem]:
    volumes = [block for block in task.blocks if block.type == "volume"]
    names = [value(volume, "name") for volume in volumes]
    is_every_volume_known = all(names) and (volumes or not has(task, "volume"))
    for mount in _objects(container, "mountPoints") if is_every_volume_known else ():
        wanted = value(mount, "sourceVolume")
        if wanted and wanted not in names:
            yield line_of(mount, "sourceVolume"), f'the task has no volume named "{wanted}"'


# --- policies -------------------------------------------------------------

_STATEMENT_KEYS = frozenset(
    {
        *("sid", "effect", "principal", "notprincipal", "action", "notaction"),
        *("resource", "notresource", "condition"),
    }
)
_PRINCIPALS = ("AWS", "Service", "Federated", "CanonicalUser")
#: Policies given to someone, which say what they apply to.
_IDENTITY_POLICIES = (
    *("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"),
    "aws_iam_group_policy",
)


def _named(statement: NestedBlock, name: str) -> str:
    """The key as it is written: AWS does not look at the case."""
    return next((key for key in statement.attributes if key.lower() == name), "")


def _policy(resource: Resource) -> Iterator[Problem]:
    argument = "assume_role_policy" if resource.type == "aws_iam_role" else "policy"
    for policy in encoded_documents(resource, argument):
        for statement in _objects(policy, "Statement"):
            yield from _statement(resource, statement)


def _statement(resource: Resource, statement: NestedBlock) -> Iterator[Problem]:
    line = statement.range.start.line
    for key in statement.attributes:
        if key.lower() not in _STATEMENT_KEYS:
            yield line_of(statement, key), f'"{key}" is not an element of a policy statement'
    effect = value(statement, _named(statement, "effect"))
    if effect and effect not in ("Allow", "Deny"):
        yield (
            line_of(statement, _named(statement, "effect")),
            f'Effect is Allow or Deny, not "{effect}"',
        )
    if statement.partial:
        return
    if not _named(statement, "effect"):
        yield line, "a statement has no Effect"
    if not _named(statement, "action") and not _named(statement, "notaction"):
        yield line, "a statement has no Action"
    is_about_resources = resource.type in (*_IDENTITY_POLICIES, "aws_s3_bucket_policy")
    names_a_resource = _named(statement, "resource") or _named(statement, "notresource")
    if is_about_resources and not names_a_resource:
        yield line, "a statement has no Resource"
    for name in ("action", "notaction"):
        attribute = statement.attributes.get(_named(statement, name))
        for action in values(attribute):
            if attribute is not None and action and ":" not in action and action != "*":
                yield (
                    attribute.range.start.line,
                    f'the action "{action}" does not name its service, as in s3:GetObject',
                )
    sid = value(statement, _named(statement, "sid"))
    is_of_iam = resource.type.startswith("aws_iam_")
    if is_of_iam and sid and not re.fullmatch(r"[A-Za-z0-9]*", sid):
        yield (
            line_of(statement, _named(statement, "sid")),
            f'the Sid "{sid}" holds something else than letters and digits',
        )
    for principal in _objects(statement, _named(statement, "principal")):
        for kind in principal.attributes:
            if kind not in _PRINCIPALS:
                yield (
                    line_of(principal, kind),
                    f'"{kind}" is not a kind of principal: use {", ".join(_PRINCIPALS)}',
                )
        for service in values(principal.attributes.get("Service")):
            if service and "." not in service and service != "*":
                yield (
                    line_of(principal, "Service"),
                    f'"{service}" is not a service: write "{service}.amazonaws.com"',
                )


# --- state machines -------------------------------------------------------

_STATE_TYPES = ("Pass", "Task", "Choice", "Wait", "Succeed", "Fail", "Parallel", "Map")


def _state_machine(machine: Resource) -> Iterator[Problem]:
    """https://states-language.net/spec.html"""
    for definition in encoded_documents(machine, "definition"):
        for states in _objects(definition, "States"):
            if states.partial:
                continue
            first = value(definition, "StartAt")
            if first and first not in states.attributes:
                yield line_of(definition, "StartAt"), f'StartAt names "{first}", which is no state'
            for name in states.attributes:
                for state in _objects(states, name):
                    yield from _state(name, state, states)


def _state(name: str, state: NestedBlock, states: NestedBlock) -> Iterator[Problem]:
    type_ = value(state, "Type")
    if type_ and type_ not in _STATE_TYPES:
        yield line_of(state, "Type"), f'"{type_}" is not a type of state: {", ".join(_STATE_TYPES)}'
        return
    ends = type_ in ("Choice", "Succeed", "Fail")
    if type_ and not ends and _lacks(state, "Next", "End"):
        yield state.range.start.line, f'the state "{name}" has neither Next nor End'
    steps = [(state, "Next"), (state, "Default")]
    steps += [(rule, "Next") for key in ("Choices", "Catch") for rule in _objects(state, key)]
    for holder, key in steps:
        wanted = value(holder, key)
        if wanted and wanted not in states.attributes:
            yield line_of(holder, key), f'"{name}" goes to "{wanted}", which is no state'


# --- images, queues and events --------------------------------------------


def _image_lifecycle(policy: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AmazonECR/latest/userguide/lifecycle_policy_parameters.html"""
    for document in encoded_documents(policy, "policy"):
        rules = _objects(document, "rules")
        priorities = [number(rule, "rulePriority") for rule in rules]
        for rule, priority in zip(rules, priorities, strict=True):
            if priority is not None and priorities.count(priority) > 1:
                yield line_of(rule, "rulePriority"), f"two rules have the priority {priority}"
            for selection in _objects(rule, "selection"):
                status = value(selection, "tagStatus")
                if status == "tagged" and _lacks(selection, "tagPrefixList", "tagPatternList"):
                    yield (
                        line_of(selection, "tagStatus"),
                        'tagStatus = "tagged" needs tagPrefixList or tagPatternList',
                    )
                if value(selection, "countType") == "sinceImagePushed" and (
                    _lacks(selection, "countUnit")
                ):
                    yield (
                        line_of(selection, "countType"),
                        'sinceImagePushed needs countUnit = "days"',
                    )
                comes_last = priority is None or priority >= max(p or 0 for p in priorities)
                if status == "any" and not comes_last:
                    yield (
                        line_of(selection, "tagStatus"),
                        'the rule for "any" image has the largest rulePriority',
                    )


def _redrive(queue: Resource) -> Iterator[Problem]:
    for policy in encoded_documents(queue, "redrive_policy"):
        for name in ("deadLetterTargetArn", "maxReceiveCount"):
            if _lacks(policy, name):
                yield policy.range.start.line, f"the redrive policy has no {name}"
        count = number(policy, "maxReceiveCount")
        if count is not None and not 1 <= count <= 1000:
            yield line_of(policy, "maxReceiveCount"), f"maxReceiveCount is 1 to 1000, not {count}"


def _event_pattern(rule: Resource) -> Iterator[Problem]:
    for pattern in encoded_documents(rule, "event_pattern"):
        for name in pattern.attributes:
            if _is_text(pattern, name) or _is_a_number_or_a_boolean(pattern, name):
                yield (
                    line_of(pattern, name),
                    f'"{name}" is a list of accepted values: write ["{value(pattern, name)}"]',
                )


#: The JSON document each type holds.
DOCUMENT_CHECKS: dict[str, Check] = {
    "aws_cloudwatch_event_rule": _event_pattern,
    "aws_ecr_lifecycle_policy": _image_lifecycle,
    "aws_ecs_task_definition": _task_definition,
    "aws_iam_role": _policy,
    "aws_s3_bucket_policy": _policy,
    "aws_sfn_state_machine": _state_machine,
    "aws_sqs_queue": _redrive,
    **dict.fromkeys(_IDENTITY_POLICIES, _policy),
}
