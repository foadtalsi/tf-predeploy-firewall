"""IAM actions that do not exist.

IAM accepts them without a word: the policy is created, and the program is refused at run time. S3
refuses the policy instead. They are often the name of the API call, when the permission has another one.
"""

from __future__ import annotations

import difflib
import re

from ..parser import Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .iam_actions import LIST_DATE, actions_by_service
from .iam_reach import policy_statements_of
from .missing_protection import as_list, finding

_ACTION_RE = re.compile(r"([A-Za-z0-9-]+):([\w*?]+)")
_POLICY_ARGUMENTS = ("policy", "inline_policy", "assume_role_policy", "access_policies")

#: Not in the list, and copied from policies AWS itself writes. They do no harm.
_WRITTEN_BY_AWS = frozenset({"logs:putlogeventsbatch", "sns:receive"})

#: API calls allowed by an action of another name.
_PERMISSION_OF_API_CALL = {
    "bedrock:converse": "bedrock:InvokeModel",
    "bedrock:conversestream": "bedrock:InvokeModelWithResponseStream",
    "dynamodb:transactgetitems": "dynamodb:GetItem",
    "dynamodb:transactwriteitems": "the actions it is made of, such as dynamodb:PutItem and "
    "dynamodb:ConditionCheckItem",
    "lambda:invoke": "lambda:InvokeFunction",
    "s3:completemultipartupload": "s3:PutObject",
    "s3:copyobject": "s3:GetObject and s3:PutObject",
    "s3:createmultipartupload": "s3:PutObject",
    "s3:createsession": "s3express:CreateSession",
    "s3:deleteobjects": "s3:DeleteObject",
    "s3:getbucketencryption": "s3:GetEncryptionConfiguration",
    "s3:headbucket": "s3:ListBucket",
    "s3:headobject": "s3:GetObject",
    "s3:listobjects": "s3:ListBucket",
    "s3:listobjectsv2": "s3:ListBucket",
    "s3:putbucketencryption": "s3:PutEncryptionConfiguration",
    "s3:readobject": "s3:GetObject",
    "s3:uploadpart": "s3:PutObject",
    "s3:writeobject": "s3:PutObject",
    "sqs:deletemessagebatch": "sqs:DeleteMessage",
    "sqs:sendmessagebatch": "sqs:SendMessage",
}


class IamUnknownActionRule:
    """A policy that allows or denies an action AWS does not have."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for resource in file_input.head_resources:
            if not resource.type.startswith("aws_"):
                continue
            unknown: dict[str, int] = {}
            for line, action in _written_actions(graph, file_input, resource):
                if not _exists(action):
                    unknown.setdefault(action, line)
            if not unknown:
                continue
            consequence = (
                "S3 refuses a bucket policy with an unknown action"
                if resource.type == "aws_s3_bucket_policy"
                else "they grant nothing, so a program that counts on them is refused when it runs"
            )
            findings.append(
                finding(
                    file_input,
                    resource,
                    min(unknown.values()),
                    "iam_unknown_action",
                    Category.PERMISSIVE_IAM,
                    Severity.MEDIUM,
                    f"{resource.address()} names actions that are not in the list AWS publishes "
                    f"({LIST_DATE}): {'; '.join(_with_right_name(action) for action in unknown)} "
                    f"— {consequence}",
                )
            )
        return findings


def _with_right_name(action: str) -> str:
    right_name = _right_name(action)
    return f"{action} (use {right_name})" if right_name else action


def _written_actions(
    graph: ModuleGraph, file_input: FileInput, resource: Resource
) -> list[tuple[int, str]]:
    """Each action written in the policies of a resource, with the line of its statement."""
    statements = graph.statements(resource)
    if statements:
        return [(s.line, action) for s in statements for action in (*s.actions, *s.not_actions)]
    return [
        (attribute.range.start.line, action)
        for name in _POLICY_ARGUMENTS
        if (attribute := resource.attributes.get(name)) is not None
        for statement in policy_statements_of(file_input, attribute)
        for key in ("Action", "NotAction")
        if key in statement
        for action in as_list(statement[key])
    ]


def _exists(action: str) -> bool:
    """Whether an action, or at least one a pattern stands for, exists. An action that is
    computed counts as one that does, and so does one of a service that is not in the list and
    resembles none: the service may be new."""
    written = _ACTION_RE.fullmatch(action)
    if written is None or action.lower() in _WRITTEN_BY_AWS:
        return True
    service, name = written.group(1).lower(), written.group(2).lower()
    names = actions_by_service().get(service)
    if names is None:
        return not _closest_service(service)
    pattern = re.compile(re.escape(name).replace(r"\*", ".*").replace(r"\?", "."))
    return any(pattern.fullmatch(known.lower()) for known in names)


def _closest_service(service: str) -> str:
    closest = difflib.get_close_matches(service, actions_by_service(), n=1, cutoff=0.8)
    return closest[0] if closest else ""


def _right_name(action: str) -> str:
    """The action the author most likely meant, or "" when none is close."""
    known = _PERMISSION_OF_API_CALL.get(action.lower())
    if known is not None:
        return known
    service, _, name = action.partition(":")
    services = actions_by_service()
    if service.lower() not in services:
        corrected = f"{_closest_service(service.lower())}:{name}"
        return corrected if _exists(corrected) else ""
    names = {known_name.lower(): known_name for known_name in services[service.lower()]}
    closest = difflib.get_close_matches(name.lower(), names, n=1, cutoff=0.85)
    return f"{service}:{names[closest[0]]}" if closest else ""


__all__ = ["IamUnknownActionRule"]
