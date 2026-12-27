"""Policies AWS refuses for what is written in them, read where they are written.

Each of these was found in the history of public repositories, in a commit that repairs it.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from .. import hcl
from ..hcl import Expression
from ..hcl.ast import (
    Block,
    ConditionalExpr,
    FunctionCallExpr,
    IndexExpr,
    LiteralValueExpr,
    ObjectConsExpr,
    ObjectConsKeyExpr,
    ParenthesesExpr,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
    TemplateExpr,
    TemplateWrapExpr,
    TupleConsExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..hcl.traversal import TraverseAttr
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import (
    address_of,
    attributes_within,
    expressions_within,
    refused_finding,
)
from .validity import parse_body

_DOCUMENT = "aws_iam_policy_document"


#: The lists of an aws_iam_policy_document statement that AWS refuses an empty text in.
_POLICY_LISTS = frozenset({"actions", "not_actions", "resources", "not_resources", "identifiers"})


class EmptyValueInPolicyRule:
    """`resources = [var.create ? "arn:..." : ""]`: AWS refuses the policy when it is empty."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        return [
            Finding(
                file=file_input.path,
                line=element.range.start.line,
                category=Category.TUTORIAL_PATTERN,
                rule_name="empty_value_in_policy",
                severity=Severity.MEDIUM,
                resource=address_of(block),
                message=(
                    f'{name} of {address_of(block)} can hold an empty text (""), which AWS refuses '
                    "as a malformed policy — wrap the list in compact()"
                ),
                suggestion=f"{name} = compact([...])",
            )
            for block in body.blocks_of_type("data")
            if block.labels[:1] == ["aws_iam_policy_document"]
            for name, elements in _policy_lists(block)
            for element in [element for element in elements if _may_be_empty(element)][:1]
        ]


def _policy_lists(block: Block) -> Iterator[tuple[str, list[Expression]]]:
    for name, attribute in attributes_within(block):
        if name in _POLICY_LISTS and isinstance(attribute.expr, TupleConsExpr):
            yield name, attribute.expr.exprs


def _may_be_empty(expression: Expression) -> bool:
    if isinstance(expression, ParenthesesExpr):
        return _may_be_empty(expression.wrapped)
    if isinstance(expression, ConditionalExpr):
        return _may_be_empty(expression.true_result) or _may_be_empty(expression.false_result)
    return isinstance(expression, LiteralValueExpr) and expression.value_.raw == ""


# --- resources of a statement ---------------------------------------------

#: The attributes that are a name, a key or an address where a policy wants an ARN.
_NOT_AN_ARN = {
    "aws_cloudwatch_log_group": ("id", "name"),
    "aws_dynamodb_table": ("id", "name"),
    "aws_ecr_repository": ("id", "name", "repository_url"),
    "aws_iam_role": ("id", "name"),
    "aws_iam_user": ("id", "name"),
    "aws_kms_key": ("id", "key_id"),
    "aws_lambda_function": ("id", "function_name"),
    "aws_s3_bucket": ("id", "bucket", "bucket_domain_name", "bucket_regional_domain_name"),
    "aws_secretsmanager_secret": ("name",),
    "aws_sns_topic": ("name",),
    "aws_sqs_queue": ("id", "name", "url"),
}


class PolicyResourceNotArnRule:
    """`resources = [aws_s3_bucket.data.id]`: the id of a bucket is its name, not its ARN."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        findings: list[Finding] = []
        for block in body.blocks if body is not None else []:
            for resource in _policy_resources(block):
                written = _not_an_arn(resource)
                if written:
                    findings.append(
                        refused_finding(
                            file_input,
                            resource.range.start.line,
                            "policy_resource_not_arn",
                            address_of(block),
                            f"a policy in {address_of(block)} names {written} as a resource, which "
                            'is not an ARN — AWS refuses a resource that is neither an ARN nor "*"',
                        )
                    )
        return findings


def _policy_resources(block: Block) -> Iterator[Expression]:
    """What the statements written in a block apply to."""
    if block.type == "data" and block.labels[:1] == [_DOCUMENT]:
        for name, attribute in attributes_within(block):
            if name in ("resources", "not_resources"):
                yield from _elements(attribute.expr)
    elif block.type == "resource" and block.labels[0].startswith("aws_"):
        for name, attribute in attributes_within(block):
            if "policy" not in name:
                continue
            for node in expressions_within(attribute.expr):
                if isinstance(node, ObjectConsExpr):
                    for item in node.items:
                        if _key(item.key) in ("Resource", "NotResource"):
                            yield from _elements(item.value_expr)


def _key(expression: Expression) -> str:
    key = expression.wrapped if isinstance(expression, ObjectConsKeyExpr) else expression
    keyword = expr_as_keyword(key)
    if keyword:
        return keyword
    value, diagnostics = key.value(None)
    is_text = not diagnostics.has_errors() and value.type is hcl.STRING and value.is_wholly_known()
    return value.as_string() if is_text and not value.is_null() else ""


def _elements(expression: Expression) -> Iterator[Expression]:
    if isinstance(expression, ParenthesesExpr):
        yield from _elements(expression.wrapped)
    elif isinstance(expression, TupleConsExpr):
        for element in expression.exprs:
            yield from _elements(element)
    elif isinstance(expression, FunctionCallExpr) and expression.name in ("compact", "concat"):
        for argument in expression.args:
            yield from _elements(argument)
    else:
        yield expression


def _not_an_arn(expression: Expression) -> str:
    """How a resource starts when it is sure not to be an ARN, or ""."""
    if isinstance(expression, TemplateWrapExpr):
        return _not_an_arn(expression.wrapped)
    if isinstance(expression, TemplateExpr) and expression.parts:
        first = expression.parts[0]
        if not isinstance(first, LiteralValueExpr):
            return _not_an_arn(first)
        text = str(first.value_.raw)
        # "*", a policy variable such as "$${aws:username}" and a marker replaced later such as
        # "___ARN___" are not judged.
        is_a_name = text[:1].isalnum() and not text.startswith("arn:")
        return f'"{text}"' if is_a_name else ""
    path = _names_read(expression)
    of_the_resource = path[1:] if path[:1] == ["data"] else path
    if len(of_the_resource) != 3:
        return ""
    resource_type, _, attribute = of_the_resource
    return ".".join(path) if attribute in _NOT_AN_ARN.get(resource_type, ()) else ""


def _names_read(expression: Expression) -> list[str]:
    """`aws_s3_bucket.data[0].id` as ["aws_s3_bucket", "data", "id"]."""
    if isinstance(expression, RelativeTraversalExpr):
        names = _names_read(expression.source)
        steps = list(expression.traversal)
    elif isinstance(expression, IndexExpr):
        return _names_read(expression.collection)
    elif isinstance(expression, ScopeTraversalExpr):
        names = [expression.traversal.root_name]
        steps = list(expression.traversal[1:])
    else:
        return []
    return (
        [*names, *(step.name for step in steps if isinstance(step, TraverseAttr))] if names else []
    )


# --- shape of a document --------------------------------------------------

#: The arguments of the document itself; `actions` or `resources` there belong to a statement.
_STATEMENT_ARGUMENTS = frozenset(
    {"sid", "effect", "actions", "not_actions", "resources", "not_resources"}
)
_WILDCARD_PRINCIPAL = re.compile(r"arn:aws[\w-]*:iam::[^:]*:\*")
_REQUIRED_IN = {
    "principals": ("type", "identifiers"),
    "not_principals": ("type", "identifiers"),
    "condition": ("test", "variable", "values"),
}


class PolicyDocumentMalformedRule:
    """An aws_iam_policy_document with an argument outside its statement, or a half-written block."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        findings: list[Finding] = []
        for block in body.blocks_of_type("data") if body is not None else []:
            if block.labels[:1] != [_DOCUMENT]:
                continue
            for line, problem in _document_problems(block):
                findings.append(
                    refused_finding(
                        file_input,
                        line,
                        "policy_document_malformed",
                        address_of(block),
                        f"{address_of(block)}: {problem}",
                    )
                )
        return findings


def _document_problems(document: Block) -> Iterator[tuple[int, str]]:
    for name, attribute in document.body.attributes.items():
        if name in _STATEMENT_ARGUMENTS:
            yield (
                attribute.src_range.start.line,
                f"{name} is outside any statement block — terraform validate refuses it",
            )
    pending = list(document.body.blocks)
    while pending:
        block = pending.pop()
        pending.extend(block.body.blocks)
        missing = [
            name for name in _REQUIRED_IN.get(block.type, ()) if name not in block.body.attributes
        ]
        if missing:
            yield (
                block.def_range().start.line,
                f"a {block.type} block has no {' and no '.join(missing)} — terraform validate "
                "refuses it",
            )
        identifiers = block.body.attributes.get("identifiers")
        if identifiers is not None and any(
            _WILDCARD_PRINCIPAL.fullmatch(str(node.value_.raw))
            for node in expressions_within(identifiers.expr)
            if isinstance(node, LiteralValueExpr) and node.value_.type is hcl.STRING
        ):
            yield (
                identifiers.src_range.start.line,
                'a principal ends with ":*", and AWS accepts no wildcard inside a principal; '
                '":root" stands for the whole account',
            )
