"""Settings the cloud refuses when they are applied, and that `terraform validate` often accepts.

A setting is judged only when its value is known. These checks are more recent than those of
`refused_values` and `settings_together`, and report without blocking.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .apply_checks import Problem, first_line, has, line_of
from .apply_checks_aws import AWS_CHECKS
from .apply_checks_azure_google import AZURE_AND_GOOGLE_CHECKS
from .apply_documents import DOCUMENT_CHECKS
from .base import FileInput
from .documented_needs import documented_needs_missed
from .documented_ranges import out_of_range
from .documented_values import misspelled_values
from .missing_protection import finding, value, values
from .needed_with import AZURE_IDENTITY, NEEDS, Need
from .refused_wiring import child_blocks

# --- how a value is written -----------------------------------------------


@dataclass(frozen=True, slots=True)
class _Form:
    pattern: str
    explanation: str


_ZONE = _Form(
    r"(?![a-z]{2}(?:-[a-z]+)+-\d$).*",
    "this is a region, and an availability zone ends with a letter, as in us-east-1a",
)
_GOOGLE_RESERVED = r"(?!goog)"

#: Resource type and argument -> how the whole value is written.
_FORMS = {
    ("aws_db_instance", "availability_zone"): _ZONE,
    ("aws_ebs_volume", "availability_zone"): _ZONE,
    ("aws_elasticache_cluster", "availability_zone"): _ZONE,
    ("aws_instance", "availability_zone"): _ZONE,
    ("aws_subnet", "availability_zone"): _ZONE,
    ("aws_acm_certificate", "domain_name"): _Form(
        r"(?:\*\.)?[^*/:\s]+", "a domain name, with at most one * at its start"
    ),
    ("aws_db_parameter_group", "family"): _Form(
        r"(?!postgresql|mysql\d$).*", "a family is written as in postgres16 or mysql8.0"
    ),
    ("aws_eks_addon", "addon_name"): _Form(
        r"(?!(?:ebs|efs|s3)-).*", "this add-on starts with aws-, as in aws-ebs-csi-driver"
    ),
    ("aws_eks_fargate_profile", "fargate_profile_name"): _Form(
        r"(?!eks-).*", "AWS keeps the names that start with eks-"
    ),
    ("aws_network_acl_rule", "rule_number"): _Form(
        r"[1-9]\d{0,3}|[12]\d{4}|3[01]\d{3}|32[0-6]\d{2}|327[0-5]\d|3276[0-6]", "1 to 32766"
    ),
    ("aws_kms_alias", "name"): _Form(
        r"alias/[\w/-]+", "the name of a key alias starts with alias/"
    ),
    ("aws_security_group", "name"): _Form(
        r"(?!sg-).*", "AWS keeps names that start with sg- for the IDs of security groups"
    ),
    ("aws_ssm_parameter", "name"): _Form(
        r"(?!(?i:aws|ssm|/aws/|/ssm/))(?:/.*|[^/]*)",
        "a name with a / starts with one, and none starts with aws or ssm",
    ),
    ("aws_rds_cluster", "engine"): _Form(
        r"(?!aurora$).*", "the first Aurora is retired; write aurora-mysql or aurora-postgresql"
    ),
    ("google_kms_crypto_key", "rotation_period"): _Form(
        r"\d+(?:\.\d+)?s", "a duration is a number of seconds followed by s, as in 7776000s"
    ),
    ("google_project_service", "service"): _Form(
        r".*\..*", "a service is named by its domain, as in compute.googleapis.com"
    ),
    ("google_pubsub_subscription", "name"): _Form(
        _GOOGLE_RESERVED + r"(?:projects/.*|[A-Za-z][\w.~+%-]{2,254})",
        "3 to 255 letters, digits and the characters -_.~+%, starting with a letter and not goog",
    ),
    ("google_pubsub_topic", "name"): _Form(
        _GOOGLE_RESERVED + r"(?:projects/.*|[A-Za-z][\w.~+%-]{2,254})",
        "3 to 255 letters, digits and the characters -_.~+%, starting with a letter and not goog",
    ),
    ("google_secret_manager_secret", "secret_id"): _Form(
        r"[\w-]{1,255}", "the ID of a secret holds only letters, digits, hyphens and underscores"
    ),
    ("google_service_account", "account_id"): _Form(
        r"[a-z][a-z0-9-]{4,28}[a-z0-9]",
        "6 to 30 lowercase letters, digits and hyphens, starting with a letter",
    ),
    ("google_storage_bucket", "name"): _Form(
        r"(?!goog)(?!.*google).*", "Google keeps the names that start with goog or hold google"
    ),
}


def _form(resource: Resource) -> Iterator[Problem]:
    for (type_, argument), form in _FORMS.items():
        written = value(resource, argument) if resource.type == type_ else None
        if written and not re.fullmatch(form.pattern, written):
            yield line_of(resource, argument), f'{argument} = "{written}": {form.explanation}'


#: Arguments that hold ranges of addresses.
_RANGES = {
    "aws_vpc": ("cidr_block",),
    "aws_subnet": ("cidr_block",),
    "azurerm_subnet": ("address_prefixes",),
    "azurerm_virtual_network": ("address_space",),
}


def _network_ranges(resource: Resource) -> Iterator[Problem]:
    for argument in _RANGES[resource.type]:
        for written in values(resource.attributes.get(argument)):
            if "/" not in written or ":" in written:
                continue
            try:
                network = ipaddress.IPv4Network(written, strict=False)
            except ValueError:
                yield line_of(resource, argument), f'"{written}" is not a range of addresses'
                continue
            if str(network) != written:
                yield (
                    line_of(resource, argument),
                    f'"{written}" does not start a network of this size: write "{network}"',
                )


# --- what a value makes necessary -----------------------------------------


def _missing_need(resource: Resource, need: Need) -> Iterator[Problem]:
    for holder in child_blocks(resource, *need.blocks) if need.blocks else (resource,):
        if has(holder, *need.needed):
            continue
        needed = " or ".join(need.needed)
        if not need.values:
            if has(holder, need.argument) and value(holder, need.argument) not in ("", "null"):
                yield first_line(holder), f"{need.argument} needs {needed} beside it"
            continue
        given = value(holder, need.argument)
        if need.argument not in holder.attributes:
            given = need.default
        if given in need.values:
            line = first_line(holder)
            if need.argument in holder.attributes:
                line = line_of(holder, need.argument)
            yield line, f'{need.argument} = "{given}" needs {needed}'


def _needs(resource: Resource) -> Iterator[Problem]:
    for need in _NEEDS_OF.get(resource.type, ()):
        yield from _missing_need(resource, need)
    if resource.type.startswith("azurerm_"):
        yield from _missing_need(resource, AZURE_IDENTITY)


_NEEDS_OF: dict[str, list[Need]] = {}
for _need in NEEDS:
    for _type in _need.types:
        _NEEDS_OF.setdefault(_type, []).append(_need)

#: What each type is checked for, besides what a value makes necessary.
_CHECKS = {**AWS_CHECKS, **AZURE_AND_GOOGLE_CHECKS}
for _type, _document_check in DOCUMENT_CHECKS.items():
    _CHECKS[_type] = (*_CHECKS.get(_type, ()), _document_check)
for _type in _RANGES:
    _CHECKS[_type] = (*_CHECKS.get(_type, ()), _network_ranges)
for _type in {type_ for type_, _ in _FORMS}:
    _CHECKS[_type] = (*_CHECKS.get(_type, ()), _form)


def _problems(resource: Resource, knowledge_base: KnowledgeBase | None) -> Iterator[Problem]:
    reported = set()
    for check in (*_CHECKS.get(resource.type, ()), _needs):
        for problem in check(resource):
            reported.add(problem[0])
            yield problem
    for line, explanation in (*documented_needs_missed(resource), *out_of_range(resource)):
        # One reason is enough for a line, and the checks above explain it better.
        if line not in reported:
            reported.add(line)
            yield line, explanation
    yield from misspelled_values(resource, knowledge_base)


class RefusedAtApplyRule:
    """A setting the cloud does not accept."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return [
            finding(
                file_input,
                resource,
                line,
                "refused_at_apply",
                Category.TUTORIAL_PATTERN,
                Severity.HIGH,
                f"{resource.address()} will be refused when it is applied: {explanation}",
            )
            for resource in file_input.head_resources
            if resource.kind is Kind.RESOURCE
            for line, explanation in _problems(resource, knowledge_base)
        ]
