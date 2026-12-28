"""Two resources that name each other and that the cloud does not accept together.

`terraform validate` reads one block at a time. It accepts a role that only EC2 may use on a Lambda
function, or a TCP listener on an application load balancer. A link is followed only when the
argument is the reference itself, `aws_iam_role.app.arn`: a condition or a function may give
something else.
"""

from __future__ import annotations

from ..parser import Kind
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .linked_aws import AWS_LINKS
from .linked_azure import AZURE_LINKS
from .linked_buckets import BUCKET_LINKS
from .linked_deliveries import DELIVERY_LINKS
from .linked_google import GOOGLE_LINKS
from .linked_needs import NEEDED_BESIDE
from .linked_networks import NETWORK_LINKS
from .linked_order import ORDER_LINKS
from .linked_roles import ROLE_LINKS
from .linked_services import SERVICE_LINKS
from .links import TAKEN_ONCE, LinkCheck, Links
from .missing_protection import finding

_CHECKS: dict[str, tuple[LinkCheck, ...]] = {}
for _links in (
    AWS_LINKS,
    AZURE_LINKS,
    BUCKET_LINKS,
    DELIVERY_LINKS,
    GOOGLE_LINKS,
    NEEDED_BESIDE,
    NETWORK_LINKS,
    ORDER_LINKS,
    ROLE_LINKS,
    SERVICE_LINKS,
    TAKEN_ONCE,
):
    for _type, _checks in _links.items():
        _CHECKS[_type] = (*_CHECKS.get(_type, ()), *_checks)


class LinkedResourcesRefusedRule:
    """A resource the cloud refuses because of another one it names."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        links = Links(file_input)
        return [
            finding(
                file_input,
                resource,
                line,
                "linked_resources_refused",
                Category.TUTORIAL_PATTERN,
                Severity.HIGH,
                f"{resource.address()} does not work with what it is linked to: {explanation}",
            )
            for resource in file_input.head_resources
            if resource.kind is Kind.RESOURCE
            for check in _CHECKS.get(resource.type, ())
            for line, explanation in check(links, resource)
        ]
