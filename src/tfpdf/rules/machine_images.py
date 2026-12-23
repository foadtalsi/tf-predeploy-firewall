"""Machine images: whose they are, and the processor they run on."""

from __future__ import annotations

import re

from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .missing_protection import finding, managed, value, values

#: Filters that only an image of a known account, or one chosen image, can pass. Tags count: an
#: account does not see the tags of the images of others.
_FILTERS_THAT_NAME_THE_IMAGE = (
    *("owner-id", "owner-alias", "image-id", "is-public", "product-code", "tag"),
)


class AmiWithoutOwnerRule:
    """An `aws_ami` lookup that takes the newest image of any AWS account."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for lookup in file_input.head_resources:
            if lookup.kind is not Kind.DATA or lookup.type != "aws_ami":
                continue
            if value(lookup, "most_recent") != "true" or _names_an_owner(lookup):
                continue
            findings.append(
                finding(
                    file_input,
                    lookup,
                    lookup.def_range.start.line,
                    "ami_without_owner",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"{lookup.address()} takes the newest image that matches, from any AWS "
                    "account — anyone can publish an image under that name and have it run here; "
                    "say whose image it is",
                    'owners = ["amazon"]',
                )
            )
        return findings


def _names_an_owner(lookup: Resource) -> bool:
    if "owners" in lookup.attributes or "executable_users" in lookup.attributes:
        return True
    for block in lookup.blocks:
        if block.type == "dynamic":
            return True  # The filters are not known.
        if block.type != "filter":
            continue
        name = value(block, "name")
        if name is None or name.startswith(_FILTERS_THAT_NAME_THE_IMAGE):
            return True
    return False


# --- processor ------------------------------------------------------------

_ARM_IMAGE_RE = re.compile(r"arm64|aarch64", re.IGNORECASE)
_X86_IMAGE_RE = re.compile(r"x86_64|amd64", re.IGNORECASE)
#: The Graviton families have a g right after the generation: t4g, m7gd, c8gn, x2gd. a1 is the
#: first one.
_ARM_TYPE_RE = re.compile(r"(?:a1|[a-z]+\d+g[a-z]*)\.")
#: Macs exist with both processors, and P6e pairs its GPUs with an Arm one.
_OTHER_TYPE_RE = re.compile(r"mac|p6e")
_AMI_REFERENCE_RE = re.compile(r"data\.aws_ami\.([\w-]+)(?:\[[^\]]*\])?\.(?:id|image_id)")


class AmiArchitectureMismatchRule:
    """An Intel or AMD image on a Graviton machine, or the other way round."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for machine in managed(file_input, "aws_instance", "aws_launch_template"):
            argument = "ami" if machine.type == "aws_instance" else "image_id"
            image = machine.attributes.get(argument)
            instance_type = value(machine, "instance_type")
            if image is None or not instance_type or _OTHER_TYPE_RE.match(instance_type):
                continue
            reference = _AMI_REFERENCE_RE.fullmatch(graph.value_text(machine, image))
            lookup = graph.find(Kind.DATA, "aws_ami", reference.group(1)) if reference else None
            image_is_arm = _is_arm_image(lookup) if lookup is not None else None
            if lookup is None or image_is_arm is None:
                continue
            if image_is_arm == (_ARM_TYPE_RE.match(instance_type) is not None):
                continue
            image_processor, machine_processor = (
                ("arm64", "x86_64") if image_is_arm else ("x86_64", "arm64")
            )
            findings.append(
                finding(
                    file_input,
                    machine,
                    machine.attributes["instance_type"].range.start.line,
                    "ami_architecture_mismatch",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"{lookup.address()} looks up an {image_processor} image, and {instance_type} "
                    f"on {machine.address()} has an {machine_processor} processor — EC2 refuses "
                    "to start it",
                )
            )
        return findings


def _is_arm_image(lookup: Resource) -> bool | None:
    """The processor the filters ask for, or None when they do not say or say both."""
    written = [
        pattern
        for block in lookup.blocks
        if block.type == "filter" and value(block, "name") in ("name", "architecture")
        for pattern in values(block.attributes.get("values"))
    ]
    arm = any(_ARM_IMAGE_RE.search(pattern) for pattern in written)
    x86 = any(_X86_IMAGE_RE.search(pattern) for pattern in written)
    return arm if arm != x86 else None


__all__ = ["AmiArchitectureMismatchRule", "AmiWithoutOwnerRule"]
