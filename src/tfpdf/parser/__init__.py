"""Normalize Terraform source into the Resource model inspected by rules."""

from .hcl import (
    cty_value_to_string,
    first_traversal_name,
    instance_scopes,
    parse_file,
    parse_file_with_context,
    parse_instances,
)
from .model import VALUE_SET_ELSEWHERE, Attribute, Kind, NestedBlock, Resource, type_from_address
from .scope import Scope, build_scope, is_auto_tfvars

__all__ = [
    "VALUE_SET_ELSEWHERE",
    "Attribute",
    "Kind",
    "NestedBlock",
    "Resource",
    "Scope",
    "build_scope",
    "cty_value_to_string",
    "first_traversal_name",
    "instance_scopes",
    "is_auto_tfvars",
    "parse_file",
    "parse_file_with_context",
    "parse_instances",
    "type_from_address",
]
