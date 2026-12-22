"""Resource-level exclusions in a rule pack's match block."""

from __future__ import annotations

import pytest

from tfpdf import ruledef
from tfpdf.parser import parse_file
from tfpdf.rules.declarative import matches_resource

_PACK = """
version: 1
rules:
  - id: open_ingress
    category: tutorial_pattern
    severity: high
    match:
      scope: attribute
      skip_resource_types: [aws_vpc_security_group_egress_rule]
      skip_when_attribute_equals: {type: egress}
      attr_name_contains: cidr
      literal: true
      value_contains: 0.0.0.0/0
    message: "{attr_q} is open"
"""

_SOURCE = b"""
resource "aws_security_group_rule" "ingress" {
  type        = "ingress"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "egress" {
  type        = "egress"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "type_from_variable" {
  type        = var.direction
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_vpc_security_group_egress_rule" "egress" {
  cidr_ipv4 = "0.0.0.0/0"
}
"""


def test_skip_conditions_exclude_matching_resources_only() -> None:
    match = ruledef.load(_PACK).rules[0].match
    assert match is not None

    matched = [
        resource.address()
        for resource in parse_file("main.tf", _SOURCE)
        if matches_resource(match, resource)
    ]

    # A value the scanner cannot evaluate does not trigger a skip.
    assert matched == [
        "aws_security_group_rule.ingress",
        "aws_security_group_rule.type_from_variable",
    ]


def test_skip_conditions_survive_the_yaml_export() -> None:
    pack = ruledef.load(_PACK)
    match = ruledef.load(ruledef.toyaml.to_yaml(pack)).rules[0].match
    assert match is not None
    assert match.skip_resource_types == ["aws_vpc_security_group_egress_rule"]
    assert match.skip_when_attribute_equals == {"type": "egress"}


_FIREWALL_PACK = """
version: 1
rules:
  - id: open_firewall
    category: tutorial_pattern
    severity: high
    match:
      scope: attribute
      skip_when_resource_contains: [deny]
      attr_names: [source_ranges]
      literal: true
      value_contains: 0.0.0.0/0
    message: "{attr_q} is open"
"""

_FIREWALL_SOURCE = b"""
resource "google_compute_firewall" "allow" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
  }
}

resource "google_compute_firewall" "deny" {
  source_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "tcp"
  }
}

# Only a top-level block counts: a nested `deny` is some other setting.
resource "google_compute_firewall" "nested" {
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    deny {
    }
  }
}
"""


def test_a_resource_holding_a_named_block_is_skipped() -> None:
    match = ruledef.load(_FIREWALL_PACK).rules[0].match
    assert match is not None

    matched = [
        resource.address()
        for resource in parse_file("main.tf", _FIREWALL_SOURCE)
        if matches_resource(match, resource)
    ]
    assert matched == ["google_compute_firewall.allow", "google_compute_firewall.nested"]


def test_every_match_condition_survives_the_yaml_export() -> None:
    """A condition the loader forgets silently widens or narrows a rule of a YAML pack."""
    exported = ruledef.load(ruledef.toyaml.to_yaml(ruledef.builtin()))
    assert [rule.match for rule in exported.rules] == [
        rule.match for rule in ruledef.builtin().rules
    ]


def test_skip_when_resource_contains_survives_the_yaml_export() -> None:
    pack = ruledef.load(_FIREWALL_PACK)
    match = ruledef.load(ruledef.toyaml.to_yaml(pack)).rules[0].match
    assert match is not None
    assert match.skip_when_resource_contains == ["deny"]


_CONDITIONAL_PACK = """
version: 1
rules:
  - id: weak_setting
    category: encryption_disabled
    severity: high
    match:
      scope: attribute
      only_when_attribute_matches: {setting_id: "^ssl$"}
      attr_names: [value]
      literal: true
      value_matches: "^off$"
    message: "{attr_q} is off"
  - id: secret_in_set
    category: tutorial_pattern
    severity: critical
    match:
      scope: block_attribute
      block_types: [set]
      only_when_block_attribute_matches: {name: "(?i)password$"}
      attr_names: [value]
      literal: true
    message: "secret in set"
"""

_CONDITIONAL_SOURCE = b"""
resource "cloudflare_zone_setting" "ssl" {
  setting_id = "ssl"
  value      = "off"
}

resource "cloudflare_zone_setting" "always_online" {
  setting_id = "always_online"
  value      = "off"
}

resource "cloudflare_zone_setting" "computed" {
  setting_id = var.setting
  value      = "off"
}

resource "helm_release" "a" {
  set = [
    { name = "auth.password", value = "x" },
    { name = "replicaCount", value = "2" },
  ]
  set {
    name  = "admin.password"
    value = "y"
  }
}
"""


def test_only_when_conditions_restrict_matches_to_the_named_values() -> None:
    from tfpdf.diff import ChangedFile
    from tfpdf.rules import run
    from tfpdf.rules.declarative import DeclarativeRule

    pack = ruledef.load(_CONDITIONAL_PACK)
    rules = [DeclarativeRule([rule], rule.match.scope) for rule in pack.rules if rule.match]
    files = [ChangedFile(path="main.tf", head_content=_CONDITIONAL_SOURCE)]
    findings = run(files, None, rules).findings

    assert sorted((f.rule_name, f.resource, f.line) for f in findings) == [
        ("secret_in_set", "helm_release.a", 19),
        ("secret_in_set", "helm_release.a", 24),
        ("weak_setting", "cloudflare_zone_setting.ssl", 4),
    ]


def test_only_when_conditions_survive_the_yaml_export() -> None:
    pack = ruledef.load(_CONDITIONAL_PACK)
    exported = ruledef.load(ruledef.toyaml.to_yaml(pack)).rules
    assert exported[0].match is not None and exported[1].match is not None
    assert exported[0].match.only_when_attribute_matches == {"setting_id": "^ssl$"}
    assert exported[1].match.only_when_block_attribute_matches == {"name": "(?i)password$"}


def test_an_invalid_only_when_pattern_is_refused() -> None:
    with pytest.raises(ruledef.RulePackError, match=r"only_when_attribute_matches\.setting_id"):
        ruledef.load(_CONDITIONAL_PACK.replace('"^ssl$"', '"(unclosed"'))
