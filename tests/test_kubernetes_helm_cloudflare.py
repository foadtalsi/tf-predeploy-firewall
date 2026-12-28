"""Kubernetes, Helm and Cloudflare coverage: their free base packs, and the nested checks
these providers need.

Kubernetes nests a pod's settings several blocks deep (spec.template.spec.container), and
Cloudflare v5 and Helm 3 write nested settings as object values (`rules = [{ ... }]`) rather
than blocks. The unknown-argument and ForceNew checks walk both at every depth; the tests
below guard what that walk reports and, as much, what it must leave alone.
"""

from __future__ import annotations

import gzip
import json
from importlib import resources

import pytest

from tfpdf import parser, schema
from tfpdf.cli.providers import FETCHABLE_PROVIDERS, resolve_providers
from tfpdf.diff import ChangedFile
from tfpdf.report.finding import Finding
from tfpdf.rules import default_rules, run

NEW_PROVIDERS = ("kubernetes", "helm", "cloudflare")


@pytest.fixture(scope="module")
def kb() -> schema.KnowledgeBase:
    return schema.load()


def _scan(
    source: str, knowledge_base: schema.KnowledgeBase, base: str | None = None
) -> list[Finding]:
    files = [
        ChangedFile(
            path="main.tf",
            head_content=source.encode(),
            base_content=base.encode() if base is not None else None,
        )
    ]
    return run(files, knowledge_base, default_rules()).findings


def _messages(findings: list[Finding], rule: str) -> list[str]:
    return [finding.message for finding in findings if finding.rule_name == rule]


# --- the free base packs ----------------------------------------------------------------


@pytest.mark.parametrize("provider", NEW_PROVIDERS)
def test_each_free_pack_ships_exactly_the_curated_types(provider: str) -> None:
    curated_file = resources.files("tfpdf.schema") / "curated" / provider / "base_pack_types.json"
    curated = json.loads(curated_file.read_text())["resource_types"]
    shipped_file = resources.files("tfpdf.schema") / "data" / f"pack_{provider}_base.json.gz"
    shipped = json.loads(gzip.decompress(shipped_file.read_bytes()))

    assert shipped["provider"] == provider
    assert sorted(shipped["resources"]) == sorted(curated)


@pytest.mark.parametrize("provider", NEW_PROVIDERS)
def test_every_curated_critical_type_is_marked_in_the_free_pack(provider: str) -> None:
    critical_file = (
        resources.files("tfpdf.schema") / "curated" / provider / "critical_stateful_resources.json"
    )
    critical = json.loads(critical_file.read_text())["resource_types"]
    shipped_file = resources.files("tfpdf.schema") / "data" / f"pack_{provider}_base.json.gz"
    shipped = json.loads(gzip.decompress(shipped_file.read_bytes()))["resources"]

    for resource_type in critical:
        if resource_type in shipped:
            assert shipped[resource_type].get("critical") is True, resource_type


def test_the_embedded_coverage_names_the_three_providers(kb: schema.KnowledgeBase) -> None:
    covered = {provider.name: provider.version for provider in kb.coverage().providers}

    for provider in NEW_PROVIDERS:
        assert covered[provider]


def test_cloudflare_documentation_links_use_the_cloudflare_namespace(
    kb: schema.KnowledgeBase,
) -> None:
    url = kb.doc_url("cloudflare_zone")

    assert url.startswith("https://registry.terraform.io/providers/cloudflare/cloudflare/")
    assert url.endswith("/docs/resources/zone")


def test_auto_detection_fetches_packs_for_the_three_providers() -> None:
    source = (
        'resource "kubernetes_namespace_v1" "a" {}\n'
        'resource "helm_release" "b" {}\n'
        'resource "cloudflare_zone" "c" {}\n'
    )
    files = [ChangedFile(path="main.tf", head_content=source.encode())]

    assert set(NEW_PROVIDERS) <= FETCHABLE_PROVIDERS
    assert resolve_providers("auto", files) == ["cloudflare", "helm", "kubernetes"]


# --- object values in the parser ----------------------------------------------------------


def _resource(source: str) -> parser.Resource:
    return parser.parse_file("main.tf", source.encode())[0]


def test_an_object_value_is_read_as_a_nested_block() -> None:
    resource = _resource(
        'resource "cloudflare_ruleset" "r" {\n'
        '  rules = [{ action = "block", expression = "true" }, { action = "log" }]\n'
        "}\n"
    )

    objects = resource.attributes["rules"].objects
    assert [sorted(obj.attributes) for obj in objects] == [["action", "expression"], ["action"]]
    assert all(obj.type == "rules" and obj.is_object for obj in objects)
    assert objects[0].attributes["action"].raw_value == "block"


def test_a_value_that_is_not_only_objects_preserves_static_objects_as_partial() -> None:
    resource = _resource(
        'resource "x_y" "r" {\n'
        '  names  = ["a", "b"]\n'
        "  mixed  = [{ a = 1 }, var.other]\n"
        "  copied = var.settings\n"
        "}\n"
    )

    assert resource.attributes["names"].objects == []
    assert resource.attributes["copied"].objects == []
    mixed_objects = resource.attributes["mixed"].objects
    assert len(mixed_objects) == 1
    assert mixed_objects[0].partial is True
    assert mixed_objects[0].attributes["a"].raw_value == "1"


def test_an_object_with_a_computed_key_preserves_static_fields_as_partial() -> None:
    resource = _resource('resource "x_y" "r" {\n  settings = { (var.key) = "v", b = 2 }\n}\n')

    objects = resource.attributes["settings"].objects
    assert len(objects) == 1
    assert objects[0].partial is True
    assert objects[0].attributes["b"].raw_value == "2"


# --- unknown arguments at every depth ---------------------------------------------------------


def test_an_unknown_argument_deep_in_a_pod_spec_is_reported(kb: schema.KnowledgeBase) -> None:
    findings = _scan(
        'resource "kubernetes_deployment_v1" "a" {\n'
        '  metadata {\n    name = "a"\n  }\n'
        "  spec {\n"
        '    selector {\n      match_labels = { app = "a" }\n    }\n'
        "    template {\n"
        '      metadata {\n        labels = { app = "a" }\n      }\n'
        "      spec {\n"
        "        container {\n"
        '          name            = "a"\n'
        '          image           = "nginx:1.27"\n'
        '          imagePullPolicy = "Always"\n'
        "        }\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n",
        kb,
    )

    messages = _messages(findings, "unknown_attribute")
    assert len(messages) == 1
    assert '"imagePullPolicy" inside spec.template.spec.container block' in messages[0]


def test_an_unknown_key_in_a_cloudflare_object_says_terraform_may_drop_it(
    kb: schema.KnowledgeBase,
) -> None:
    findings = _scan(
        'resource "cloudflare_ruleset" "a" {\n'
        '  zone_id = "z"\n  name = "n"\n  kind = "zone"\n'
        '  phase   = "http_request_firewall_custom"\n'
        '  rules = [{ actoin = "block", expression = "true" }]\n'
        "}\n",
        kb,
    )

    messages = _messages(findings, "unknown_attribute")
    assert len(messages) == 1
    assert '"actoin" inside the rules object' in messages[0]
    assert "terraform validate" in messages[0]


def test_map_keys_are_not_judged_and_generated_blocks_are(kb: schema.KnowledgeBase) -> None:
    findings = _scan(
        'resource "kubernetes_config_map_v1" "a" {\n'
        '  metadata {\n    name = "a"\n  }\n'
        '  data = { ANY_KEY = "x", "app.yaml" = "y" }\n'
        "}\n"
        'resource "kubernetes_service_v1" "b" {\n'
        '  metadata {\n    name = "b"\n  }\n'
        "  spec {\n"
        '    dynamic "port" {\n'
        "      for_each = var.ports\n"
        "      content {\n        port = port.value\n        invented = 1\n      }\n"
        "    }\n"
        "  }\n"
        "}\n",
        kb,
    )

    messages = _messages(findings, "unknown_attribute")
    assert len(messages) == 1
    assert '"invented" inside spec.port' in messages[0]


# --- replacements at every depth --------------------------------------------------------------


def _pvc(storage_class: str) -> str:
    return (
        'resource "kubernetes_persistent_volume_claim_v1" "data" {\n'
        '  metadata {\n    name = "data"\n  }\n'
        "  spec {\n"
        '    access_modes       = ["ReadWriteOnce"]\n'
        f'    storage_class_name = "{storage_class}"\n'
        "  }\n"
        "  lifecycle {\n    prevent_destroy = true\n  }\n"
        "}\n"
    )


def test_a_changed_nested_forcenew_argument_is_a_replacement(kb: schema.KnowledgeBase) -> None:
    findings = _scan(_pvc("gp3"), kb, base=_pvc("gp2"))

    messages = _messages(findings, "force_new_change")
    assert len(messages) == 1
    assert '"spec.storage_class_name" changed from "gp2" to "gp3"' in messages[0]


def _two_containers(first: str, second: str) -> str:
    return (
        'resource "kubernetes_pod_v1" "a" {\n'
        '  metadata {\n    name = "a"\n  }\n'
        "  spec {\n"
        f'    container {{\n      name = "{first}"\n      image = "a:1"\n    }}\n'
        f'    container {{\n      name = "{second}"\n      image = "b:1"\n    }}\n'
        "  }\n"
        "}\n"
    )


def test_repeated_blocks_below_the_first_level_are_not_compared(
    kb: schema.KnowledgeBase,
) -> None:
    # Two containers swapped in order: comparing them pairwise by position would report
    # changes that are not there.
    findings = _scan(_two_containers("b", "a"), kb, base=_two_containers("a", "b"))

    assert _messages(findings, "force_new_change") == []


def _cloudflare_record(record_type: str) -> str:
    return (
        'resource "cloudflare_dns_record" "api" {\n'
        '  zone_id = "z"\n  name = "api"\n'
        f'  type    = "{record_type}"\n'
        '  content = "c"\n  ttl = 1\n'
        "}\n"
    )


def test_a_changed_cloudflare_record_type_is_a_replacement(kb: schema.KnowledgeBase) -> None:
    findings = _scan(_cloudflare_record("CNAME"), kb, base=_cloudflare_record("A"))

    assert len(_messages(findings, "force_new_change")) == 1


# --- credentials and identifiers ----------------------------------------------------------------


def test_cloudflare_identifiers_are_not_reported_as_hex_secrets(kb: schema.KnowledgeBase) -> None:
    findings = _scan(
        'resource "cloudflare_dns_record" "a" {\n'
        '  zone_id = "023e105f4ecef8ad9ca31a8372d0c353"\n'
        '  name    = "www"\n  type = "A"\n  content = "192.0.2.1"\n  ttl = 1\n'
        "}\n"
        'resource "cloudflare_zero_trust_access_application" "b" {\n'
        '  account_id = "f037e56e89293a057740de681ac9abbe"\n'
        '  allowed_idps = ["9e1a4f0b6c2d3e8f7a5b4c3d2e1f0a9b"]\n'
        "}\n",
        kb,
    )

    assert [f for f in findings if f.rule_name.startswith("credential_value")] == []


def test_a_hex_secret_under_a_secret_name_is_still_reported(kb: schema.KnowledgeBase) -> None:
    findings = _scan(
        'resource "x_y" "a" {\n  signing_secret = "9e1a4f0b6c2d3e8f7a5b4c3d2e1f0a9b"\n}\n',
        kb,
    )

    assert findings
