"""Refresh the argument and output names of data sources, provider blocks and registry modules.

The schema packs cover resources. This script writes what else a configuration calls by name:

- `src/tfpdf/schema/data_sources/<provider>.json.gz`: the arguments and attributes of every data
  source and of the `provider` block, from `terraform providers schema -json`;
- `src/tfpdf/schema/registry_modules/modules.json.gz`: the inputs and outputs of the most used
  modules of the public registry, for the last release of each major version.

Run it before a release, with Terraform installed:

    python tools/update_signatures.py
"""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

SCHEMA = Path(__file__).resolve().parent.parent / "src" / "tfpdf" / "schema"
REGISTRY = "https://registry.terraform.io/v1/modules"

PROVIDERS = {
    "aws": "hashicorp/aws",
    "azurerm": "hashicorp/azurerm",
    "cloudflare": "cloudflare/cloudflare",
    "google": "hashicorp/google",
    "google-beta": "hashicorp/google-beta",
    "helm": "hashicorp/helm",
    "kubernetes": "hashicorp/kubernetes",
}
NAMESPACES = ("terraform-aws-modules", "terraform-google-modules", "Azure", "cloudposse")
#: Modules downloaded less than this are left out, to keep the file small.
FEWEST_DOWNLOADS = 1_000_000


def _write(path: Path, document: dict[str, Any]) -> None:
    content = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
    # Without a timestamp, unchanged content gives an unchanged file.
    path.write_bytes(gzip.compress(content, 9, mtime=0))
    print(f"{path.name}: {len(document['resources'])} entries, {path.stat().st_size // 1024} KiB")


# --- data sources and provider blocks --------------------------------------


def _names_by_path(block: dict[str, Any], path: str = "") -> dict[str, list[str]]:
    """The argument names of a block and of each block inside it, by dotted path."""
    attributes = block.get("attributes", {})
    nested = {name: held["block"] for name, held in block.get("block_types", {}).items()}
    nested |= {
        name: attribute["nested_type"]
        for name, attribute in attributes.items()
        if "nested_type" in attribute
    }
    names = {path: sorted({*attributes, *nested})}
    for name, held in nested.items():
        names |= _names_by_path(held, f"{path}.{name}" if path else name)
    return names


def _provider_schema(source: str) -> tuple[str, dict[str, Any]]:
    """The latest version of a provider and its schema, read with Terraform."""
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "main.tf").write_text(
            f'terraform {{\n  required_providers {{\n    p = {{ source = "{source}" }}\n  }}\n}}\n'
        )
        subprocess.run(
            ["terraform", "init", "-backend=false"], cwd=directory, check=True, capture_output=True
        )
        schema = subprocess.run(
            ["terraform", "providers", "schema", "-json"],
            cwd=directory,
            check=True,
            capture_output=True,
        ).stdout
        versions = json.loads(
            subprocess.run(
                ["terraform", "version", "-json"], cwd=directory, check=True, capture_output=True
            ).stdout
        )["provider_selections"]
    return next(iter(versions.values())), next(
        iter(json.loads(schema)["provider_schemas"].values())
    )


def update_data_sources() -> None:
    for provider, source in PROVIDERS.items():
        version, schema = _provider_schema(source)
        _write(
            SCHEMA / "data_sources" / f"{provider}.json.gz",
            {
                "provider": provider,
                "provider_version": version,
                "provider_block": _names_by_path(schema["provider"]["block"]),
                "resources": {
                    name: _names_by_path(data_source["block"])
                    for name, data_source in schema.get("data_source_schemas", {}).items()
                },
            },
        )


# --- registry modules -------------------------------------------------------


def _read_json(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=60) as response:
        document = json.load(response)
    assert isinstance(document, dict)
    return document


def _popular_modules(namespace: str) -> list[str]:
    listed: list[str] = []
    offset: int | None = 0
    while offset is not None:
        page = _read_json(f"{REGISTRY}/{namespace}?limit=100&offset={offset}")
        listed += [
            f"{module['namespace']}/{module['name']}/{module['provider']}"
            for module in page["modules"]
            if module["downloads"] >= FEWEST_DOWNLOADS
        ]
        offset = page["meta"].get("next_offset")
    return listed


def _last_release_of_each_major(module: str) -> list[str]:
    versions = _read_json(f"{REGISTRY}/{module}/versions")["modules"][0]["versions"]
    latest: dict[int, tuple[int, ...]] = {}
    for entry in versions:
        parts = entry["version"].split(".")
        if not all(part.isdigit() for part in parts):
            continue
        version = tuple(int(part) for part in parts)
        # Before 1.0, any release may rename an input.
        if version[0] >= 1:
            latest[version[0]] = max(version, latest.get(version[0], version))
    return [".".join(map(str, version)) for version in latest.values()]


def _signatures(module: str) -> dict[str, dict[str, Any]]:
    """The inputs and outputs of a module and of its submodules, by source address and major."""
    signatures: dict[str, dict[str, Any]] = {}
    for version in _last_release_of_each_major(module):
        release = _read_json(f"{REGISTRY}/{module}/{version}")
        for part in [release["root"], *release["submodules"]]:
            if not part["inputs"] and not part["outputs"]:
                continue
            address = f"{module}//{part['path']}" if part["path"] else module
            signatures.setdefault(address, {})[version.partition(".")[0]] = {
                "version": version,
                "inputs": sorted(item["name"] for item in part["inputs"]),
                "required": sorted(item["name"] for item in part["inputs"] if item["required"]),
                "outputs": sorted(item["name"] for item in part["outputs"]),
            }
    return signatures


def update_registry_modules() -> None:
    modules = [module for namespace in NAMESPACES for module in _popular_modules(namespace)]
    merged: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        for signatures in pool.map(_signatures, modules):
            merged |= signatures
    if len(merged) < 100:
        sys.exit(f"only {len(merged)} modules were downloaded; nothing was written")
    _write(SCHEMA / "registry_modules" / "modules.json.gz", {"resources": merged})


if __name__ == "__main__":
    update_data_sources()
    update_registry_modules()
