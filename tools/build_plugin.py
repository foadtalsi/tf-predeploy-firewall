"""Copy the scanner into the Claude Code plugin.

The plugin runs with nothing but Python: no package is downloaded when it starts, so what a
reviewer reads in the plugin folder is exactly what runs. This script writes the generated part
of the folder, `lib/`, from this repository:

- `lib/tfpdf`: the modules the MCP server and the hook import, unchanged. Modules that only
  publish results to GitHub or GitLab, or propose fixes with a model, are left out;
- `lib/tfpdf/schema/data`: the schema packs as indented JSON instead of gzip, split so that each
  file stays under the plugin directory's limit for a text file;
- `lib/yaml`: PyYAML's pure-Python source with its license, from the installed package;
- `lib/*.dist-info/METADATA`: the version the server reports.

Run it after changing the scanner:

    python tools/build_plugin.py

`tests/test_plugin_bundle.py` fails when the folder is out of date.
"""

from __future__ import annotations

import gzip
import json
import shutil
import sys
import tomllib
from importlib.metadata import distribution
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "tfpdf"
PLUGIN = ROOT / "plugins" / "tf-predeploy-firewall"
PYYAML_VERSION = "6.0.3"

#: Modules the MCP server and the hook never import.
LEFT_OUT = {
    "cli/autofix.py",
    "cli/forges.py",
    "forge.py",
    "githubpr.py",
    "gitlabmr.py",
    "severity.py",
}

#: The directory holds files of 256 KiB and more for manual review; stay clearly below.
MAX_PACK_BYTES = 180 * 1024


#: The parts of a document with an entry per resource type or data source.
BY_TYPE = ("resources", "arguments")


def split_pack(document: dict[str, Any]) -> list[bytes]:
    """Render a pack as one or more JSON packs, each with whole resource types."""
    by_type = {title: document[title] for title in BY_TYPE if title in document}
    around = {title: held for title, held in document.items() if title not in BY_TYPE}
    # Long, and read once: it goes in the first part alone.
    resource_types = around.pop("resource_types", None)

    def text(names: list[str]) -> bytes:
        entries = {
            title: {name: held[name] for name in names if name in held}
            for title, held in by_type.items()
        }
        part = {**around, **entries}
        content = json.dumps(part, indent=1, sort_keys=True)
        if len(names) == 1 and len(content) > MAX_PACK_BYTES:
            content = json.dumps(part, separators=(",", ":"), sort_keys=True)
        return f"{content}\n".encode()

    parts: list[bytes] = []
    current: list[str] = []
    for name in sorted({name for held in by_type.values() for name in held}):
        if current and len(text([*current, name])) > MAX_PACK_BYTES:
            parts.append(text(current))
            current = []
        current.append(name)
    parts.append(text(current))
    if resource_types is not None:
        around["resource_types"] = resource_types
        parts[0] = text(list(json.loads(parts[0])["resources"]))
    return parts


def scanner_files() -> dict[str, bytes]:
    """Return the generated files that come from this repository, by path under `lib/`."""
    files: dict[str, bytes] = {}
    for path in sorted(PACKAGE.rglob("*")):
        relative = path.relative_to(PACKAGE).as_posix()
        if not path.is_file() or "__pycache__" in path.parts or path.name.startswith("."):
            continue
        if relative in LEFT_OUT:
            continue
        if path.name.endswith(".json.gz"):
            parts = split_pack(json.loads(gzip.decompress(path.read_bytes())))
            stem = "tfpdf/" + relative.removesuffix(".json.gz")
            for number, content in enumerate(parts, start=1):
                suffix = f"_{number}" if len(parts) > 1 else ""
                files[f"{stem}{suffix}.json"] = content
            continue
        files["tfpdf/" + relative] = path.read_bytes()

    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    files[f"tf_predeploy_firewall-{version}.dist-info/METADATA"] = (
        f"Metadata-Version: 2.1\nName: tf-predeploy-firewall\nVersion: {version}\nLicense: MIT\n"
    ).encode()
    return files


def pyyaml_files() -> dict[str, bytes]:
    """Return PyYAML's Python source and license. Its optional C extension is not copied."""
    package = distribution("PyYAML")
    if package.version != PYYAML_VERSION:
        sys.exit(f"install PyYAML {PYYAML_VERSION} first; found {package.version}")
    files: dict[str, bytes] = {}
    for entry in package.files or []:
        if entry.parts[0] == "yaml" and entry.suffix == ".py":
            files[entry.as_posix()] = entry.read_binary()
        elif entry.name == "LICENSE":
            files["yaml/LICENSE"] = entry.read_binary()
    if "yaml/LICENSE" not in files:
        sys.exit("PyYAML's license was not found in the installed package")
    return files


def main() -> None:
    library = PLUGIN / "lib"
    shutil.rmtree(library, ignore_errors=True)
    for relative, content in {**scanner_files(), **pyyaml_files()}.items():
        target = library / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    shutil.copyfile(ROOT / "LICENSE", PLUGIN / "LICENSE")
    count = sum(1 for path in PLUGIN.rglob("*") if path.is_file())
    print(f"plugin folder written: {count} files")


if __name__ == "__main__":
    main()
