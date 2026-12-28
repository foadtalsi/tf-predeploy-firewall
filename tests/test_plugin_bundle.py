"""The Claude Code plugin carries the scanner's source: it must match this repository and run
with nothing installed."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "tf-predeploy-firewall"
sys.path.insert(0, str(ROOT / "tools"))

import build_plugin  # noqa: E402

RISKY = 'resource "aws_db_instance" "main" {\n  engine = "postgres-superfast"\n}\n'


def _tracked_files() -> list[Path]:
    return [
        path for path in PLUGIN.rglob("*") if path.is_file() and "__pycache__" not in path.parts
    ]


def _run(script: str, message: str, **extra: str) -> subprocess.CompletedProcess[str]:
    # -S leaves site-packages out, so an import that is not in the plugin fails here.
    return subprocess.run(
        [sys.executable, "-S", "-B", str(PLUGIN / script)],
        input=message,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", ""), **extra},
        timeout=120,
        check=False,
    )


@pytest.fixture
def risky_repository(tmp_path: Path) -> Path:
    def git(*arguments: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *arguments],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )

    git("init", "-q", "-b", "main")
    (tmp_path / "main.tf").write_text("# empty\n")
    git("add", "-A")
    git("commit", "-qm", "init")
    git("checkout", "-qb", "feature")
    (tmp_path / "main.tf").write_text(RISKY)
    git("commit", "-qam", "database")
    return tmp_path


def test_the_bundle_is_up_to_date() -> None:
    expected = build_plugin.scanner_files()
    library = PLUGIN / "lib"
    actual = {
        path.relative_to(library).as_posix(): path.read_bytes()
        for path in _tracked_files()
        if library in path.parents and path.relative_to(library).parts[0] != "yaml"
    }
    assert sorted(actual) == sorted(expected), "run: python tools/build_plugin.py"
    stale = [name for name in expected if actual[name] != expected[name]]
    assert not stale, "run: python tools/build_plugin.py"


def test_split_packs_lose_no_resource_type() -> None:
    for path in (build_plugin.PACKAGE / "schema").rglob("*.json.gz"):
        document = json.loads(build_plugin.gzip.decompress(path.read_bytes()))
        parts = [json.loads(part) for part in build_plugin.split_pack(document)]
        for title in build_plugin.BY_TYPE:
            merged: dict[str, object] = {}
            for part in parts:
                merged.update(part.get(title, {}))
            assert merged == document.get(title, {})


def test_the_plugin_folder_meets_the_directory_limits() -> None:
    files = _tracked_files()
    assert len(files) <= 512
    for path in files:
        if path.suffix == ".png":
            continue
        content = path.read_bytes()
        assert len(content) < 256 * 1024, path
        content.decode("utf-8")
        assert not path.is_symlink()


def test_the_plugin_downloads_nothing_and_leaves_out_the_forge_clients() -> None:
    for name in (".mcp.json", "hooks/hooks.json"):
        text = (PLUGIN / name).read_text()
        assert "uv" not in text and "pip" not in text
        assert "${CLAUDE_PLUGIN_ROOT}/" in text
    for path in (PLUGIN / "lib" / "tfpdf").rglob("*.py"):
        assert "api.github.com" not in path.read_text(encoding="utf-8"), path


def test_the_server_scans_from_the_bundle(risky_repository: Path) -> None:
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scan_terraform",
                "arguments": {"repo_dir": str(risky_repository)},
            },
        },
    ]
    completed = _run("server.py", "".join(json.dumps(message) + "\n" for message in messages))
    answers = [json.loads(line) for line in completed.stdout.splitlines()]
    version = build_plugin.tomllib.loads((ROOT / "pyproject.toml").read_text())["project"][
        "version"
    ]
    assert answers[0]["result"]["serverInfo"]["version"] == version, completed.stderr
    assert answers[1]["result"]["structuredContent"]["blocked"] is True


def test_the_hook_blocks_from_the_bundle(risky_repository: Path) -> None:
    event = {
        "cwd": str(risky_repository),
        "tool_input": {"file_path": str(risky_repository / "main.tf")},
    }
    completed = _run("hook.py", json.dumps(event))
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout)["decision"] == "block"


def test_the_hook_ignores_a_key_already_in_the_shell(risky_repository: Path) -> None:
    event = {
        "cwd": str(risky_repository),
        "tool_input": {"file_path": str(risky_repository / "main.tf")},
    }
    # A key would make the scan call this address, and warn.
    completed = _run(
        "hook.py",
        json.dumps(event),
        TFPDF_LICENSE_KEY="from-the-shell",
        TFPDF_LICENSE_API_BASE="http://127.0.0.1:9",
    )
    assert json.loads(completed.stdout)["decision"] == "block"
