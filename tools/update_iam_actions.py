"""Refresh the list of IAM actions the scanner knows.

AWS publishes every action of every service at https://servicereference.us-east-1.amazonaws.com/.
This script writes them to `src/tfpdf/rules/iam_actions/`, one line per service, in files small
enough for the plugin directory. Run it before a release:

    python tools/update_iam_actions.py

then update `LIST_DATE` in `src/tfpdf/rules/iam_actions/__init__.py`.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

INDEX_URL = "https://servicereference.us-east-1.amazonaws.com/"
TARGET = Path(__file__).resolve().parent.parent / "src" / "tfpdf" / "rules" / "iam_actions"
MAX_FILE_BYTES = 200 * 1024
#: Fewer than this means the download went wrong, not that AWS removed actions.
FEWEST_ACTIONS = 20_000


def _read_json(url: str) -> object:
    with urllib.request.urlopen(url, timeout=30) as response:
        return json.load(response)


def _service_line(entry: dict[str, str]) -> str:
    document = _read_json(entry["url"])
    assert isinstance(document, dict)
    names = sorted(action["Name"] for action in document.get("Actions", []))
    return f"{entry['service']}: {' '.join(names)}\n"


def main() -> None:
    index = _read_json(INDEX_URL)
    assert isinstance(index, list)
    with ThreadPoolExecutor(max_workers=12) as pool:
        lines = sorted(pool.map(_service_line, index))
    count = sum(len(line.split()) - 1 for line in lines)
    if count < FEWEST_ACTIONS:
        sys.exit(f"only {count} actions were downloaded; nothing was written")

    parts = [""]
    for line in lines:
        if len(parts[-1]) + len(line) > MAX_FILE_BYTES:
            parts.append("")
        parts[-1] += line
    for old in TARGET.glob("actions_*.txt"):
        old.unlink()
    for number, part in enumerate(parts, start=1):
        (TARGET / f"actions_{number}.txt").write_text(part, encoding="utf-8")
    print(f"{count} actions of {len(lines)} services written to {len(parts)} files")


if __name__ == "__main__":
    main()
