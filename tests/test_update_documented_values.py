"""How the values an argument takes are read in a page of a provider's documentation."""

from __future__ import annotations

import importlib.util
from pathlib import Path

_PATH = Path(__file__).parent.parent / "tools" / "update_documented_values.py"
_SPEC = importlib.util.spec_from_file_location("update_documented_values", _PATH)
assert _SPEC is not None
assert _SPEC.loader is not None
tool = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tool)


def test_values_are_read_from_a_list() -> None:
    page = """
* `mode` - (Optional) How it runs. Valid values are `FAST` and
  `SLOW`. Defaults to `FAST`.
* `name` - (Required) Its name, for example `one of these`.
"""
    assert tool.values_of(page) == {"mode": ["FAST", "SLOW"]}


def test_a_name_described_twice_needs_two_lists() -> None:
    page = """
* `type` - (Required) Valid values: `A`, `B`.
* `type` - (Required) The type of the target.
"""
    assert tool.values_of(page) == {}


def test_names_of_arguments_are_not_values() -> None:
    page = """
* `first` - (Optional) One of `first` or `second` must be given.
* `second` - (Optional) The other one.
"""
    assert tool.values_of(page) == {}
