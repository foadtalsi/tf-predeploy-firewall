"""The arguments judged on the public modules must be arguments these modules have."""

from __future__ import annotations

import pytest

from tfpdf.rules.recommended_settings import RECOMMENDED_SETTINGS
from tfpdf.rules.registry_settings import REGISTRY_MODULES, settings_of_registry_modules
from tfpdf.rules.unsafe_settings import UNSAFE_SETTINGS
from tfpdf.schema.signatures import registry_module


def _inputs(source: str) -> set[str]:
    releases = registry_module(source, "")
    assert releases is not None, source
    return {name for signature in releases.signatures for name in signature.inputs}


@pytest.mark.parametrize("source", REGISTRY_MODULES)
def test_every_renamed_argument_exists(source: str) -> None:
    renamed = REGISTRY_MODULES[source].renamed.values()
    first_names = {path.split(".")[0] for paths in renamed for path in paths}
    assert first_names <= _inputs(source)


def test_every_module_is_read_by_at_least_one_rule() -> None:
    tables = [
        *(settings for _, settings in UNSAFE_SETTINGS.values()),
        *RECOMMENDED_SETTINGS.values(),
    ]
    judged = {
        setting.resource_types[0].removeprefix("module:")
        for settings in tables
        for setting in settings_of_registry_modules(settings)
        if setting.path.split(".")[0] in _inputs(setting.resource_types[0].removeprefix("module:"))
    }
    assert judged == set(REGISTRY_MODULES)
