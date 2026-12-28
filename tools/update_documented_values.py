"""Refresh the values the documentation of the AWS and Google providers lists for an argument.

Run it before a release, with a checkout of the documentation of each provider:

    python tools/update_documented_values.py AWS_DIRECTORY GOOGLE_DIRECTORY [--answers DIRECTORY]

Each directory is `website/docs/r` of the provider's repository. Azure is left out: most of its
arguments do not read the case of a value. `--answers` gives the files `update_signatures.py` takes
too: the arguments whose case the provider does not read are left out.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
from pathlib import Path

TARGET = (
    Path(__file__).resolve().parent.parent
    / "src/tfpdf/schema/documented_values/documented_values.json.gz"
)

#: "* `name` - (Optional) ...", up to the next argument, title, example or empty line.
_ARGUMENT = re.compile(r"^ *[*-] `(\w+)`((?:.|\n(?! *[*-] `|#| *\n|```))*)", re.MULTILINE)
_LIST_OF_VALUES = re.compile(
    r"\b(?:(?:valid|possible|allowed|supported|accepted|available|permitted)(?: \w+){0,3}?"
    r" (?:values?|options?|types?)(?: for this \w+)?(?: \w+)? ?(?:are|is|includes?|:)"
    r"|(?:must|can|should|may) be (?:either|one of|any of|set to one of)"
    r"|one of(?: the following)?|either)[: ]",
    re.IGNORECASE,
)
#: Sentences that name values without giving all of them, or that name other arguments.
_NOT_A_LIST = re.compile(
    r"e\.g\.|for example|such as|conflict|must be specified|at least|exactly", re.IGNORECASE
)
_QUOTED = re.compile(r'`"?([^`"\s][^`"]*?)"?`|"([A-Za-z][\w.:/ -]*)"')
_VALUE = re.compile(r"[A-Za-z][\w.:/-]*")


def _values_in(description: str) -> set[str]:
    """The values a description lists, or nothing when one of them is not a plain value."""
    for sentence in re.split(r"(?<=[.;)]) (?=[A-Z`])", re.sub(r"\s+", " ", description)):
        start = _LIST_OF_VALUES.search(sentence)
        if start is None or _NOT_A_LIST.search(sentence):
            continue
        listed = {first or second for first, second in _QUOTED.findall(sentence[start.end() - 1 :])}
        if len(listed) > 1:
            return listed if all(_VALUE.fullmatch(value) for value in listed) else set()
    return set()


def values_of(page: str) -> dict[str, list[str]]:
    """The values of each argument of a page, by its name.

    A page does not say in which block an argument is. A name described several times is kept only
    when every description lists values.
    """
    descriptions: dict[str, list[set[str]]] = {}
    for name, description in _ARGUMENT.findall(page):
        descriptions.setdefault(name, []).append(_values_in(description))
    found = {}
    for name, lists in descriptions.items():
        listed = set().union(*lists)
        if all(lists) and not listed & (set(descriptions) | {"true", "false"}):
            found[name] = sorted(listed)
    return found


def _read_in_any_case(answers: Path | None, provider: str) -> set[tuple[str, str]]:
    """The types and the arguments whose case the provider does not read."""
    if answers is None:
        return set()
    document = json.loads(gzip.decompress((answers / f"{provider}.json.gz").read_bytes()))
    return {
        (type_, argument.rpartition(".")[2])
        for type_, known in document["resource"].items()
        for argument in known["any_case"]
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("aws", type=Path)
    parser.add_argument("google", type=Path)
    parser.add_argument("--answers", type=Path, help="a directory of <provider>.json.gz files")
    arguments = parser.parse_args()
    documented = {}
    for provider in ("aws", "google"):
        in_any_case = _read_in_any_case(arguments.answers, provider)
        for page in sorted(getattr(arguments, provider).glob("*.markdown")):
            type_ = f"{provider}_{page.name.partition('.')[0]}"
            values = {
                name: listed
                for name, listed in values_of(page.read_text(encoding="utf-8")).items()
                if (type_, name) not in in_any_case
            }
            if values:
                documented[type_] = values
    content = json.dumps({"resources": documented}, sort_keys=True, separators=(",", ":")).encode()
    TARGET.parent.mkdir(exist_ok=True)
    # Without a timestamp, unchanged content gives an unchanged file.
    TARGET.write_bytes(gzip.compress(content, 9, mtime=0))
    print(f"{len(documented)} types, {sum(map(len, documented.values()))} arguments")


if __name__ == "__main__":
    main()
