"""Refresh what the documentation of the providers says an argument needs, or is only for.

Run it before a release, with a checkout of the documentation of each provider and their schemas:

    terraform providers schema -json > schemas.json
    python tools/update_documented_needs.py schemas.json AWS_DIRECTORY AZURE_DIRECTORY GOOGLE_DIRECTORY
        [--answers DIRECTORY]

Each directory is `website/docs/r` of the provider's repository. "Required when `type` is `CUSTOM`"
is kept when the whole sentence is understood, and when the schema has one block that holds both
arguments. Anything else is left out: a condition half read would be a false alarm. `--answers`
gives the files `update_signatures.py` takes too: what `terraform validate` refuses is left out.
"""

from __future__ import annotations

import argparse
import gzip
import json
import re
from collections.abc import Iterator
from contextlib import suppress
from pathlib import Path
from typing import Any, NamedTuple

from tfpdf.hcl.diagnostics import HCLParseError
from tfpdf.parser import Resource, parse_file
from tfpdf.rules.documented_needs import missed
from tfpdf.rules.documented_ranges import numbers
from tfpdf.schema.signatures import DocumentedNeed

TARGET = (
    Path(__file__).resolve().parent.parent
    / "src/tfpdf/schema/documented_needs/documented_needs.json.gz"
)
PROVIDERS = ("aws", "azurerm", "google")

#: Arguments the documentation calls required, and that the cloud creates without.
_CREATED_WITHOUT = {
    ("aws_cognito_user_pool", "number_attribute_constraints"),
    ("aws_cognito_user_pool", "string_attribute_constraints"),
    # Only the destruction fails.
    ("aws_db_instance", "final_snapshot_identifier"),
    ("azurerm_mssql_database", "storage_account_access_key"),
    ("azurerm_mssql_database", "storage_endpoint"),
}

Block = dict[str, Any]


class Condition(NamedTuple):
    #: "needed" when the argument is required then, "only" when it is refused otherwise, "refused"
    #: when it is refused then, "apart" when it does not go with the others.
    kind: str
    argument: str
    #: The argument it depends on, or the several ones of "apart".
    others: tuple[str, ...]
    #: The values of the other argument, or none when setting it is enough.
    values: tuple[str, ...] = ()


# --- sentences ------------------------------------------------------------

#: "* `name` - (Optional) ..." and the notes under it, up to the next argument, title or rule.
_ARGUMENT = re.compile(r"^ *[*-] `(\w+)`((?:.|\n(?! *[*-] `|#|```|---))*)", re.MULTILINE)
_KIND_OF_THING = (
    r"(?:arguments?|attributes?|fields?|parameters?|property|properties|values?|blocks?)"
)
_NAME = r"`(?:[a-z]\w*)`"
_VALUE = r"""(?:`"?[\w.:/, -]+?"?`|"[\w.:/-]+"|\b(?:true|false)\b)"""
_THE = rf"(?:the |your |an? |any of |one of )*(?:{_KIND_OF_THING} (?:of )?)?"
_IS = (
    r"(?: field| argument| attribute| parameter| property| value| block)?(?: is| are| has been|)"
    r" ?(?:set to|set as|either|one of|equal to|equals|includes|configured (?:as|to|with)|of type"
    r"|of|=)?(?: either| one of| any of| a value of| the value)?:? "
)


def _several(one: str) -> str:
    return rf"{one}(?:(?:, or |, and |, | or | and |/| and/or ){one})*"


_LIST = rf"(?P<values>{_several(_VALUE)})"
_SET = r"(?:is|are|has been|have been) (?:also )?(?:set|specified|provided|configured|defined|used|present)"
_IF = r"(?:if|when|with|for|where|in case)(?: (?:and only )?(?:if|when))? "
_OTHER = r"(?P<other>`[a-z]\w*`|[a-z]\w*)"
_WHEN = (
    rf"(?:{_THE}{_OTHER}{_IS}{_LIST}"
    rf"|{_THE}(?P<set>{_NAME})(?: {_KIND_OF_THING})? {_SET}"
    rf"|{_THE}{_LIST.replace('<values>', '<values_before>')}"
    rf" (?P<named_after>[A-Za-z]\w*(?: [a-z]+)?))"
)
_THIS = (
    rf"(?:(?:this|the|it)?(?: \w+)?(?: ?{_KIND_OF_THING})? ?(?:`(?P<about>\w+)` )?"
    rf"(?:{_KIND_OF_THING} )?)"
)
_OTHERWISE = (
    r"(?P<otherwise>,?;?(?: -)?(?: and| but)? (?:must not|cannot|do not|not)[\w ]* otherwise)?"
)
_REQUIRED = (
    r"(?:is |are )?(?:also |only )?"
    r"(?:(?:a )?required|must be (?:set|specified|provided|configured|given)|mandatory)"
)
_NOT_WITH = (
    r"(?:cannot|can't|can not|must not|may not) be "
    r"(?:set|used|specified|combined|provided|configured|defined)"
)
_FORMS = {
    "needed": rf"{_THIS}{_REQUIRED} {_IF}{_WHEN}{_OTHERWISE}",
    "only": (
        rf"{_THIS}(?:is |are )?(?:(?:currently )?only (?:valid|supported|allowed|available|permitted)"
        rf"|(?:can|may|must) only be (?:set|used|specified|configured|provided|enabled)"
        rf"|only be (?:set|used|specified)"
        rf"|(?:can|must) be (?:set|used|specified) only"
        rf"|must (?:only )?and can only be specified) {_IF}{_WHEN}"
    ),
    "refused": rf"{_THIS}{_NOT_WITH} {_IF}{_WHEN}",
    "apart": (
        rf"{_THIS}(?:(?:{_NOT_WITH}|not compatible|incompatible|mutually exclusive)"
        rf"(?: together| at the same time| in combination)? (?:with|as)|conflicts with) "
        rf"{_THE}(?P<apart>{_several(_NAME)})(?: {_KIND_OF_THING})?"
    ),
}
_READ = {kind: re.compile(form, re.IGNORECASE) for kind, form in _FORMS.items()}


def _sentences(description: str) -> Iterator[str]:
    text = re.sub(r"[~!-]> ?\*\*[^*]*\*\*:?|\*\*Note:?\*\*:?|<a [^>]*></a>|\s+", " ", description)
    # "(Optional, Required if ...)" and "(Required when ...)" are sentences of their own.
    for inside in re.findall(r"\(((?:Optional|Required)[^()]*)\)", text):
        yield re.sub(r"^(?:Optional)[,;.] *", "", inside).strip(" .")
    text = re.sub(r"\((?:Optional|Required)[^()]*\)", " ", text)
    for sentence in re.split(r"(?<=[.;])\s+(?=[A-Z`])", text):
        yield sentence.strip(" .;-,")


def _names(written: str | None) -> tuple[str, ...]:
    return tuple(re.findall(r"`(\w+)`", written or ""))


def _values(written: str | None) -> tuple[str, ...]:
    return tuple(value.strip("`\"' ") for value in re.findall(_VALUE, written or ""))


def _conditions(argument: str, sentence: str) -> Iterator[Condition]:
    for kind, form in _READ.items():
        read = form.fullmatch(sentence)
        if read is None:
            continue
        found = {name: text for name, text in read.groupdict().items() if text}
        about = found.get("about", argument)
        if "apart" in found:
            yield Condition(kind, about, _names(found["apart"]))
            return
        # "for the `JWT` authorizer type" names authorizer_type.
        after = found.get("named_after", "").lower().replace(" ", "_")
        other = (found.get("other") or found.get("set") or after).strip("`")
        values = _values(found.get("values") or found.get("values_before"))
        yield Condition(kind, about, (other,), values)
        if "otherwise" in found:
            yield Condition("only", about, (other,), values)
        return


#: A default that depends on another argument is not read.
_DEFAULT = re.compile(
    r"\bdefaults?(?: to| value is| is|:) [`\"]+([\w.:-]+)[`\"]+(?! (?:if|when|unless|for)\b)",
    re.IGNORECASE,
)
_NUMBER = r"`?(-?\d[\d,]*)`?"
_RANGE = re.compile(
    rf"(?:between|from) {_NUMBER} (?:and|to) {_NUMBER}(?: (?:inclusive|days|seconds|minutes))?"
    r"(?: ?\(inclusive\)|, inclusive)?",
    re.IGNORECASE,
)
_LOWEST = re.compile(
    rf"\bminimum(?: value)?(?: of|:| is)? {_NUMBER}(?=[.,;]| and|$)", re.IGNORECASE
)
_HIGHEST = re.compile(
    rf"\bmaximum(?: value)?(?: of|:| is)? {_NUMBER}(?=[.,;]| and|$)", re.IGNORECASE
)
#: What makes a range hold for some cases only, or not be about the number itself.
_NOT_ALWAYS = re.compile(
    r"octal|\bif\b|\bwhen\b|\bdepend|\bunless|\bexcept|\bfor (?!example)|; or|, or|\bor \d|\bmultiple"
    r"|special|unlimited|disable|null|characters|items|e\.g\.",
    re.IGNORECASE,
)


def defaults_of(page: str) -> dict[str, str]:
    """The default value of each argument, when all its descriptions give the same one."""
    found: dict[str, set[str]] = {}
    for argument, description in _ARGUMENT.findall(page):
        written = _DEFAULT.search(re.sub(r"\s+", " ", description))
        found.setdefault(argument, set()).add(written[1] if written else "")
    return {name: next(iter(given)) for name, given in found.items() if len(given) == 1}


def _range_in(description: str) -> tuple[int, int] | None:
    text = re.sub(r"\s+", " ", description)
    if _NOT_ALWAYS.search(text):
        return None
    ranges = _RANGE.findall(text)
    if not ranges and _LOWEST.search(text) and _HIGHEST.search(text):
        ranges = [(_LOWEST.findall(text)[0], _HIGHEST.findall(text)[0])]
    if len(ranges) != 1:
        return None
    lowest, highest = (int(written.replace(",", "")) for written in ranges[0])
    return (lowest, highest) if lowest < highest else None


def ranges_of(page: str) -> dict[str, tuple[int, int]]:
    """The range of each argument, when all its descriptions give the same one."""
    found: dict[str, set[tuple[int, int] | None]] = {}
    for argument, description in _ARGUMENT.findall(page):
        found.setdefault(argument, set()).add(_range_in(description))
    return {
        name: read
        for name, given in found.items()
        if len(given) == 1 and (read := next(iter(given))) is not None
    }


def conditions_of(page: str) -> set[Condition]:
    """The conditions of a page.

    A page does not say in which block an argument is. A condition is kept only when every
    description of the argument gives it.
    """
    descriptions: dict[str, list[set[Condition]]] = {}
    for argument, description in _ARGUMENT.findall(page):
        found = {
            condition
            for sentence in _sentences(description)
            for condition in _conditions(argument, sentence)
            if condition.argument not in condition.others
        }
        descriptions.setdefault(argument, []).append(found)
    return set().union(*(set.intersection(*found) for found in descriptions.values()))


_EXAMPLE = re.compile(r"^```(?:terraform|hcl)\n(.*?)^```", re.DOTALL | re.MULTILINE)


# --- where the arguments are ----------------------------------------------


def _blocks(block: Block, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Block]]:
    held = block.get("block_types") or {}
    yield path, {**(block.get("attributes") or {}), **held}
    for name, inner in held.items():
        if len(path) < 6:
            yield from _blocks(inner["block"], (*path, name))


def places_of(block: Block, condition: Condition) -> list[tuple[str, ...]]:
    """The blocks that hold the argument, when each one also holds the others.

    An argument that is in one block only may depend on one around it: `endpoint_type`, for a
    `vpc_id` inside `endpoint_details`. An argument the provider fills in is never missing.
    """
    held = dict(_blocks(block))
    places = [path for path, inner in held.items() if condition.argument in inner]
    is_around = len(places) == 1 and condition.kind != "apart"
    for path in places:
        around = [path[:depth] for depth in range(len(path) + 1)] if is_around else [path]
        if not all(any(other in held[outer] for outer in around) for other in condition.others):
            return []
        if condition.kind == "needed" and held[path][condition.argument].get("computed"):
            return []
    return places


# --- against the examples -------------------------------------------------


def _examples(directory: Path) -> Iterator[Resource]:
    """Every resource the documentation writes as an example."""
    for page in sorted(directory.glob("*.markdown")):
        for example in _EXAMPLE.findall(page.read_text(encoding="utf-8")):
            # Some examples are not whole: "..." stands for the rest.
            with suppress(HCLParseError):
                yield from parse_file("example.tf", example.encode())


def _ranges_by_path(block: Block, ranges: dict[str, tuple[int, int]]) -> dict[str, tuple[int, int]]:
    """The ranges of the arguments that are numbers everywhere in the resource."""
    kinds: dict[str, set[str]] = {}
    held = dict(_blocks(block))
    for names in held.values():
        for name, described in names.items():
            kinds.setdefault(name, set()).add(json.dumps(described.get("type")))
    return {
        ".".join((*path, name)): ranges[name]
        for path, names in held.items()
        for name in names
        if name in ranges and kinds[name] == {'"number"'}
    }


def _is_refused_by_the_provider(
    known: dict[str, Any], place: tuple[str, ...], condition: Condition
) -> bool:
    path = ".".join(place)
    if condition.kind in ("apart", "refused") and not condition.values:
        refused = known.get("excluded", {}).get(path, {})
        return all(
            other in refused.get(condition.argument, ())
            or condition.argument in refused.get(other, ())
            for other in condition.others
        )
    if condition.kind == "needed" and not condition.values:
        other = ".".join((*place, *condition.others))
        return condition.argument in known.get("needs", {}).get(other, ())
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("schemas", type=Path)
    for provider in PROVIDERS:
        parser.add_argument(provider, type=Path)
    parser.add_argument("--answers", type=Path, help="a directory of <provider>.json.gz files")
    arguments = parser.parse_args()
    schemas = json.loads(arguments.schemas.read_text(encoding="utf-8"))
    schemas = schemas.get("provider_schemas", schemas)
    documented: dict[str, list[DocumentedNeed]] = {}
    ranges: dict[str, dict[str, tuple[int, int]]] = {}
    for provider in PROVIDERS:
        types = schemas[f"registry.terraform.io/hashicorp/{provider}"]["resource_schemas"]
        answers = {}
        if arguments.answers is not None:
            written = (arguments.answers / f"{provider}.json.gz").read_bytes()
            answers = json.loads(gzip.decompress(written))["resource"]
        directory = getattr(arguments, provider)
        for page in sorted(directory.glob("*.markdown")):
            type_ = f"{provider}_{page.name.partition('.')[0]}"
            if type_ not in types:
                continue
            text = page.read_text(encoding="utf-8")
            limits = _ranges_by_path(types[type_]["block"], ranges_of(text))
            refused = answers.get(type_, {}).get("ranges", {})
            ranges[type_] = {path: limit for path, limit in limits.items() if path not in refused}
            defaults = defaults_of(text)
            for condition in sorted(conditions_of(text)):
                if (type_, condition.argument) in _CREATED_WITHOUT:
                    continue
                for place in places_of(types[type_]["block"], condition):
                    if not _is_refused_by_the_provider(answers.get(type_, {}), place, condition):
                        kind, argument, others, values = condition
                        need = DocumentedNeed(
                            kind,
                            [*place],
                            argument,
                            [*others],
                            [*values],
                            defaults.get(others[0], "") if values else "",
                        )
                        documented.setdefault(type_, []).append(need)
        # A condition the documentation breaks in its own examples is not one.
        for resource in _examples(directory):
            for need in list(documented.get(resource.type, ())):
                if any(missed(resource, need)):
                    print("broken by an example:", resource.type, *need)
                    documented[resource.type].remove(need)
                    without_default = need._replace(default="")
                    if need.default and not any(missed(resource, without_default)):
                        documented[resource.type].append(without_default)
            for path, written in numbers(resource):
                lowest, highest = ranges.get(resource.type, {}).get(path, (written, written))
                if not lowest <= written <= highest:
                    print("broken by an example:", resource.type, path, written)
                    del ranges[resource.type][path]
    documented = {type_: needs for type_, needs in documented.items() if needs}
    ranges = {type_: limits for type_, limits in ranges.items() if limits}
    content = json.dumps(
        {"resources": documented, "ranges": ranges}, sort_keys=True, separators=(",", ":")
    ).encode()
    TARGET.parent.mkdir(exist_ok=True)
    # Without a timestamp, unchanged content gives an unchanged file.
    TARGET.write_bytes(gzip.compress(content, 9, mtime=0))
    print(f"{len(documented)} types, {sum(map(len, documented.values()))} conditions")
    print(f"{len(ranges)} types, {sum(map(len, ranges.values()))} ranges")


if __name__ == "__main__":
    main()
