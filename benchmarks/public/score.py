"""Score every tool on the KICS cases, from the findings that run.py kept.

A problem is one Terraform example that KICS labels as wrong. A tool catches it when one of
its rules reports the labelled resource and stays silent on every correct example of the same
KICS query. A rule that also reports the correct examples does not tell the two apart.

That test is automatic, so a rule about something else can pass it by chance: the wrong and
the correct example may differ in more than the problem. Those pairs were read one by one and
are listed in rejected_matches.json, for every tool.

    python benchmarks/public/score.py                    # print the scores
    python benchmarks/public/score.py --write            # update RESULTS.md and scores.json
    python benchmarks/public/score.py --matches checkov  # the accepted (query, rule) pairs
    python benchmarks/public/score.py --missed           # what this scanner misses (tuning half)
"""

import hashlib
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKDIR = HERE / "workdir"
TOOL_NAMES = {"scanner": "This scanner", "checkov": "Checkov", "trivy": "Trivy"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def half_of(query_id):
    """Put each query in one of two halves, decided by its KICS id and nothing else.

    The scanner may be improved by reading the "tuning" half. The "control" half is only
    scored: if its score does not follow, the improvement only fits the examples we read.
    """
    return "tuning" if hashlib.sha256(query_id.encode()).digest()[0] % 2 == 0 else "control"


@dataclass
class Block:
    address: str
    first_line: int
    last_line: int
    text: str


def read_blocks(path):
    """The resource, data and module blocks of a file."""
    lines = path.read_text().splitlines()
    blocks, address, depth = [], None, 0
    for number, line in enumerate(lines, start=1):
        if depth <= 0:
            depth = 0
            opening = re.match(
                r'\s*(resource|data|module)\s+"?([\w-]+)"?(?:\s+"?([\w-]+)"?)?', line
            )
            if opening:
                kind, first, second = opening.groups()
                address = f"module.{first}" if kind == "module" else f"{first}.{second}"
                address = f"data.{address}" if kind == "data" else address
                first_line = number
        depth += line.count("{") - line.count("}")
        if address and depth <= 0 and "}" in line:
            text = "\n".join(lines[first_line - 1 : number])
            blocks.append(Block(address, first_line, number, text))
            address = None
    return blocks


def mentions(block, address):
    return re.search(rf"(?<![\w.-]){re.escape(address)}(?![\w-])", block.text) is not None


def labelled_blocks(blocks, label):
    """The block KICS labels, and the blocks that refer to it or that it refers to.

    KICS reports a group that can escalate its privileges on the group; another tool reports
    the policy attached to it. Both are right, so both count. The label is located by its
    line, because KICS often gives the "name" argument instead of the Terraform address.
    """
    for block in blocks[label["file"]]:
        if block.first_line <= label["line"] <= block.last_line:
            others = [other for file_blocks in blocks.values() for other in file_blocks]
            return [block] + [
                other
                for other in others
                if mentions(other, block.address) or mentions(block, other.address)
            ]
    return []


def rules_on_label(findings, blocks, label):
    """The rules that report the labelled resource, by address or by line."""
    accepted = labelled_blocks(blocks, label)
    addresses = {block.address for block in accepted}
    rules = set()
    for rule, file, line, resource in findings:
        in_block = line is not None and any(
            block in accepted and block.first_line <= line <= block.last_line
            for block in blocks.get(file, [])
        )
        if in_block or re.sub(r"\[[^]]*\]$", "", resource or "") in addresses:
            rules.add(rule)
    return rules


def load():
    cases = json.loads((WORKDIR / "cases.json").read_text())
    results = json.loads((WORKDIR / "findings.json").read_text())
    rejected = json.loads((HERE / "rejected_matches.json").read_text())
    return cases, results, rejected


def catches(cases, findings, rejected):
    """The rules that catch each wrong example: {case path: {rule, ...}}."""
    rules_on_correct_examples = defaultdict(set)
    for case in cases:
        if case["kind"] == "negative":
            for finding in findings.get(case["path"], []):
                rules_on_correct_examples[case["query"]].add(finding[0])
    caught = {}
    for case in cases:
        if case["kind"] == "positive":
            directory = WORKDIR / "trees" / case["path"]
            blocks = {path.name: read_blocks(path) for path in sorted(directory.glob("*.tf"))}
            ignored = rules_on_correct_examples[case["query"]].union(
                rejected.get("*", []), rejected.get(case["query"], [])
            )
            caught[case["path"]] = {
                rule
                for label in case["labels"]
                for rule in rules_on_label(findings.get(case["path"], []), blocks, label)
                if rule not in ignored
            }
    return caught


def table(title, groups, caught, tools):
    """One Markdown table: a row per group of wrong examples, a column per tool."""
    lines = [
        f"| {title} | Problems | " + " | ".join(TOOL_NAMES[tool] for tool in tools) + " |",
        "|---|---:|" + "---:|" * len(tools),
    ]
    for name, group in groups:
        cells = []
        for tool in tools:
            count = sum(bool(caught[tool][case["path"]]) for case in group)
            cells.append(f"{count} ({count / len(group):.0%})")
        lines.append(f"| {name} | {len(group)} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def grouped(problems, key, order=None):
    groups = defaultdict(list)
    for case in problems:
        groups[key(case)].append(case)
    return [(name, groups[name]) for name in order or sorted(groups) if groups[name]]


def report(cases, results, caught):
    tools = [tool for tool in TOOL_NAMES if tool in results]
    problems = [case for case in cases if case["kind"] == "positive"]
    versions = ", ".join(f"{TOOL_NAMES[tool]} {results[tool]['version']}" for tool in tools)
    crashes = ", ".join(
        f"{TOOL_NAMES[tool]} {len(results[tool]['crashed_cases'])}" for tool in tools
    )
    severe = [case for case in problems if case["severity"] in ("CRITICAL", "HIGH")]
    totals = [("All problems", problems), ("Critical and high severity", severe)]
    sections = [
        "<!-- Generated by benchmarks/public/score.py --write. Do not edit by hand. -->",
        "# Results on the public KICS cases",
        f"{len(problems)} wrong examples and {len(cases) - len(problems)} correct ones, from "
        f"{len({case['query'] for case in cases})} KICS queries. {versions}. "
        f"Cases a tool crashed on: {crashes}. See [README.md](README.md) for the method and limits.",
        table("Problems caught", totals, caught, tools),
        table(
            "By provider",
            grouped(problems, lambda case: case["query"].split("/")[0]),
            caught,
            tools,
        ),
        table(
            "By KICS severity",
            grouped(problems, lambda case: case["severity"], SEVERITIES),
            caught,
            tools,
        ),
        table("By KICS category", grouped(problems, lambda case: case["category"]), caught, tools),
        table(
            "By half",
            grouped(problems, lambda case: half_of(case["query_id"]), ("tuning", "control")),
            caught,
            tools,
        ),
    ]
    return "\n\n".join(sections) + "\n"


def print_matches(cases, results, caught, tool):
    matches = defaultdict(int)
    for case in cases:
        for rule in caught[tool].get(case["path"], ()):
            matches[case["query"], case["title"], rule] += 1
    for (query, title, rule), count in sorted(matches.items()):
        print(f"{query} | {title} | {rule} | {results[tool]['titles'][rule]} | {count}")


def print_missed(cases, caught):
    for case in cases:
        missed = case["kind"] == "positive" and not caught["scanner"][case["path"]]
        if missed and half_of(case["query_id"]) == "tuning":
            caught_by = [tool for tool in caught if caught[tool][case["path"]]]
            print(case["severity"], case["query"], case["example"], case["path"], *caught_by)


def main():
    cases, results, rejected = load()
    caught = {
        tool: catches(cases, results[tool]["findings"], rejected.get(tool, {})) for tool in results
    }
    if "--matches" in sys.argv:
        print_matches(cases, results, caught, sys.argv[sys.argv.index("--matches") + 1])
    elif "--missed" in sys.argv:
        print_missed(cases, caught)
    else:
        text = report(cases, results, caught)
        print(text)
        if "--write" in sys.argv:
            (HERE / "RESULTS.md").write_text(text)
            scores = {
                tool: {
                    "version": results[tool]["version"],
                    "caught": {
                        path: sorted(rules) for path, rules in caught[tool].items() if rules
                    },
                }
                for tool in caught
            }
            (HERE / "scores.json").write_text(json.dumps(scores, indent=1) + "\n")


if __name__ == "__main__":
    main()
