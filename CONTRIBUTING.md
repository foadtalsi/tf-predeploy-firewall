# Contributing

You can develop and test the core without a cloud account, license key, or access to
the hosted backend. Start with the [architecture guide](docs/architecture.md) if you
want to follow the code before making a change.

## Set up locally

Requirements: Git and Python 3.11–3.13, the versions tested in CI.

```sh
git clone https://github.com/foadtalsi/tf-predeploy-firewall.git
cd tf-predeploy-firewall
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
tf-predeploy-firewall --help
```

The editable install uses your source changes immediately. Tests use temporary Git
repositories, loopback HTTP servers, and mocked AWS calls. They do not require live
cloud credentials. Your environment must allow local loopback servers.

## Check a change

Run the relevant test file while developing, then the CI checks before submitting:

```sh
ruff check src tests benchmarks
ruff format --check src tests benchmarks
mypy
pytest
```

Use `ruff format src tests benchmarks` to apply formatting. For example, run
`pytest tests/test_engine.py` after changing engine behavior. Include a regression
case for the bug you fix, with a minimal Terraform example and expected finding.

## Change a rule

1. Read the relevant entry in `src/tfpdf/ruledef/rules.py` and its explanation in
   [docs/rules.md](docs/rules.md).
2. Change the declarative definition or the specialized detector under
   `src/tfpdf/rules/`. Keep rule IDs stable: baselines and integrations depend on them.
3. Test both a risky example and a similar safe example. For exact fixes, check the
   replacement text and source range, including indentation. Add the same examples to the
   rule's case under `benchmarks/cases` as a positive and a near miss, then run
   `python benchmarks/score.py --write` and commit `benchmarks/RESULTS.md`; see
   [docs/benchmark.md](docs/benchmark.md). A new rule starts with `maturity="experimental"`.
4. Update the category help beside the rule, then regenerate its reference:

   ```sh
   pytest tests/test_report_parity.py --update-docs
   ```

5. Review the generated diff and rerun tests without `--update-docs`.

`docs/rules.md` is generated; edit its source definitions rather than the Markdown.
Files under `tests/data/` include frozen historical Go outputs. Do not regenerate
expected results from the implementation under test simply to make a failure pass.
Document intentional behavior changes and independently verify new expectations.

## Historical Go parity checks

The scanner was ported from Go. A few tests compare it with the original binary; they skip
when no Go binary is configured, and CI runs them on `main`, weekly and on demand, not on
pull requests. You only need them when changing behavior that the port had to match. See
[docs/go-parity.md](docs/go-parity.md).

The separate ForceNew extractor is Go tooling, not the scanner runtime. If you edit
it, run `gofmt`, `go vet ./...`, and `go test ./...` from
`tools/forcenew-extractor`.

## Refresh the embedded lists

Before a release, with Terraform installed:

- `python tools/update_iam_actions.py`: the IAM actions AWS publishes;
- `python tools/update_documented_values.py AWS_DIRECTORY GOOGLE_DIRECTORY`: the values the
  documentation lists for each argument. It takes `--answers` too;
- `python tools/update_documented_needs.py SCHEMAS AWS_DIRECTORY AZURE_DIRECTORY GOOGLE_DIRECTORY`:
  what the documentation says an argument needs, or is only for. It takes `--answers` too;
- `python tools/update_signatures.py`: the arguments of data sources and `provider` blocks, and
  the inputs and outputs of the most used registry modules. Give it `--answers` too, or the values
  each argument accepts are lost.

## Keep changes readable

Write documentation, comments, and docstrings in English. Describe what a function
returns, its side effects, or an important assumption; do not repeat its name in a
paragraph. Put long explanations in a guide and keep useful context near the code.
Prefer direct code and clear names over unnecessary wrappers or abstractions.

A pull request should explain the problem, resulting behavior, and checks run. For
false positives, include a small reproducible configuration, scanner version, and
provider constraint. Use synthetic credentials in examples and test fixtures.
