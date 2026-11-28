## Problem

<!-- What is wrong or missing, and for whom. -->

## Resulting behavior

<!-- What the scanner does differently now. -->

## Checks run

- [ ] `ruff check src tests benchmarks` and `ruff format --check src tests benchmarks`
- [ ] `mypy`
- [ ] `pytest`
- [ ] Rule change: positive and near miss added to `benchmarks/cases`, `python benchmarks/score.py --write` run, `docs/rules.md` regenerated
- [ ] Examples and fixtures use synthetic credentials
