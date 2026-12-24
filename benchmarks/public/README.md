# Public benchmark

How this scanner, Checkov and Trivy do on Terraform that the maintainers of this scanner did
not write. The results are in [RESULTS.md](RESULTS.md).

## The Terraform

The files are the test cases of [KICS](https://github.com/Checkmarx/kics), an open-source
scanner by Checkmarx (Apache-2.0). Each KICS query comes with wrong examples, the resource to
report in each one, and correct examples. `run.py` downloads them from GitHub at a fixed
commit; nothing is copied into this repository. The AWS, Azure, Google Cloud and Kubernetes
queries are used, all of them, including subjects this scanner does not cover.

KICS itself is not scored: these are its own tests.

## Run it

Install Checkov and Trivy, and this scanner in `.venv`, then:

```sh
python benchmarks/public/run.py             # download the cases, run the three tools
python benchmarks/public/score.py --write   # update RESULTS.md and scores.json
python benchmarks/public/render.py <page>   # update the benchmark section of the website
```

`scores.json` lists, for every tool and every wrong example, the rules that caught it.
`TFPDF_SCANNER`, `CHECKOV` and `TRIVY` point at other builds of the tools.

## How a problem is counted

A tool catches a wrong example when one of its rules:

1. reports the resource KICS labels, or a resource that refers to it or that it refers to;
2. and reports nothing on any correct example of the same query.

A rule that also reports the correct examples does not tell right from wrong, so it does not
count. Every finding counts, whatever its severity and whether or not it blocks.

The wrong and the correct example can differ in more than the problem, so an unrelated rule can
pass this test by chance. The maintainers read the pairs that looked unrelated and listed the
ones that do not count in [rejected_matches.json](rejected_matches.json); under `*` are the rules
that never speak about a KICS subject. Open an issue if you disagree with one.

## Improving the scanner with it

The queries are split in two halves by a hash of their KICS id. `score.py --missed` lists
what the scanner misses in the "tuning" half only. The "control" half is scored and not read, so
its score shows whether a change helps on Terraform nobody looked at.

A rule is added because it describes a real problem, never to recognise an example.

## Limits

- The cases follow the subjects KICS chose. A tool that covers other subjects gets no credit.
- They are single configurations. They do not test what a pull request changes, such as an
  edit that makes Terraform destroy a database. The [comparison benchmark](../comparison/README.md)
  does, on cases written by the maintainers.
- Rule 2 is strict: one unrelated defect in a correct example can hide a rule that works.
- The maintainers of this scanner wrote the scoring.
- Trivy does not check Kubernetes resources written in Terraform.
