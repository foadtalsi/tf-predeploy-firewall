# Historical Go parity checks

[Back to CONTRIBUTING](../CONTRIBUTING.md)

Most tests run without Go. End-to-end CLI parity additionally needs Go 1.23 and a
binary from the historical revision used in CI. From an activated Python environment:

```sh
version=$(python -c 'import importlib.metadata as m; print(m.version("tf-predeploy-firewall"))')
go install -ldflags "-X main.version=$version" \
  github.com/foadtalsi/tf-predeploy-firewall/cmd/tf-predeploy-firewall@cf0bdd32d03866e3db023bd8223f848bfe89af8f
TFPDF_GO_BINARY="$(go env GOPATH)/bin/tf-predeploy-firewall" \
  pytest tests/test_cli_parity.py
```

Matching the version avoids unrelated SARIF differences. The test requiring the old
neighboring Go checkout still skips when that checkout is absent. The exact CI
commands live in [.github/workflows/ci.yml](../.github/workflows/ci.yml).

## Single-dash options

`tfpdf.cli.goflags` accepts Go-style single-dash long options (`-base-ref`) because workflows
written for the Go build used them. They still work in v1. New workflows should use the
double-dash form (`--base-ref`); the single-dash form is planned for removal in a future
major version and will be announced in the changelog first.
