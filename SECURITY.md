# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Please do not open a public issue for a security problem.

Include the scanner version (`tf-predeploy-firewall --version`), how you run it (CLI, GitHub
Action, pre-commit) and the smallest input that shows the problem. Use synthetic credentials.

## What counts

- Code execution, path traversal or secret disclosure through a crafted Terraform file,
  plan file, configuration, rule pack or pull request.
- The scanner sending data somewhere the documentation does not say it does.
- A weakness in the release pipeline: workflows, the Action image, attestations.

A missed finding or a false positive is a bug, not a vulnerability: use the issue templates.

## Supported versions

Fixes land on the latest release and on `main`. The moving `v1` tag follows the latest
`1.x` release.

## What to expect

You get an acknowledgement, then a status update once the report is reproduced. Releases
are verifiable; see [Verify a release](docs/usage.md#verify-a-release).
