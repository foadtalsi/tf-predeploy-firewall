# Changelog

Notable changes to the scanner. Historical entries describe behavior at the time of
release; see the [usage guide](docs/usage.md) for current behavior.

## At a glance

| Version | Date | In one line |
|---|---|---|
| v1.22.0 | 2026-12-28 | Twenty-one experimental rules for what `terraform validate` or the apply refuses: values, arguments that need or exclude each other, resources that do not go together; faster scans of large repositories |
| v1.21.0 | 2026-12-28 | Fourteen experimental rules for mistakes public repositories had to repair, and no more false blocks on Terragrunt projects and on modules under `.terraform` |
| v1.20.0 | 2026-12-26 | Reports name what to fix first, long pull request comments are posted, fewer false blocks after reading the findings of 64 public repositories |
| v1.19.0 | 2026-12-25 | Far fewer false blocks: guarded `[0]` reads, public values in `.tfvars`, references to a secret, folders shared between modules |
| v1.18.0 | 2026-12-25 | `--provider-upgrade` reports what a provider upgrade breaks, rules shared between the repositories of an organization, templates with `~` read |
| v1.17.0 | 2026-12-24 | 157 more recommended settings, public AWS modules read by the rules on AWS settings, six new experimental rules, false positives and misreadings fixed |
| v1.16.0 | 2026-12-24 | 160 recommended settings that never block, a public benchmark against Checkov and Trivy, JSON syntax read by every rule, seven more rules block, a pull request cannot change its own settings |
| v1.15.0 | 2026-12-23 | 38 more experimental rules (weak settings, far-reaching grants, values the cloud refuses, unknown IAM actions), current AWS, Azure and Cloudflare schemas, valid code no longer blocked, a crash fixed |
| v1.14.0 | 2026-12-22 | 38 experimental rules (data loss, open access, what Terraform and AWS refuse), computed values and local modules read, credentials in backends, far fewer false blocks |
| v1.13.0 | 2026-12-21 | MCP server checks the whole branch like CI does, exact fixes, `explain_rule`, Claude Code plugin with an after-edit hook; 14 experimental AWS rules |
| v1.12.0 | 2026-12-15 | 31 new rules for AI-written AWS Terraform: apply failures, wiring that drops events, wider access, typo-aware hallucination checks (100% precision/recall) |
| v1.11.0 | 2026-12-08 | 18 new structural, hallucinated-resource, IAM/OIDC/API Gateway, WAF Classic, and logical networking/S3/Aurora/Backup rules (100% precision/recall) |
| v1.10.0 | 2026-12-07 | 19 new AI-generated Terraform bug, cross-resource graph, and schema constraint (`deprecated`/`ConflictsWith`) rules (100% precision/recall benchmark) |
| v1.9.4 | 2026-12-07 | Official MCP Registry publication via public `ghcr.io` OCI image (`io.modelcontextprotocol.server.name` label) |
| v1.9.3 | 2026-12-07 | Official MCP Registry manifest (`server.json`), `tf-predeploy-firewall mcp` subcommand for `uvx`, PyPI & MCP Registry automated release |
| v1.9.2 | 2026-12-07 | Security audit hardening (16 bypasses fixed), `--format json`, fix re-parse validation, removed AWS `--cloud-read-access` / `boto3` |
| v1.9.1 | 2026-12-03 | Examples and tests no longer block; secrets judged by value; whole policies read; HCL for-expression newlines |
| v1.9.0 | 2026-12-03 | Values from `terraform.tfvars`, `*.auto.tfvars` and local module calls; fuzzed readers |
| v1.8.0 | 2026-12-02 | Security hardening: hostile file names, MCP, ignore and constraint bypasses, signed online packs |
| v1.7.0 | 2026-12-02 | Kubernetes, Helm and Cloudflare packs and rules; nested arguments checked at every depth and inside objects |
| v1.6.0 | 2026-11-29 | Contextual severity, 12 production rules, far fewer false positives, offline signed packs, EU or own-model auto-fix, MCP server |
| v1.5.1 | 2026-11-26 | Credentials in provider blocks, fewer credential false positives, nested attribute checks |
| v1.5.0 | 2026-11-22 | Google Cloud: embedded pack, `google-beta` routing, eight experimental rules |
| v1.4.0 | 2026-11-02 | Cloud read access rates ForceNew and plan destroys by what the resource holds |
| v1.3.1 | 2026-09-19 | Patch release; see below |
| v1.3.0 | 2026-09-13 | See below |
| v1.2.x | 2026-08-24 to 2026-09-06 | Fail-closed analysis, benchmark and rule maturity, release attestations |

## [Unreleased]

## [v1.22.0] - 2026-12-28

### Added

- The scanner now knows, for every argument of the resource types and data sources it covers, its
  kind (text, number, list, block), whether it is required, the values, numbers, lengths and
  characters the provider accepts, and which arguments exclude or need each other. They come from
  the providers' schemas and from what each provider answers to `terraform validate`.
- Twenty-one experimental rules, which report and never block, for what Terraform, a provider or a
  cloud refuses:
  - `value_not_accepted`: `retention_in_days = 45`, `type = "RollingUpdates"`, a name that is too long or
    holds a character the provider refuses;
  - `combination_not_accepted`: arguments that exclude each other, or one without the one it needs;
  - `block_written_twice`: a second block where the provider takes one;
  - `attribute_misread`: an attribute read that the variable, local or resource does not have;
  - `unknown_resource_type`: a resource type or data source the provider does not have;
  - `module_argument_type`: a value of the wrong kind given to a module of the repository;
  - `module_provider_refused`: a module that is not given a provider it needs, or one that configures
    its own provider and is repeated or given another;
  - `wrong_identifier`: an argument given the identifier of another thing, such as
    `subnet_id = aws_vpc.main.id`, or a name where an ARN is expected. `terraform validate` accepts
    these, and the apply fails;
  - `refused_at_apply`: about two hundred settings that `terraform validate` accepts and the apply
    refuses, such as a number in the environment of an ECS container, a stream without its view type,
    a PostgreSQL size of another edition, or a policy statement without a resource. It reads the
    JSON documents of ECS tasks, IAM policies, state machines, image lifecycles and event rules,
    and compares a value with those the documentation of AWS and Google lists: `postgres_14`
    instead of `POSTGRES_14`. It also knows about 750 conditions written in the documentation of
    AWS, Azure and Google: an argument required when another has some value, or one that is only
    for some values, such as a `throughput` on a volume that is not `gp3`, and a hundred ranges of
    numbers;
  - `linked_resources_refused`: two resources that name each other and do not go together. A Lambda
    function with a role only EC2 may use, an HTTP listener on a network load balancer, a machine in
    another region than its subnet, a certificate used before it is validated. It also reports what
    is missing beside a resource: a bucket that receives the logs of CloudTrail without a policy, a
    bucket opened to everyone while its public access is still blocked, a notification created
    before the permission it needs;
  - `function_argument_type`, `function_value_refused` and `expression_refused`: a function called with
    what it does not take, or an operation Terraform cannot compute;
  - `known_after_apply`: a `count` or `for_each` that depends on a value known only after the apply;
  - `invalid_variable_type`, `default_refused_by_validation`, `invalid_version_constraint`,
    `provider_chosen_by_value`, `terraform_block_refused`, `backend_refused` and `missing_file`.
- Base packs for the small providers `archive`, `azuread`, `cloudinit`, `local`, `null`, `random`,
  `time` and `tls`, and for `terraform_data`.

### Changed

- Large repositories are scanned faster, most of all those whose modules are called many times: the
  rules that only read how a file is written no longer run again for each call.
- `iam_example_account_id` reports an example account once per resource, however many times the
  resource names it.

### Fixed

- `undeclared_reference` accepts an attribute of an instance inside `try` or `can`, which Terraform
  replaces by the next value, and reports a missing resource of the small providers.
- `unknown_count_expression` accepts a `count` that reads a data source.
- `route_table_duplicate_default_route` no longer reports two routes that go through different
  `for_each` collections.
- `sg_egress_dropped` no longer reports the security group of an interface VPC endpoint, which
  opens no connection.
- `nonsensitive_on_secret` accepts `nonsensitive(toset(keys(var.secrets)))`: the keys are not secret.
- `conflicting_arguments` accepts an argument that is null exactly when the `dynamic` block beside
  it exists.
- The resource type suggested for an unknown one is always the same from one scan to the next.

## [v1.21.0] - 2026-12-28

### Added

- Fourteen experimental rules for mistakes that public repositories had to repair after the fact:
  - `instance_key_mismatch`: a resource or module with `count` or `for_each` read without the key of
    an instance, read with a key when it has neither, or read one past the last, as in
    `aws_eip.nat[var.zones]` with `count = var.zones`;
  - `undeclared_provider`: `provider = aws.logs` in a folder that configures `aws` and has no
    provider with this alias;
  - `moved_to_nothing`: a `moved` or `import` block whose destination does not exist. Terraform
    accepts such a `moved` block and destroys the resource;
  - `unknown_object_key`: `local.settings.x` or `each.value.x` when the object written in the module
    has no `x`;
  - `reference_in_quotes`: a reference written between quotes, which makes it plain text, or a `depends_on`
    between quotes that names nothing;
  - `lifecycle_not_literal`: `prevent_destroy` or `create_before_destroy` taken from a variable;
  - `incomplete_block`: an output without a value, or a module without a source;
  - `empty_value_in_policy`: an empty text in a list of an `aws_iam_policy_document`;
  - `policy_resource_not_arn`: a policy that names a resource by its name, its id or its URL;
  - `policy_document_malformed`: an argument of an `aws_iam_policy_document` outside its statement, a
    `principals` or `condition` block with an argument missing, or a principal ending with `:*`;
  - `text_without_quotes`: `metric_name = login-errors`, which Terraform reads as a reference;
  - `whole_resource_as_value`: `role = aws_iam_role.app`, without the attribute to read, or a
    whole module in a list of values read from modules;
  - `same_setting_twice`: two permissions of a function with the same `statement_id`, two alarms with
    the same name, two logging configurations of a firewall, two policies of an API operation, or
    two roles, buckets, queues, functions or Google forwarding rules that ask for the same name;
  - `mistyped_value`: `pods/logs` in a Kubernetes role, an SPF record that does not start with
    `v=spf1` and a space, `rate(30 day)`, a log group ARN of another service than `logs`, the mail
    server of Amazon SES under `amazonaws.com`, a date with a fourth number after the hour, and
    `valueFrom` in the `environment` of a container, `for_each = var.on ? [1] : [0]`, a comparison
    given as a host name or a URL, and `data.terraform_remote_state.network.vpc_id` without `outputs`.
- `duplicate_declaration` reports two configurations of the same provider with the same alias.
- `security_group_inline_and_standalone_rules` reports `ingress = []` on a group that also has
  standalone rules: the empty list deletes them.
- `s3_object_action_on_bucket_arn` follows a bucket ARN given through a local, or by the public S3
  module.
- `value_refused_by_cloud` and `name_refused_by_cloud` know the name of an IAM Identity Center
  permission set, the name of a BigQuery dataset, the `cutoff_behavior` of a maintenance window task,
  the permission a custom role of a Google project cannot hold, the name of an Azure network security
  rule, the settings of a CloudWatch alarm, `rate(1 days)` in an EventBridge rule, the version of the
  event Cognito sends to a function, the subject of a Key Vault certificate, and `timestamp()` as the
  version of a policy, the description of a security group, a web ACL rule for a group of rules
  without `override_action`, a role assignment given the id of the role definition instead of its
  resource id, and an alarm or a subscription in another region than its SNS topic. They also know the path of
  the common policies AWS manages, the dimensions of a load balancer alarm, the ARN and the log bucket
  of a CloudFront distribution, the description of AWS WAF resources, and a web ACL for CloudFront
  that uses a set made for a region.
- `missing_local_module_path` reports a module read from `/Users/…` or `/home/…`.
- `undeclared_reference` reports `provider.aws.default_tags`: a provider cannot be read.
- `relative_file_path_without_path_module` reads the `source_file` and `source_dir` of an
  `archive_file` in a folder called as a module.
- `unknown_function_call` counts the values given to `format`.
- `invalid_network_value` reads the addresses of an AWS WAF IP set.
- `unsafe_zero_index_on_conditional` also reads modules: `module.network[0]` when its `count` can
  be 0. Such a read is reported and never blocks.

### Fixed

- `missing_local_module_path` no longer blocks a module read from `.terraform/modules`, a folder
  `terraform init` writes.
- `undeclared_reference` no longer blocks for a name read by a provider with an alias that nothing
  uses, which Terraform leaves out. In a folder such as `pipeline-templates`, it no longer blocks.
- `registry_module_mismatch` and `module_call_mismatch` accept `depends_on = [module.eks.cluster]`:
  Terraform waits for the whole module, whatever follows its name.
- `MANAGED_IN_CONSOLE` under a credential name is no longer taken for a password.
- `undeclared_reference` no longer blocks a Terragrunt project for a name declared in a file that a
  `generate` block writes, or in a template beside the file such as `main.tf.jinja`, and reads `resource.aws_vpc.main` as `aws_vpc.main`.
- `unsafe_zero_index_on_conditional` takes `var.bucket["create"]` and `var.bucket.create` for the same
  condition, and no longer reports a read that one of them protects when the `count` has the other.

## [v1.20.0] - 2026-12-26

### Added

- A report with more than ten problems names the ten to fix first: those that block, the most severe
  first, each rule once before any rule twice. They are at the top of the pull request comment, with
  the others folded below, and at the end of the terminal report.
- A demo configuration in `demo/`, to try the scanner on.

### Fixed

- The pull request comment is shortened when it would exceed the length GitHub accepts. A long report
  was refused and no comment appeared.
- A resource of a provider variant such as `google-nightly` is no longer judged against the `google`
  schema. It is counted among the resources not checked.
- `unknown_function_call` no longer says that `terraform validate` refuses the file: a wrong number of
  arguments can go unnoticed until the call is evaluated.
- `invalid_cross_module_reference` no longer reports a resource named `modules`.
- Every blocking finding on 34 public repositories was reviewed. These no longer block:
  - a name or a Google member built from a module input left empty, and `0.0.0.0/0` given as the range
    of a network, which `value_refused_by_cloud` already reports;
  - `nonsensitive` on a list of names, or on a public AWS parameter read through a variable;
  - the name of a secret under a credential argument (`my-client-secret`, `$secrets:name`), and `test`
    given as a key or a token. A password set to `test` still blocks;
  - an identifier read through a variable such as `var.account_id`;
  - `aws_iam_policy_attachment` on a policy the module creates and attaches once: now medium;
  - IAM writes limited to service-linked roles;
  - `events.${local.dns_suffix}`, now recognized as the EventBridge principal;
  - a Secrets Manager wildcard after a prefix, `secret:${local.name_prefix}*`;
  - a security group that only receives database or file system traffic and has no egress rule;
  - a `name` holding a random part with `keepers`, with `create_before_destroy`;
  - a shell variable that a `local-exec` script fills itself.
- The scanner was then run on 30 other public repositories. These no longer block either:
  - an instruction or an empty word under a credential name (`PLEASE ENTER CLIENT SECRET`, `notset`),
    and the path of a parameter (`/prod/billing/api-token`);
  - a target group whose name starts with `internal-`, which only a load balancer is refused;
  - `nonsensitive` on a digest, a user name or an SSM parameter of type `String`;
  - an `aws_network_acl` entry that admits all traffic, which is how AWS creates them. An entry that
    opens one port, such as SSH, still blocks;
  - a security group without egress that is passed to a module as an additional one;
  - a `name` holding `uuid()` or `timestamp()`, with `create_before_destroy`.
- An argument the provider removed, such as `vpc = true` on `aws_eip`, is reported once, with what
  replaces it, and no longer a second time as an unknown argument.

## [v1.19.0] - 2026-12-25

### Changed

- The help, the messages and the documentation name the two paid plans, Starter and Scale. The
  auto-fix allowance in the usage guide is corrected: 100 requests a month on Starter, unlimited
  on Scale.
- `unsafe_zero_index_on_conditional` compares the condition of the read with the condition of the
  `count`, through locals, repeated blocks and nested conditionals. It also covers reads in `locals`
  and in `module` blocks. It blocks when nothing guards the read, and is medium when the read is
  under another condition.
- `undeclared_reference` is medium in a folder written to be copied or linked elsewhere: no module
  calls it, and its name starts with `_`, or it holds only resources and a folder above declares
  the name.
- `module_call_mismatch` is medium for a missing output read inside `try` or `can`, which uses its
  fallback instead of failing.
- `unreadable_file` is medium for a link to a file that is not in the repository.

### Fixed

- Values in `.tfvars` and Terragrunt files are judged like resource arguments: Google resource
  names, identifiers, public keys and DNS record names are no longer reported as secrets.
- Vault references (`bao:`), values filled at run time (`$__env{...}`, `${...}`, `{{ ... }}`), names
  of environment variables such as `HF_TOKEN`, and `mock` values are no longer reported as
  credentials.
- Domain ownership proofs and Ed25519 public keys are no longer reported as AWS secret keys, nor the
  path of a file in a bucket as a random secret.

## [v1.18.0] - 2026-12-25

### Added

- `--provider-upgrade aws` (or `aws@6`) reports what moving a provider to another version breaks in
  the whole repository: resource types, arguments and attributes that are gone, new required
  arguments, blocks to rewrite, and arguments that now recreate a resource. Data sources and
  `provider` blocks are compared too. The GitHub Action has a `provider-upgrade` input. Needs the
  Starter plan or above.
- Scans made with a license key follow the rules an organization shares between its repositories:
  a minimum blocking severity and categories a repository cannot turn off, with dated exceptions.
  Starter plan and above.

### Fixed

- References that go through an index or a splat, such as `aws_instance.web[0].public_ip`, are
  followed to the attribute they read. `undeclared_reference` now reports one that does not exist.
- Files that strip whitespace in a template, such as `%{ for name in var.names ~}` or `${name ~}`,
  are read. They were reported as invalid and none of their resources was checked.

## [v1.17.0] - 2026-12-24

None of the new checks blocks a merge by default. Repositories that list
`settings_refused_together` or `value_refused_by_cloud` in `enforce_rules` also enforce what these
two rules now report.

### Added

- 157 more recommended settings, always `low` and never blocking: resources that lack the one
  completing them (a secret without rotation, a web firewall without logs, a subnet without a
  security group, a bucket that accepts plain HTTP), the audit log events the CIS benchmarks ask to
  watch, Kubernetes roles that reach secrets or running pods, settings of managed databases,
  clusters, functions and caches, security group rules without a description, images not fixed by
  their digest, sign-in without a second factor, and less common services such as VPN tunnels,
  search domains, brokers, container registries and API gateways.
- `public_network_access_allowed` reports an SSM document or a Lambda layer shared with every AWS
  account, an EMR account setting that lets clusters open to the internet, and a file share any
  machine can mount. `weak_access_control` reports a cache user without a password, a file share
  open to guests, an SFTP server whose identity is not checked, and an Azure domain that accepts
  NTLMv1, TLS 1.0 or RC4. `transit_encryption_not_enforced` reports old TLS versions on Azure CDN
  domains, SQL servers and HDInsight clusters, and `stored_data_not_encrypted` a Synapse pool stored
  in clear.
- `iam_identity_can_escalate`, experimental: a user, group or role that receives `iam:PassRole` on
  every role from one policy and the right to start code from another.
- `weak_access_control` reports a custom Azure role that allows every action, and a Google workload
  identity provider that accepts every identity of its issuer. `public_network_access_allowed`
  reports a storage container anyone can read, EKS nodes whose SSH port AWS opens to the internet,
  an Airflow interface on the internet, and AKS nodes with public addresses.
- `module_policy_open_to_everyone`, `module_network_acl_open` and `k8s_label_refused`,
  experimental: a policy given to a public AWS module that names every account, a network ACL of
  the VPC module that lets the internet reach SSH or RDP, and a label value Kubernetes refuses.
- The rules on AWS settings also read calls to 15 public `terraform-aws-modules`, such as `alb`,
  `cloudfront`, `ecr`, `kms`, `msk-kafka-cluster`, `opensearch`, `rds`, `rds-aurora` and `sqs`.
  Only written values are judged. `eks_public_endpoint_by_default` and `retired_engine_version`
  read the `eks` module, `retired_engine_version` the `rds` module, and `lambda_runtime_retired`
  the `lambda` module.
- `k8s_default_account_is_admin`, experimental: the default service account of a namespace bound to
  `cluster-admin`.
- `public_network_access_allowed` reports a BigQuery dataset open to every Google account,
  `weak_access_control` a machine that runs as the default Google account with every scope and a
  Lambda module whose function URL asks for no sign-in, and `transit_encryption_not_enforced`
  Azure container apps and Google functions that accept plain HTTP.
- `policy_principal_refused`, experimental: a trust, bucket, key, queue, topic or secret policy with
  a statement that has no principal, and a policy of a user, group or role that has one. AWS refuses
  both.
- `settings_refused_together` reports private DNS names on an endpoint whose VPC has no DNS names,
  and a flow log that names nothing to record. `value_refused_by_cloud` reports a KMS deletion window
  outside 7 to 30 days.
- `recovery_not_enabled` and the check on expired database certificates read the public RDS module.
- `machine_has_public_address` and the check on IMDSv1 read the public EC2 instance module.
- The rules on audit log events report a filter that leaves out some of the calls the CIS
  benchmark lists, and name them.
- `stored_data_not_encrypted` reports global database clusters and copies of images and snapshots
  that are not encrypted. `transit_encryption_not_enforced` reports breakable ciphers on a classic
  load balancer.

### Fixed

- Policies written as JSON text with `${...}` inside are read. The rules on privilege escalation and
  on anonymous access under a condition skipped them.
- `s3_versioning_not_enabled` no longer reports a bucket whose own `versioning` block is on.
- The rules on sign-in events accepted a filter that tests the opposite, such as
  `errorMessage != "Failed authentication"`, and ignored Google alert policies that read the log
  without a metric.
- `local_authentication_enabled` read the wrong argument on Azure Search and reported services that
  had turned their keys off. `security_alerts_not_sent` did the same on the argument that replaced
  `email_account_admins`.
- `k8s_public_load_balancer` no longer reports a load balancer its annotations keep internal, or
  that admits only named ranges.
- `encryption_at_rest_disabled` no longer reports instance store disks, which take no such argument.
- `sql_server_flag_unsafe` no longer reports `user options` set to 0.
- `sns_topic_not_encrypted` reports a topic whose key is an empty text.

## [v1.16.0] - 2026-12-24

Two changes are visible on upgrade. Seven rules that reported without blocking now block, and a
pull request can no longer change the settings it is judged by.

### Added

- 160 recommended settings from the CIS benchmarks and the providers' own guides, for AWS, Azure,
  Google Cloud and Kubernetes: logs that are not kept, keys that are not yours, containers
  without limits or probes, metrics that no alarm watches, addresses and security groups attached
  to nothing. They form one new category, `recommended_setting`. They are always `low`, never
  block, and are folded away in the pull request comment and grouped in the terminal. Turn them
  off with `ignore_rules: [recommended_setting]`.
- A [public benchmark](benchmarks/public/README.md) that compares this scanner, Checkov and Trivy
  on the test cases of the KICS project. Anyone can run it again.
- Files in JSON syntax (`.tf.json`, `.tofu.json`) are checked by every rule. They were only
  reported as not analysed.
- `stateful_resource_destroyed` follows modules: a `module` block that is removed, renamed without
  `moved` or given fewer instances is reported when it holds data, for local modules and for
  common registry modules such as `rds` and `s3-bucket`.
- Five experimental rules, which report and never block:
  - `protection_removed`: a change takes away `prevent_destroy` or a deletion protection;
  - `provider_location_changed`: the region, project or alias behind a stateful resource changes;
  - `unknown_data_or_provider_argument`: an argument a `data` source or a `provider` block does
    not have;
  - `registry_module_mismatch`: an input or output a public registry module does not have;
  - `downloaded_script_executed`: `curl ... | bash` in a provisioner or a startup script.
- `tools/update_signatures.py` refreshes the lists behind the third and fourth ones.

### Changed

- A pull request that modifies the file given by `--config` or `--rules` is judged by the version
  its branch started from. The new one applies once merged. The MCP server does the same.
- `unknown_function_call`, `missing_required_argument`, `undeclared_reference`, `unknown_block`,
  `duplicate_declaration`, `module_call_mismatch` and `stateful_resource_destroyed` are now
  `stable`: they block at the default threshold.
- 23 experimental rules are now `validated`: they block when listed in `enforce_rules`. See the
  [benchmark](benchmarks/RESULTS.md) for the list.
- Scans of large repositories take less than half the time.

### Fixed

- `http_tokens = "optional"` was reported on machines whose metadata service is switched off.
- `rds_iam_auth_disabled` asked for IAM sign-in on MariaDB versions that do not offer it.
- Stateful types known to the scanner but described only by an extended pack, such as
  `aws_cognito_user_pool`, were not treated as holding data without that pack.
- A domain name in `connection_string` and values of fewer than four characters in variable files
  were reported as credentials, which blocked.
- `apigateway:HEAD` and `apigateway:OPTIONS` were reported as unknown IAM actions.

## [v1.15.0] - 2026-12-23

### Added

- 38 experimental rules, which report and never block:
  - settings that give up a protection, by the value written or by the provider's default:
    `transit_encryption_not_enforced`, `azure_app_accepts_http`, `stored_data_not_encrypted`,
    `public_network_access_allowed`, `weak_access_control` (shared passwords, serial console,
    default service account), `recovery_not_enabled`, `audit_trail_incomplete`,
    `s3_public_access_block_incomplete`. They cover AWS, Azure and Google Cloud;
  - grants that reach further than each line suggests: `iam_privilege_escalation_path`
    (`iam:PassRole` on every role, alone or with `ec2:RunInstances`), `iam_reads_all_data`,
    `google_service_account_impersonation`, `public_policy_condition_admits_everyone` (a public
    policy whose only condition is `aws:SecureTransport`);
  - `credential_in_loaded_file`: a password, token or private key in a script read with `file()` or
    `templatefile()`;
  - `ami_without_owner`: an `aws_ami` lookup that accepts an image from any AWS account;
  - what `terraform validate` accepts and the cloud refuses at apply time:
    `name_refused_by_cloud` (AWS, Azure, Google Cloud and Kubernetes names),
    `value_refused_by_cloud` (schedules, group sizes, log retention, FIFO names, subnet sizes,
    policy versions, instance types, Google members and roles, and more), `invalid_network_value`,
    `lambda_runtime_retired`, `retired_engine_version` (EKS and RDS, including the versions AWS
    charges extra for);
  - resources that do not fit together: `fargate_task_refused`, `lambda_vpc_permission_missing`,
    `ami_architecture_mismatch`, `k8s_workload_refused`, `kms_key_policy_lockout`,
    `s3_object_action_on_bucket_arn`;
  - `iam_unknown_action`: an action such as `s3:ListObjects` that is not among the 24,066 AWS
    publishes, with the right name when it is known;
  - `settings_refused_together` (IOPS on a gp2 volume, an SQS queue that hides messages for less
    time than its Lambda function runs, an HTTPS listener without a certificate, and more),
    `s3_acl_without_ownership_controls`, `nat_gateway_in_its_own_subnet`,
    `k8s_service_selects_nothing`;
  - `google_project_policy_overwritten`: `google_project_iam_policy` replaces every grant of a
    project;
  - public endpoints: `search_domain_open_to_everyone` (Elasticsearch and OpenSearch),
    `cluster_api_open_to_internet` (AKS and GKE), `machine_has_public_address`;
  - Kubernetes: `k8s_dangerous_capability`, `k8s_unsafe_sysctl`,
    `k8s_pod_security_policy_allows_takeover`;
  - `credential_in_encoded_user_data`, a private key or an AWS access key in a base64 script.
- `remote_module_made_public` reads the policies passed to a registry or Git module.
- `azure_database_open_to_internet` reports ranges of 16 million addresses and more, and
  `azure_owner_role_granted` recognises the roles by their identifier.
- `encryption_not_enabled` and `imds_v1_by_default` cover `aws_launch_configuration`, and the
  first one the volumes passed to the `ec2-instance` and `autoscaling` registry modules.
- GitHub tokens inside a longer text, such as a `git clone` URL, are recognised for what they are,
  and so is the password of a `mysql -p…` command.
- `administrator_access_granted` reads the inline policy of an IAM Identity Center permission set.
- `azure_nsg_open_to_internet` recognises every way to write a `/0` source.

### Changed

- The built-in rule packs describe AWS provider 6.75.0, azurerm 5.16.0 and Cloudflare 5.30.0.
  Arguments added since the previous ones, such as `multi_tenant` on `aws_db_instance` or
  `maximum_message_size` on `aws_sns_topic`, were reported as unknown, which blocked.
- Changing the `placement_group` of an `aws_instance` is no longer announced as a replacement: the
  provider now moves the instance, except a Spot one.
- `tools/forcenew-extractor` reads the azurerm resources that have a directory of their own, as
  most do since 5.10. Without it a refreshed pack would lose its replacement warnings.

### Fixed

- A number or boolean argument written with a template directive, such as
  `"%{ if var.large }200%{ else }20%{ endif }"`, stopped the scan with an internal error and no finding at all. Present
  since v1.14.0.
- Public values were reported as secrets, which blocked: SSH public keys in instance metadata, key
  sets, certificate requests, reCAPTCHA site keys, fingerprints named `sha256_hashes` or
  `hash_value`, Google resource names, ARNs, and connection strings that hold no password. An AWS
  secret key that follows a public key in the same script is now found.
- A VPC endpoint policy, a service control policy or a VPC Lattice auth policy that allows
  everything was reported as access for every AWS account or administrator access, which blocked.
  Such a policy limits what others grant and grants nothing. `Action = "*"` in the policy of a
  resource is described as every action on that resource.
- Valid AWS values were reported as invalid, which blocked: the `db.serverless` class of Aurora
  Serverless v2, recent RDS classes such as `db.r8g` and `db.r7i`, the Db2 engines, the `EC2`
  access entry of EKS Auto Mode and most EKS access policies. A class of the newest generation or
  later is no longer judged, so the list cannot fall behind again. Present since v1.12.0.
- `aws_alb`, `aws_alb_listener` and the other older load balancer names were reported as
  nonexistent, which blocked. The provider still accepts them.
- A startup script encoded in base64 was reported as an AWS secret key, which blocked.

## [v1.14.0] - 2026-12-22

The scanner reads values it used to skip, reports what Terraform and AWS refuse, and blocks less
often by mistake. Two changes are visible on upgrade: an access key or a private key left in a
local, a variable default, an output or a backend now blocks, and a deprecated argument that the
provider still accepts no longer does.

### Added

- 38 experimental rules, which report and never block:
  - secrets: `credential_value_vendor_token` (Stripe, Slack, Google, GitLab),
    `credential_value_connection_url`, `credential_value_in_script`, `credential_in_environment`
    (`PG_PASS`, `JWT_SIGNING`), `ssm_parameter_exposes_secret`;
  - data loss: `stateful_resource_destroyed`, for a stateful resource that is removed, renamed
    without a `moved` block, or changed from `count` to `for_each`;
  - protections left off: `encryption_not_enabled`, `imds_v1_by_default`,
    `kms_key_rotation_not_enabled`, `eks_public_endpoint_by_default`,
    `lb_listener_forwards_http`;
  - access: `azure_nsg_open_to_internet`, `administrator_access_granted`,
    `iam_service_wildcard`, `iam_oidc_any_repository` (a role any GitHub repository can assume),
    `lambda_permission_for_anyone`, `image_or_snapshot_shared_with_everyone`,
    `ecs_privileged_container`, `azure_database_open_to_internet`, `azure_owner_role_granted`;
  - what `terraform validate` refuses: `missing_required_argument`, `read_only_attribute_set`,
    `unknown_block`, `invalid_argument_type`, `duplicate_declaration`, `undeclared_reference`,
    `module_call_mismatch`, `unknown_function_call`, `dependency_cycle`, `invalid_for_each_type`,
    `loop_value_outside_loop` (`count.index` without `count`), `invalid_variable_default`,
    `sensitive_output_not_marked`;
  - what AWS refuses, some of it only once the apply has started:
    `dynamodb_key_attribute_mismatch`, `subnet_range_conflict` (outside the VPC, or overlapping
    another subnet), `aws_limit_exceeded`;
  - registry and Git modules, judged on what is passed to them: `remote_module_made_public`,
    `remote_module_data_loss`.
- OpenTofu's `.tofu` files are scanned like `.tf` files, and `.tofu.json` files are reported as
  not analysed. Both were skipped without a word.
- Common functions, `for` expressions, `each.value`, `count.index` and `dynamic` blocks are
  evaluated when their inputs are known. A list that is only partly known is judged on the
  elements that are, and a script with an interpolation on the text around it.
- `unresolved_guard_value` covers the sources of firewall rules, and says when one of the
  possible values is the whole internet.
- Values are followed through nested local modules, up to five levels.
- A key with a recognized format, or a URL with a password, is reported in a local, a variable
  default or an output even when no resource of the file reads it. The access key and private key
  rules are stable, so they block there too.
- IAM policies kept in a local, whole or in part, are read by every policy rule.
- IAM policies loaded with `file()` or `templatefile()` from the repository are read.
- The built-in packs describe 20 more resource types (AWS 53, Azure 43, Google Cloud 46), and
  record required, computed, numeric and boolean arguments.

### Changed

- `force_new_change` sees a value changed in a variable default, a local or a variable file, a
  resource moved to another file, and, at medium severity, an argument added or removed.
- `schema_version_mismatch` blocks only when the change under review sets the provider version. A
  version the repository already used is reported at medium severity.
- 0.0.0.0/1 with 128.0.0.0/1 counts as 0.0.0.0/0.
- A file is parsed once per scan. The largest of 13 public repositories went from 30 to 14
  seconds.
- The Claude Code plugin carries the scanner's source and starts it with `python3`,
  version 3.11 or later. It no longer needs uv and downloads nothing when it starts. The API key of
  a paid plan is now an option of the plugin, no longer read from the shell's `TFPDF_LICENSE_KEY`.
- The MCP server no longer loads the code that publishes to GitHub and GitLab.

### Fixed

- Block labels written without quotes (`resource aws_ecr_repository repository {`) are read
  everywhere. Provider detection missed them, so the full schema pack was not loaded; the checks
  on outputs, repeated variables and backends, and variable types had the same gap.
- Credentials written in a `backend` block, or in a `.tfbackend` file, are reported. They
  were not looked at.
- `unsafe_zero_index_on_conditional` no longer reports `[0]` on a resource sized by a list or a
  number, such as `aws_subnet.public[0]` with `count = length(var.zones)`. It does when the count
  can be zero: `var.create ? 1 : 0`, or a list that is empty by default.
- `deprecated_attribute` reports an argument the provider still accepts, such as `inline_policy`
  on `aws_iam_role`, as medium, so it no longer blocks, and no longer says it was removed. An
  argument the installed version refuses still blocks.
- The files of a local module were judged one by one once the module had a caller, so a bucket
  whose versioning sat in another file was reported as unversioned.
- The base revision was read at the tip of the base branch instead of the merge base, so what
  the base branch gained since looked removed by the change.
- `unsafe_zero_index_on_conditional` no longer reports a block repeated under the same
  condition, written in a local or in a `for_each` filter (103 to 10 findings on those 13
  repositories), nor a read inside a conditional branch or a `dynamic` block under that condition,
  nor a block repeated over the instances it reads (10 to 6).
- `unknown_count_expression` no longer reports `length(aws_eip.nat)`: Terraform knows how many
  instances a resource has while planning.
- `open_cidr` and `open_cidr_in_block` no longer report a network ACL entry that denies every
  address, nor the default network ACL, which AWS creates open.
- The provider version is also read from `.terraform.lock.hcl`, from `provider` blocks and from the
  root module calling a local module, so code written for an older provider is no longer judged
  against the newest schema.
- `deprecated_attribute` no longer reports an argument that is only deprecated in a later version
  than the one the module accepts, such as `vpc = true` on `aws_eip` under `~> 4.60`.
- A read replica of a database is no longer reported for its final snapshot, backups, storage
  encryption or `prevent_destroy`: its data and its encryption are those of the source.
- `iam_service_wildcard` no longer reports a statement that names a principal, such as `kms:*` in a
  key policy, where Resource "*" means that key.
- A custom rule pack in YAML can use `judge_written_text`, which was ignored.
- `conflicting_arguments` no longer counts an argument that can be null (8 to 0).
- `credential_value_hex` no longer reports commit hashes and digests stored under those names.
- `nonsensitive_on_secret` no longer reports a test for an empty secret, nor a parameter that AWS
  publishes under `/aws/service/`.
- A real password containing a word such as "your" or "example" is no longer taken for a
  placeholder.
- `invalid_aws_enum_or_type` no longer reports an empty engine or instance class.

## [v1.13.0] - 2026-12-21

The MCP server, reviewed as a coding agent uses it, and the rules reviewed against training
scenario 1.

### MCP server: fixed

- An agent that had committed its work got "0 findings, not blocked" on a branch full of risky
  Terraform: the server only read uncommitted changes. The default mode is now `branch`,
  everything the branch changes against its base, committed or not, which is what the pull
  request will contain. `base_ref` names the base; by default the remote's default branch, then
  `origin/main`, `origin/master`, `main`, `master`.
- A relative `repo_dir`, such as `.`, resolved against the server's own directory and reported
  nothing. It is refused. A directory inside a repository scans the whole repository.
- The server read `config/default.yml` only, and applied neither the baseline nor the dashboard
  waivers, so the agent could be blocked where CI let the change through, or the other way
  round. It now reads `SCANNER_CONFIG` and `TFPDF_BASELINE` against the repository root, and
  the waivers with a license key, like the CLI in CI.
- Findings were sorted by file and cut at 200, so a critical one could fall off the list. They
  come most severe first.
- An unexpected error ended the server, and the agent lost the tool. It is reported as a failed
  call and the server keeps running.
- A client asking for a protocol revision the server does not know got it echoed back. It now
  gets the server's own.

### MCP server: added

- Each finding says whether it `blocks`, and carries `fix`, an exact edit (file, lines,
  replacement), when a safe one exists.
- `explain_rule`: what a rule checks and how to satisfy it.
- `plan_json` on `scan_terraform`, for the confirmed-replacement, drift and blast-radius checks.
- The result says what was compared (`scanned`) and how many files were read
  (`files_scanned`). When nothing was read, a note says it is not an all-clear.
- Both tools declare that they only read (`readOnlyHint`) and the shape of their result
  (`outputSchema`), so clients can run them without asking each time.
- `tf-predeploy-firewall hook`: a Claude Code PostToolUse hook that scans the branch after
  every Terraform edit and, only when it would be blocked, tells the agent what blocks.
- A Claude Code plugin and marketplace in this repository: the server (through `uvx`, nothing
  to install first), the hook and a skill, in one command.

### MCP server: changed

- The rule-pack banner is no longer sent to the agent with every result.

### Rules

From the review of training scenario 1 (an ECS, RDS, CloudFront, SQS and Cognito stack),
kept as a regression fixture in `tests/data/scenarios/scenario1`.

#### Fixed

- `ecs_execution_role_missing_secrets_access` follows the policies a role gets by
  reference: `policy = data.aws_iam_policy_document.x.json`, documents merged through
  `source_policy_documents`, attached `aws_iam_policy` resources and
  `aws_iam_policy_attachment`. A role whose name starts with another role's name no
  longer counts as that role.
- Port 80 or 443 open to `0.0.0.0/0` on a security group attached to an internet-facing
  `aws_lb`, `aws_alb` or `aws_elb` is no longer reported. Other ports on the same group are.
- `missing_lifecycle` no longer asks for `prevent_destroy` where a destroy is already
  refused or recoverable: SQS queues, CloudWatch log groups, ECR repositories (unless
  `force_delete = true`), Secrets Manager secrets (unless `recovery_window_in_days = 0`),
  KMS keys with `deletion_window_in_days`, databases with deletion protection that keep a
  final snapshot, and versioned S3 buckets without `force_destroy`. Cognito user pools move
  to `cognito_deletion_protection_off`.
- `container_image_latest_tag` reports a `:latest` image once, on the variable default
  that holds it, and not on a local that is only compared against.
- `unresolved_guard_value` follows conditionals, `try()`, `coalesce()` and locals to the
  values they can take, and stays silent when none of them can be the unsafe value.
- The note on resource types outside the schema packs says what ran on them: every rule
  that does not need a schema.

#### Added

- Fourteen `experimental` AWS rules (they report and never block):
  `s3_cors_wildcard_origin_write`, `db_password_in_state`,
  `sns_aws_managed_key_unusable_by_publisher` and `cognito_default_email_sender` (medium);
  `ecs_exec_enabled`, `sns_topic_not_encrypted`, `access_logging_missing`, `waf_missing`,
  `subnet_public_ip_on_launch`, `ecs_container_not_hardened`,
  `cognito_deletion_protection_off`, `lambda_sqs_missing_partial_batch_response`,
  `cloudfront_default_certificate` and `rds_iam_auth_disabled` (low).
- A `hardening_missing` category ("Hardening not enabled") for `rds_iam_auth_disabled`,
  `ecs_exec_enabled` and `ecs_container_not_hardened`, which are not wildcard grants and
  were labelled "Wildcard IAM policy". Its SARIF rule is appended last, so no earlier
  `ruleIndex` moves.

## [v1.12.0] — 2026-12-15

### Added

- Seven rules for AI-written AWS and HCL that applies and then fails, each in the
  benchmark (100% precision and recall):
  - `hallucinated_exported_attribute` (`high`): references, such as in `outputs.tf`, to
    attributes an AWS resource does not export.
  - `hallucinated_iam_condition_or_sso_lockout` (`high`): invented IAM condition keys,
    IAM Identity Center MFA settings that lock users out, and malformed EC2 AMI ARNs.
  - `static_name_with_create_before_destroy` (`high`): a fixed `name` combined with
    `create_before_destroy = true`, which fails because both copies need the name at once.
  - `vpc_endpoint_service_missing_type` (`high`): `data.aws_vpc_endpoint_service` looked up by
    `service` without `service_type`, which matches several services.
  - `unsupported_resource_association` (`high`): associations the AWS API always rejects.
  - `s3_replication_missing_kms_criteria` (`high`): replication of KMS-encrypted objects
    without `source_selection_criteria`, which skips them.
  - `one_on_for_each_map_without_distinct` (`high`): `one(values({ for ... }))` over a
    `for_each` resource without `distinct()`, which fails as soon as there are two.

- Training corpus `training-terraform/` (114 findings, 78 rules, 0 on the clean
  reference file): AI-typical Terraform — open security groups, hardcoded secrets,
  permissive IAM, hallucinated types/attributes, fragile `count`/`[0]`/`one()` logic,
  and cross-service wiring that applies but never works.
- New experimental rule `s3_versioning_not_enabled` (`medium`, reports only): buckets
  without an `Enabled` versioning configuration (logs-style names excluded).
- `hallucinated_resource_type` now falls back to a documented-type referential
  (provider docs snapshot in `src/tfpdf/rules/known_aws.py`): typos
  (`aws_db_instnace`), affixed inventions (`aws_s3_bucket_secure`) and data-only
  types used as resources (`aws_region`) are reported with a `did you mean`;
  retired WAF Classic types stay owned by `deprecated_waf_classic`, and unfamiliar
  real types stay silent.
- `iam_unknown_aws_managed_policy` suggests the real policy within a typo distance
  (`AdministartorAccess` → `AdministratorAccess`) and understands the
  `service-role/` prefix, so correct usages stay silent.
- `invalid_aws_enum_or_type` validates RDS engines (`postgres-superfast`) and
  instance classes (`db.t2.tiny`) for `aws_db_instance` / `aws_rds_cluster(_instance)`.
- `vpc_peering_overlapping_cidr` compares the CIDRs of `aws_vpc` pairs linked by an
  `aws_vpc_peering_connection`, not just module-call shapes.
- `route_table_duplicate_default_route` groups inline `route {}` blocks with
  standalone `aws_route` resources sharing one table.
- `unknown_count_expression` also flags pure-output attributes (`public_ip`,
  `endpoint`, …) and `length()` over resources whose own cardinality is dynamic,
  while data-source references and literally configured values stay silent.
- Text slices searched for references, actions and ARNs are now comment-blind, so a
  comment can neither grant access nor reference a resource.

- 20 AWS rules found missing on an AI-written AWS configuration, each measured on five
  positives and at least three near misses in the benchmark (100% precision and recall):
  - Apply failures the provider schema does not express: `rds_static_parameter_applied_immediately`,
    `s3_infrequent_access_transition_too_early`, `cloudfront_cache_key_with_caching_disabled`,
    `cloudfront_origin_request_policy_authorization`, `eventbridge_schedule_on_custom_bus`,
    `sns_raw_delivery_unsupported_protocol`, `apigatewayv2_http_stage_execution_logging`,
    `cloudtrail_prefix_outside_bucket_policy`, `cognito_mfa_without_factor`.
  - Wiring that applies and then drops every event: `kms_key_policy_missing_service_principal`
    (SNS/SQS deliveries and CloudFront reading an SSE-KMS bucket),
    `queue_or_topic_policy_missing_publisher`, `lambda_missing_invoke_permission`,
    `cloudfront_spa_error_page_masks_api`, `security_group_inline_and_standalone_rules`.
  - Access wider than intended: `iam_privilege_escalation_wildcard_roles`,
    `apigatewayv2_route_without_authorizer`, `cognito_user_writable_privilege_attribute`,
    `cloudfront_origin_http_only`, `iam_write_access_to_cloudtrail_bucket`,
    `service_principal_without_source_condition`.
- Cross-resource rules follow references written through `for_each = local.map` and
  `each.value.field`, the shape most generated configurations use.

### Fixed

- `apigatewayv2_http_stage_execution_logging` emits one finding per stage instead of
  one per attribute.
- `hardcoded_credential` ignores values shorter than 4 characters (`password = "x"`
  no longer reports at critical severity).

- `conflicting_arguments` no longer treats `final_snapshot_identifier` and
  `skip_final_snapshot` as exclusive: the provider accepts both, and the rule blocked every
  `skip_final_snapshot = local.is_non_prod` written next to an identifier.
- `waf_cw_logging_missing_resource_policy` no longer reports a missing
  `aws_cloudwatch_log_resource_policy`, which WAF creates itself. It now reports what does fail
  the apply: a destination log group whose name does not start with `aws-waf-logs-`.
- `unresolved_guard_value` no longer reports a service principal built from a template, such
  as `"logs.${local.region}.amazonaws.com"`, which can never be a wildcard.
- `missing_lifecycle` drops to low when deletion protection is set per environment by an
  expression, on SQS queues, and on log groups keeping 30 days or less, each with its reason.

## [v1.11.0] — 2026-12-08

### Added

- **Structural & hallucinated-resource detectors (5 rules)**:
  - `hallucinated_resource_type` (`high`): catches non-existent or data-only AWS resource types frequently hallucinated by LLMs (`aws_alarm`, `aws_eventbridge_rule`, `aws_dynamodb_table_artifact`, `aws_codepipeline_*_action`, `aws_mks_configuration_revision`, `aws_subnet_group`, `aws_eks_cluster_auth` declared as `resource`, etc.).
  - `duplicate_block_declaration` (`high`): flags duplicate `terraform { backend }` or `variable` declarations across sibling `.tf` files in the same module.
  - `dynamic_module_source` (`high`): flags interpolations (`${...}`) inside `module.source`.
  - `missing_local_module_path` (`high`): flags local `./` or `../` module source paths that do not exist on disk.
  - `invalid_cross_module_reference` (`high`): flags plural `modules.<name>.*` typos instead of `module.<name>.*` or input variables.
- **IAM, OIDC, API Gateway & retired-service security detectors (7 rules)**:
  - `iam_policy_attachment_exclusive` (`high`), `iam_oidc_missing_condition` (`critical`), `iam_example_account_id` (`high`, `111122223333` / `444455556666`), `iam_unknown_aws_managed_policy` (`high`, e.g. `AmazonEKNodePolicy`), `api_gateway_no_auth` (`high` on mutating HTTP methods), `api_gateway_timestamp_redeploy` (`medium`), and `deprecated_waf_classic` (`high`, retired 2025-09-30).
- **Logical networking, S3 lifecycle, Aurora & AWS Backup detectors (6 rules)**:
  - `route_table_duplicate_default_route` (`high`), `subnet_missing_route_table_association` (`medium`), `vpc_peering_overlapping_cidr` (`high`), `s3_invalid_glacier_transition` (`high`, e.g. `GLACIER` → `GLACIER_IR`), `aurora_unsupported_instance_class` (`high`, e.g. `db.t3.small` on Aurora), and `backup_schedule_name_mismatch` (`medium`, `daily` rules scheduled hourly).
- Labelled benchmark suites (`structure-and-security`, `logic-checks`) achieving 100% precision and 100% recall across all 18 new rules.

## [v1.10.0] — 2026-12-07

### Added

- **AI-generated Terraform bug & security detectors (10 rules)**:
  - `nonsensitive_on_secret` (`critical`): flags `nonsensitive(...)` wrapping secrets/passwords (`random_password`, Secrets Manager, SSM, private keys).
  - `rds_storage_not_encrypted` (`high`): flags `aws_db_instance` / `aws_rds_cluster` omitting `storage_encrypted` (AWS defaults to `false`, and enabling later is ForceNew).
  - `sg_egress_dropped` (`high`): flags `aws_security_group` with ingress rules but no egress rule (Terraform drops AWS's default allow-all egress).
  - `duplicate_sid_in_for_loop` (`high`): flags static `Sid` literals inside `for`-expressions generating IAM/KMS statements (`MalformedPolicyDocument`).
  - `secretsmanager_wildcard_without_dash` (`high`): flags Secrets Manager ARN wildcards missing `-` before `*`.
  - `invalid_public_ecr_url` (`high`): flags regionalized `public.ecr.<region>.amazonaws.com` hostnames.
  - `unsafe_zero_index_on_conditional` (`high`): flags unguarded `[0]` indexing on conditional (`count = ... ? 1 : 0`) resources and outputs.
  - `local_exec_db_or_secret` (`high`): flags `local-exec` provisioners invoking DB CLIs (`psql`, `mysql`, `mongosh`, `sqlcmd`) or interpolating passwords in shell.
  - `container_image_latest_tag` (`medium`): flags container images pinned to `:latest`.
  - `relative_file_path_without_path_module` (`medium`): flags `file()` / `templatefile()` / `fileset()` with bare relative paths.
- **Cross-resource module graph detectors (7 rules)**:
  - Module-wide sibling `.tf` resource context in `ScopeCache` / `FileInput`.
  - `ecs_execution_role_missing_secrets_access` (`high`), `ecs_secret_valuefrom_missing_json_key` (`high`), `ecs_service_missing_listener_depends_on` (`high`), `kms_policy_hardcoded_role_arn` (`high`), `lb_listener_rule_unstable_priority` (`high`), `s3_kms_missing_bucket_key` (`medium`), `nat_gateway_missing_igw_depends_on` (`medium`).
- **Schema-level constraint detectors (2 rules)**:
  - `deprecated_attribute` (`high`) and `conflicting_arguments` (`high`, `ConflictsWith`), backed by both built-in provider constraints and optional `deprecated_top_level` / `conflicts_with` fields in schema packs.
- Labelled benchmark suites (`ai-generated-bugs`, `cross-resource-graph`, `schema-constraints`) achieving 100% precision and 100% recall across all 19 new rules.

## [v1.9.4] — 2026-12-07

### Changed

- Publish `io.github.foadtalsi/tf-predeploy-firewall` to the official Model Context Protocol Registry using the public `ghcr.io/foadtalsi/tf-predeploy-firewall` OCI image (added `io.modelcontextprotocol.server.name` Docker label).

## [v1.9.3] — 2026-12-07

### Added

- Added `server.json` manifest and PyPI ownership marker (`mcp-name: io.github.foadtalsi/tf-predeploy-firewall`) for the official Model Context Protocol Registry.
- Added `tf-predeploy-firewall mcp` CLI subcommand so coding agents and `uvx tf-predeploy-firewall mcp` can launch the stdio MCP server directly alongside `tf-predeploy-firewall-mcp`.
- Added automated `mcp-registry` publishing job (GitHub OIDC) to the release workflow after PyPI upload.

## [v1.9.2] — 2026-12-07

### Removed

- Removed `--cloud-read-access` (`cloudread.py`, `severitycheck.py`) and the optional `boto3`/`botocore` dependency: the scanner is strictly static and never authenticates to or reads customer cloud accounts.

### Security & Detection Fixes (F1–F16)

- Preserve static fields and objects inside dynamic-key objects and mixed tuples (`partial=True`) with an explicit scan note instead of discarding the whole object.
- Detect literal secrets in name/value pairs (`name = "DB_PASSWORD", value = "..."` in ECS `environment`, Kubernetes `env`, etc.) and inside `jsonencode`, `yamlencode`, `jsondecode`, and `templatefile` calls.
- Scan nested IAM policies (`inline_policy`) in `iam_wildcard` and strip HCL comments before text fallback.
- Parse `terraform { required_providers { ... } }` from the HCL AST in `version_pinning` instead of raw text/regex.
- Prevent `# tf-firewall-ignore: all` from suppressing `incomplete_analysis` / `unparsable_file` (explicit category opt-in still required).
- Distinguish absent vs. unresolved `prevent_destroy` in `lifecycle` so `prevent_destroy = var.x` no longer emits a duplicate-attribute autofix.
- Enforce per-file (4 MiB) and total (64 MiB) read limits in `diff/git.py`.
- Prioritise callers under review before applying `MAX_CALLS_PER_MODULE` and emit a truncation note.
- Compare repeated nested blocks and arbitrary nesting depth in `changedattrs` and `ForceNewChangeRule`.
- Flag isolated literal credentials in `variable` defaults, `locals`, and `output` blocks.
- Return exit code `2` (never `1`) on unexpected internal errors and handle `RecursionError` on base revisions.

### Added

- Native machine-readable `--format json` output with stable fingerprints, notes, suppression counts, and fixes.
- Re-parse HCL validation on every proposed autofix before emitting it.
- `--fail-on-baseline-change`, `--require-report`, `--show-suppressed` (plus `# tf-firewall-ignore: cat -- reason`), `--redact`, and `MAX_FINDINGS = 10_000` cap.

## [v1.9.1] — 2026-12-03

### Fixed

- Valid HCL is no longer reported as unparsable when a `{ for … }` expression breaks a line
  after `in`, `:` or `=>`, or inside a conditional. Newlines inside a for expression are
  whitespace, as in Terraform. Every `.tf` file in 66 public module repositories now parses.
- Example and test code no longer blocks a merge on a password written for the example. A
  credential found by its attribute name alone is lowered to low under `examples/`, `tests/`
  and the other non-production paths, and so is a finding in a module's own code when the
  value it judges was passed by an example's or a test's `module` block. A key in a recognized
  format (AKIA…, PEM, JWT, GitHub token) keeps its severity wherever it sits. `_example/` and
  `_examples/` join the default non-production paths.
- `hardcoded_credential` looks at the value, not only the name: a setting word such as
  `access_token = "minutes"` in Cognito's `token_validity_units`, or a reference to a secret
  manager (`arn:aws:secretsmanager:…`, `projects/…/secrets/…`, Key Vault URLs, `{{resolve:…}}`),
  is not a credential. `passphrase`, `pwd` and `apikey` are now read as credential names.
- The entropy check measures each element of a list, not the list joined into one string: a list
  of IAM action names is no longer reported as a machine-generated secret.
- A policy is read as a whole. An Allow to `Principal "*"` is not reported when another
  statement denies the same actions on the same resources to every caller outside a VPC
  endpoint, a network, an account or an organization (a `StringNotEquals` on
  `aws:SourceVpce`, `aws:PrincipalOrgID` and the like, without `IfExists`), the way private API
  Gateway policies are written. A Deny that only refuses plain HTTP leaves the Allow public.
  Applies to JSON policies, `jsonencode()`, heredocs with interpolations and
  `aws_iam_policy_document`.
- The place a value was set is named once in a message, not twice.

### Changed

- `eks_public_endpoint_open`, `open_source_ranges`, `public_iam_member`, `k8s_rbac_wildcard`,
  `deletion_protection_disabled` and `destroy_deletes_contents` are stable and block at their
  severity. Each meets the benchmark's acceptance criteria and reported only true positives on
  66 public module repositories. A public EKS API open to `0.0.0.0/0` now blocks.

## [v1.9.0] — 2026-12-03

### Added

- Guard values are followed into the variable files Terraform loads on its own in a root module
  (`terraform.tfvars`, `*.auto.tfvars` and their JSON forms, in Terraform's load order) and into
  locals built from variables. `publicly_accessible = var.public` with `public = true` in
  `terraform.tfvars` is now reported as a public database, not as an unevaluated setting. A
  named `-var-file` is not assumed.
- Modules called with a local `source` are evaluated once per call, with the values each call
  passes. A finding only one call causes names it. A pull request that changes only a `module`
  block gets the findings its new values cause in the module, whose files it did not touch.
- A finding whose value was set in a variable file or by a module call says where, and offers no
  one-click fix: the value is changed where it was set.
- Mutation fuzzing of every reader that takes pull request content: the HCL parser, resources,
  ignore directives, provider constraints, `.tfvars`, Terragrunt files, plan JSON and the whole
  engine. `TFPDF_FUZZ_ITERATIONS` runs a longer pass.

### Fixed

- A plan JSON whose `resource_changes` or `actions` is not a list, or that is nested too deeply,
  crashed the scan. It is now refused with the same error as any unreadable plan. Found by the
  fuzzer.

## [v1.8.0] — 2026-12-02

### Security

- Changed files are listed NUL-separated. A file whose name Git quotes (`é.tf`, a tab, a
  quote, a backslash) was skipped without a word, so a pull request could carry anything past
  the scan by naming its file that way.
- A changed file that cannot be read, a symbolic link pointing outside the repository, and a
  file nested past the parser's limit are reported as `incomplete_analysis` (`unreadable_file`,
  `unparsable_file`) and block. Links that stay inside the repository are read as the files
  they name. A failure in a variable or Terragrunt file is a finding, never only a warning.
- The MCP server refuses any path with a `.git` component and accepts Terraform files only;
  Git runs with its file system monitor, hooks and attribute files switched off, there and in
  the diff readers. A `.git/config` passed to `scan_terraform` could run a command.
- `tf-firewall-ignore` directives are read from comments only. One inside a string or a
  heredoc suppressed findings.
- `required_providers` is read with the HCL parser, so a commented-out constraint is no
  constraint. A constraint that excludes the schema's version no longer drops the
  unknown-argument and ForceNew findings silently: it is reported as
  `schema_version_mismatch` (high), unless the configuration lists the provider under
  `accept_provider_version_mismatch`.
- Online provider packs must carry the hosted service's Ed25519 signature
  (`X-Pack-Signature`), checked when downloaded and every time the cached copy is read. An
  unsigned or modified pack is not loaded; the embedded pack is used instead.
- HTTP redirects are never followed, so a token or license key is never resent to another
  host, and responses are bounded.
- `--pack-file` refuses `--cloud-read-access` and posts no comment: offline means no network.
- Text from the change (file names, addresses, messages, suggestions) is escaped in Markdown
  tables, code fences and the terminal.
- The configuration file is validated strictly: unknown keys and values of the wrong type are
  refused. `categories: credential` (a string) used to mean every category.
- Baselines are written atomically, readable by their owner only, without finding messages,
  and a malformed one is refused.

### Changed

- `.tf.json` files block (`unsupported_file_format` is high). Exclude generated ones with
  `ignore_paths`.
- `iam_wildcard` judges each statement of a policy it cannot evaluate on its own, so a
  `Condition` in one statement no longer hides a public principal in another, and reports
  `NotAction`, `NotResource` and `NotPrincipal` in an `Allow`.

## [v1.7.0] — 2026-12-02

### Added

- Kubernetes, Helm and Cloudflare. The scanner embeds a `kubernetes` pack (provider 3.6.0, 47
  of its 81 resource types, the namespace, PVC and PV types marked stateful), a `helm` pack
  (3.3.0, `helm_release`) and a `cloudflare` pack (5.29.0, 43 of 289 types, zones, DNSSEC, R2,
  KV, D1, queues, Stream, tunnels and accounts marked stateful). A license key fetches the
  full packs. Unknown arguments, ForceNew replacements and missing `prevent_destroy` work
  on them as on AWS, Azure and Google Cloud, and `--providers auto` detects them.
- The ForceNew extractor reads the three providers: Kubernetes SDKv2 resources registered in
  `provider.go` with their metadata helpers, Kubernetes Plugin Framework resources, Helm,
  and Cloudflare's generated Plugin Framework code. 95 of 97 Kubernetes SDKv2 resources,
  all 6 of its Framework resources, `helm_release` and all 289 Cloudflare resources resolve.
- Twelve experimental rules, reporting without blocking: `k8s_privileged_container`,
  `k8s_privilege_escalation_allowed`, `k8s_host_namespace`, `k8s_host_path_volume`,
  `k8s_binding_to_everyone`, `k8s_rbac_wildcard`, `helm_repository_over_http`,
  `helm_set_secret_literal`, `cloudflare_ssl_off_or_flexible`,
  `cloudflare_min_tls_below_1_2`, `cloudflare_r2_public_dev_url` and
  `cloudflare_access_bypass`. Each has at least five positives and three near misses in the
  benchmark.
- The rule format accepts `only_when_attribute_matches` and
  `only_when_block_attribute_matches`: a rule can apply only when a neighbouring argument
  has a given value, such as `value` on a Cloudflare zone setting whose `setting_id` is
  `ssl`, or a Helm `set` entry whose `name` is a password key.

### Changed

- Nested arguments are checked at every depth the schema describes, not only in first-level
  blocks: `spec.template.spec.container` in a Kubernetes pod template is checked, and so are
  object values (`rules = [{ ... }]`, `settings = { ... }`), the way Plugin Framework
  providers such as Cloudflare v5 and Helm 3 are written. An unknown key in an object gets
  its own wording: Terraform may drop it without an error. Map values, dynamic blocks and
  objects with a computed key are not judged. ForceNew changes are compared at every depth
  too, where the path leads to exactly one block or object in both revisions. Rules that
  read nested blocks, such as the credential rules, read object values as well.
- `credential_value_hex` no longer reports identifiers: a 32-character hex value under a name
  ending in `id`, `ids`, `identifier`, `tag` or `pool`, or under the lists of identifiers
  Cloudflare uses (`zones`, `roles`, `allowed_idps`). A certificate is public, and a
  `page_token` is a pagination cursor; neither is reported as a credential.

## [v1.6.0] — 2026-11-29

### Added

- `tf-predeploy-firewall-mcp`, an MCP server for coding agents, with one tool,
  `scan_terraform`: it scans a repository's uncommitted, staged or full Terraform, or file
  contents passed in the call with their previous version, and returns the findings, their
  suggested fixes and the block verdict. Standard library only, over stdio. Setup for Claude
  Code, Codex and OpenCode is in `docs/coding-agents.md`.
- `--autofix-region eu` runs the hosted auto-fix through Bedrock's EU inference profile, so
  the files sent for correction stay in the EU. `us` stays the default.
- `--autofix-endpoint` and `--autofix-model` request corrections from your own
  OpenAI-compatible model (vLLM, Ollama, Azure OpenAI, Mistral and others). The files go only
  to that endpoint; the hosted service is asked, with the license key alone, whether the plan
  includes auto-fix. The Action has matching inputs, including `autofix-endpoint-key`.
- `--pack-file` (and `TFPDF_PACK_FILES`) scans with extended packs read from signed files,
  for environments without network access. The scan then makes no call to the hosted
  service: the license key is ignored and `--autofix` is refused. Files are signed with
  Ed25519, valid for 90 days, and verified with the standard library only; an expired or
  untrusted file leaves its provider on the embedded pack. See "Scans without network
  access" in the usage guide.
- Contextual severity. An open ingress rule is **critical** when it exposes every port or an
  administration or database port (22, 3389, 3306, 5432, 6379, 27017…), **medium** when it
  exposes only port 80 or 443, **low** for ICMP alone. `missing_lifecycle` is **low** on a
  resource that already sets `deletion_protection = true`. Findings under a non-production
  path (`examples/`, `test/`, `fixtures/`, `samples/`, `demo/`, `sandbox/`…) drop to **low**,
  except credentials, unreadable files and custom rules; data-loss findings under `prod/`,
  `production/` or `prd/` rise one level. Every moved finding states why at the end of its
  message. Configure with `contextual_severity`, `nonproduction_paths` and
  `production_paths`, or `SCANNER_CONTEXTUAL_SEVERITY=false`.
- Twelve experimental rules for production reviews: `open_ipv6_cidr` and
  `open_ipv6_cidr_in_block` (`::/0`), `backups_disabled` (`backup_retention_period = 0`),
  `point_in_time_recovery_disabled` (DynamoDB), `s3_versioning_suspended`,
  `kms_key_rotation_disabled`, `lambda_url_unauthenticated`, `eks_public_endpoint_open`,
  `cloudfront_allows_http`, `encryption_block_disabled` (OpenSearch and Elasticsearch),
  `azure_storage_public_blobs` and `cloud_sql_ssl_not_required`. They report and never
  block; the benchmark case `production-hardening` holds their positives and near misses.

- The PR comment and the terminal summary end with an informational line counting the
  resources, by type, of a covered provider that the loaded schema packs do not describe,
  for example "3 resource(s) (2 type(s)) not checked against a provider schema". Those
  resources skip the unknown-argument and ForceNew checks; the line says so, lists the
  types, and never changes the verdict. The same count goes to stderr as a scan note, to
  SARIF as a run notification of level `note` (never a result), and to GitLab Code Quality
  as one `info` issue with a stable fingerprint.
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue templates for false positives, missed
  findings and bugs, and a pull request template.
- `docs/go-parity.md`, holding the historical Go comparison instructions.

### Changed

- `--autofix`, the Action input and their messages name Scale as a plan with AI auto-fix,
  alongside Starter and Growth.
- `force_new_change` no longer reports a non-literal ForceNew attribute whose expression is
  written identically in both revisions. A full-repository scan of 21 public module
  repositories went from 1,389 such findings to none; a changed expression is still reported.
- `unresolved_guard_value` no longer reports a guard whose value is only a reference to what
  another resource, data source or module computes, such as
  `data.aws_caller_identity.current.account_id`: the provider fills it in, and it is never
  the wildcard a guard looks for. A value built from a variable, a local, `each`, or with an
  operator is still reported.
- `open_cidr` no longer reports module inputs named like outbound settings and routes, such
  as `egress_cidr_blocks` and `nat_gateway_destination_cidr_block`.
- The Go parity CI job no longer runs on pull requests; it runs on `main`, weekly and on
  demand.
- The package, Action and README describe the scanner by what it checks, not as a tool
  for AI-generated code only.
- The single-dash long options (`-base-ref`) are documented as deprecated and planned for
  removal in a future major version.

## [v1.5.1] — 2026-11-26

### Fixed

- Static credentials in a `provider` block (`access_key`, `secret_key`, `client_secret`)
  are reported. Provider blocks were not parsed at all, so a key written there was found by
  nothing. They are now parsed as their own kind, `provider.aws` or `provider.aws.<alias>`,
  and only the credential rules look at them; custom rules see them only if their `match`
  lists the `provider` kind.
- The name of a Secret Manager secret is no longer reported as a hardcoded password:
  `secret` inside `secret_key_ref`, `secret_environment_variables`, `secret_volumes` or a
  Cloud Run volume's `secret` block, and `secret` on
  `google_secret_manager_secret_version`. Passing a secret this way is the recommended fix,
  and it blocked the merge at severity critical.
- `creation_token`, `client_token` and `idempotency_token` are no longer reported as
  credentials: they are idempotency keys, and EFS's `creation_token` blocked the merge.
- Arguments inside an attribute written with block syntax are checked against the schema,
  such as `cidr_block` for `cidr_blocks` in a security group's `ingress`. The embedded
  packs, regenerated at the same provider versions, now record the fields of attributes
  whose type is a list or set of objects; 28 resource types across the three packs gain
  such paths.

### Added

- The rule format accepts `skip_when_inside_block_types` in a `match` block: a nested
  attribute is skipped when a block around it is of one of the listed types.

## [v1.5.0] — 2026-11-22

### Added

- Google Cloud. The scanner embeds a `google` pack (provider 8.12.0) covering 42 resource
  types: compute, networking, load balancing, GKE, Cloud SQL, Cloud Storage, IAM, KMS,
  Secret Manager, Pub/Sub, Cloud Run, Cloud Functions, BigQuery, DNS and Artifact
  Registry. 30 Google types are marked stateful, so they need `prevent_destroy`. A
  license key fetches the full `google` pack (1,423 types) and a `google-beta` pack
  (1,531 types).
- Eight Google Cloud rules, `experimental` like every new rule: they report and never
  block until their findings have been reviewed on real repositories.
  `open_source_ranges` (a firewall rule admitting 0.0.0.0/0), `open_authorized_network`
  (0.0.0.0/0 in Cloud SQL or GKE authorized networks), `public_iam_member` (`allUsers`
  or `allAuthenticatedUsers`, outside Cloud Run and Cloud Functions invokers),
  `public_gcs_acl`, `basic_role_granted` (`roles/owner`, `roles/editor`),
  `gke_legacy_abac`, `deletion_protection_disabled` and `destroy_deletes_contents`. Each
  has at least five positives and three near misses in the benchmark (`gcp-*` cases).
- The rule format accepts `skip_when_resource_contains` in a `match` block: the resource
  is skipped when it has a top-level block of one of the listed types, such as `deny`.
- The ForceNew extractor reads the Google providers: their `registry.Schema`
  registrations, IAM schemas merged from `tpgiamresource`, nested blocks built by helper
  functions, and Plugin Framework resources.

### Changed

- Unknown-argument and ForceNew checks use the provider named by a resource's
  `provider` meta-argument when it is a variant of the type's provider. A google_*
  resource with `provider = google-beta` is checked against the google-beta pack, or
  skipped by those two checks when that pack is not loaded, never against the google
  pack. `missing_lifecycle` still applies to it. Its findings follow the `google-beta`
  version constraint and link to the google-beta documentation.
- `--providers auto` detects `provider = google-beta` and fetches the google-beta pack.
  Without that pack, the scan says which checks were skipped.

## [v1.4.0] — 2026-11-02

### Added

- `--cloud-read-access` now also rates ForceNew changes and plan-confirmed destroys
  and replacements by what the resource holds: `critical` when it holds data, `low`
  when it is empty or, for a bucket, does not exist. It reads DynamoDB tables
  (`dynamodb:DescribeTable`), ECR repositories (`ecr:ListImages`) and Redshift
  clusters (`redshift:DescribeClusters`), and `skip_final_snapshot` now covers
  DocumentDB, Neptune and Redshift clusters too. Add the new actions to the role to
  use them; a refused lookup keeps the static severity.
- Rule maturity. Each rule is `experimental` (reported, never blocks), `validated`
  (blocks only when listed in the new `enforce_rules` config key) or `stable` (blocks).
  Every rule that shipped before is `stable`, so nothing that blocked stops blocking.
  The report marks a finding from a rule that is not enforced.
- A labelled benchmark under `benchmarks/`: every rule is scored on positives and near
  misses, and a rule allowed to block must meet published acceptance criteria. See
  [docs/benchmark.md](docs/benchmark.md) and
  [benchmarks/RESULTS.md](benchmarks/RESULTS.md).
- `unresolved_value` (`unresolved_guard_value`, low, experimental): a guard setting whose
  value cannot be evaluated, such as `publicly_accessible = var.public` with no default,
  is reported as unverified instead of passing in silence.
- Changed `.tf.json` files are reported as `unsupported_file_format` (medium) instead of
  being skipped without a word; this scanner does not analyse Terraform JSON syntax.
- The rule format accepts `skip_resource_types` and `skip_when_attribute_equals` in a
  `match` block.

### Changed

- **A file that does not parse now blocks.** It was reported as an unknown attribute at
  `medium`, below the default threshold, so a syntax error — or a construct this parser
  rejects — let a pull request pass with nothing in the file checked. It is now
  `incomplete_analysis` / `unparsable_file` at `high`, on the line of the error. An
  unreadable `.tfvars`, `.tfvars.json` or `terragrunt.hcl` file, which only printed a
  warning, is reported the same way. A base revision that does not parse is reported at
  `low` (`unparsable_base_file`), since ForceNew changes in that file went unchecked.
- `open_cidr` no longer reports default routes (`destination_cidr_block`), egress rules
  (`aws_vpc_security_group_egress_rule`, `type = "egress"`) or egress network ACL entries,
  and `open_cidr_in_block` no longer reports `egress` blocks. Allow-all egress and a
  default route are how almost every VPC is built, and both rules block at `high`.
- `encryption_at_rest_disabled` no longer reports `infrastructure_encryption_enabled =
  false`: that setting removes a second layer, and encryption at rest stays on.
- Arguments that hold a digest of public content (`etag`, `*_hash`, `checksum`, `digest`,
  `md5`, `sha1`, `sha256`, `sha512`) are no longer read as hex or base64 secrets.
- Within the credential-value group, a PEM key, a JWT or a GitHub token is now named for
  what it is: the 40-character AWS secret key pattern, which matches part of each of
  them, is tried after them.

### Security

- Releases are built once and published with build provenance attestations, a CycloneDX
  SBOM and checksums; the Action image is also published to `ghcr.io` with its own
  attestation, and to PyPI once trusted publishing is enabled. See "Verify a release" in
  the [usage guide](docs/usage.md).
- The Action image is pinned: the base image by digest, the build backend and every
  Python dependency by version and hash (`requirements/`). It used to install whatever
  was newest when each run built it.
- Every action in the workflows is pinned to a commit SHA, credentials are not persisted
  in checkouts, permissions are declared per job, the release no longer uses a
  dependency cache or interpolates its input into shell, and CI audits the workflows
  (zizmor) and the locked dependencies (pip-audit). Dependabot proposes updates to every
  pin after a 14-day cooldown.

- Fewer false positives on credentials and IAM, from findings reported on real
  repositories:
  - A value written to be replaced is no longer reported as a credential, in `.tf`,
    `.tfvars` and Terragrunt files: a value in angle brackets (`<YOUR_API_KEY>`), one made
    only of `*`, or one containing `dummy`, `example`, `placeholder`, `replace`,
    `changeme`, `changeit`, `not-a-real`, `your`, `insert`, `redacted`, `todo`, `fake`,
    `sample` or `xxxx` (`REPLACE ME`, `your-api-key-here`, `sk-placeholder-not-a-real-key`,
    the AWS documentation keys). A weak password written in full, such as `password123`,
    is still reported.
  - `credential_value_entropy` and `tfvars_high_entropy` measure only attributes named
    like a secret (`passw`, `secret`, `token`, `key`, `credential`). They reported module
    `source` URLs, image digests and WAF regular expressions. Known credential formats are
    still recognized under any name.
  - `iam_document_wildcard_principal` no longer reports a `Deny` statement or one with a
    `condition` block, and `iam_document_wildcard_action` no longer reports a `Deny`:
    `DenyHTTP` and deny-unencrypted-transport statements are guardrails.
  - `iam_wildcard` evaluates a literal policy and judges each statement: a `Deny` grants
    nothing, and a `Condition` narrows only its own statement. A public `Allow` next to a
    conditioned `Deny`, which the text-wide check missed, is now reported. A policy built
    from variables is still read as text.
- The rule format accepts `value_not_placeholder`, `skip_when_block_attribute_equals` and
  `skip_when_block_contains` in a `match` block. `value_not_public` now survives
  `--print-rules`, which dropped it.

### Fixed

- **The parser looped forever on an unterminated quoted string at the end of a line**,
  such as `name = "${var.prefix-app"`, so one typo in a pull request hung the scan until
  the CI job timed out. The string now ends at the line break, as in HCL, and the lexer
  stops with a diagnostic if it ever stops advancing.
- `iam_document_wildcard_principal` never fired: `principals` sits inside `statement`,
  and the parser exposed one level of nested blocks only. Nested blocks are now read at
  every depth, so `principals { identifiers = ["*"] }` is reported.
- `weak_tls_policy` missed `TLS_1_0` (API Gateway), `ELBSecurityPolicy-2016-08` and
  `ELBSecurityPolicy-2015-05`, and TLS 1.3 policies with a TLS 1.0 or 1.1 floor
  (`ELBSecurityPolicy-TLS13-1-0-2021-06`).
- `encryption_in_transit_disabled` missed `https_traffic_only_enabled = false`, the name
  azurerm 4 and later use for `enable_https_traffic_only`.
- A versioned bucket holding only noncurrent versions was rated empty, so
  `force_destroy` on it dropped to `low`. The check now also lists versions
  (`s3:ListObjectVersions`, IAM `s3:ListBucketVersions`); without that permission, a
  bucket with no current object keeps its static severity.
- A network failure during a cloud lookup now keeps the static severity instead of
  failing the scan.

## [v1.3.1] — 2026-09-19

### Changed

- AI auto-fix is available on active Starter plans too. The hosted service allows 25
  requests a month on Starter and 1,000 on Growth, one per file; the CLI message,
  flag help, Action input and usage guide say so.
- Refreshed the embedded provider packs: AWS 6.59.0 to 6.65.0, Azure 4.81.0 to 5.6.0.
  They still cover 39 AWS and 41 Azure resource types. Arguments added by those
  releases stop being reported as unknown attributes, which blocked pull requests on
  valid Terraform; `azurerm` 5 also removed resource types, so a repository pinned to
  `azurerm` 4 keeps its schema findings only while its constraint allows 5.

### Fixed

- The warning about providers with no rule pack no longer says cost is among the
  checks they miss. Cost estimates were removed in v1.3.0.

## [v1.3.0] — 2026-09-13

### Added

- AI auto-fix for active Growth plans: `--autofix` / Action `autofix`, off by
  default. With a license key, the scanner sends the affected Terraform files and
  their unwaived findings to the hosted service, where Amazon Bedrock proposes one
  correction per file. The CLI shows a diff and asks before writing (preview only
  without a terminal); the Action posts proposals as review suggestions to accept
  with **Commit suggestion**. Nothing is staged or committed, and a failed or
  malformed proposal leaves files unchanged. See the [usage guide](docs/usage.md).
- Action input `head-ref`: the commit scanned and used for inline suggestions.
  Defaults to the pull request head.
- Hosted scan reports include the scan initiator, taken from `TFPDF_SCAN_ACTOR`,
  `GITHUB_TRIGGERING_ACTOR`, `GITHUB_ACTOR`, or `GITLAB_USER_LOGIN`. This is reported
  metadata, not proof of authorship.
- `--cloud-read-access` also adjusts `skip_final_snapshot` findings on
  `aws_db_instance` and `aws_rds_cluster`: a database that does not exist yet becomes
  `low`, an existing one `high`. The guard now also permits
  `rds:DescribeDBInstances` and `rds:DescribeDBClusters`; add them to the role policy
  to use this check. Without them, these findings keep their static severity.

### Changed

- Reorganized the English documentation around installation, usage, architecture,
  and contribution. Shortened and translated source and test explanations.

### Removed

- Cost estimates: the `static_cost` and `plan_cost_impact` rules, the bundled pricing
  tables, and the Action input `cost-impact-threshold-usd`. An old
  `cost_impact_threshold_usd` config key or `SCANNER_COST_IMPACT_THRESHOLD_USD`
  variable is ignored; GitHub warns about the unknown input until it is removed from
  the workflow.
- Centrally managed organization policy. Scans with a license key no longer fetch a
  policy from the hosted service; the local configuration applies.
- The `tfpdf-genpack` command is no longer installed with the scanner.

### Fixed

- A hosted quota refusal no longer hides the report or fails the build with exit
  code 3. The scan remains visible locally and in PR comments; only hosted recording
  is skipped. Findings determine the exit code.

## [v1.2.4] — 2026-09-06

### Fixed

- Respect module-level provider constraints when judging schema-derived findings.
  If the loaded schema falls outside the pinned range, warn and drop
  `unknown_attribute` and `force_new_change` findings for that provider. Other
  checks still run; the scanner does not assume an older provider's schema.
- Preserve declared provider source addresses in pinning suggestions. Use a known
  provider major version instead of a hardcoded constraint; omit an exact version
  fix when the provider is not covered.
- Avoid reporting public values as credentials. Check whole-value forms such as
  ARNs before substring matching, and exclude public attributes such as keys,
  fingerprints, policy statement IDs, and DNS records. Continue detecting known
  credentials embedded in scripts and multiline values.

## [v1.2.3] — 2026-09-06

### Fixed

- Include rule identity in baseline matching. Accepting `missing_lifecycle` no longer
  also accepts `s3_force_destroy` on the same resource and file merely because the
  two findings share a category.

### Changed

- Baseline format version 2 stores `rule_name`, including an empty name for findings
  without a rule. Version 1 remains readable with its original broader matching and
  a warning. Regenerate it with `--write-baseline` to use exact matching.

## [v1.2.2] — 2026-08-24

### Fixed

- Resolve repository identity for licensed local scans from the `origin` remote
  when CI variables are absent. Local usage, history, and repository-scoped settings
  now use the same owner/repository identity as CI. Warn when no identity can be
  resolved instead of silently skipping reporting.

### Added

- `--repo-name` / `TFPDF_REPO_NAME` explicitly selects the reported identity, taking
  precedence over CI variables and the Git remote.

## [v1.2.1] — 2026-08-24

### Added

- Ship `py.typed` so downstream consumers can use the package's type annotations.
- Add a compact terminal report grouped by rule, with `file:line` locations and
  shared explanations printed once. Automatically use text on a TTY and Markdown
  otherwise; `--format text|markdown` overrides the choice. Colors respect
  `NO_COLOR` and are disabled for redirected output.

## [v1.2.0] — 2026-08-24

### Added

- Optional `--cloud-read-access` / Action `cloud-read-access` uses AWS observations
  to adjust S3 `force_destroy` findings. The botocore guard permits only
  `sts:GetCallerIdentity` and `s3:ListObjectsV2`; object contents are not read.
  Missing credentials or access failures preserve static severity. `boto3` is an
  optional `aws` extra and is included in the Action image. See the
  [AWS guide](docs/cloud-read-access.md) for the current severity mapping and setup.

### Fixed

- Pass the Git ownership override with each command so container-mounted Action
  checkouts work even when GitHub changes `HOME`. Report ownership errors directly
  rather than incorrectly suggesting a missing base ref.
- Handle newlines in HCL comprehensions and guarantee parser progress after errors,
  preventing malformed or multiline input from hanging the scanner.

### Changed

- Rewrite the scanner in Python with the same rules, CLI conventions, and
  machine-readable outputs, checked against historical Go parity fixtures. The
  Action uses a Python container; local installation uses Git or release wheels
  instead of precompiled binaries. Single-dash long flags remain supported.
- Make Markdown finding order deterministic when findings share a file and line.
  The in-tree HCL parser retains source positions needed by reports and suggestions.

### Added
- **Eleven new detectors for guards that were explicitly switched off**, in
  four new categories: `public_exposure`, `encryption_disabled`,
  `permissive_iam` and `audit_disabled`.

  Found by measurement rather than by brainstorm. A corpus of 132 lines of
  realistic generated Terraform — a public database, a world-readable bucket,
  an S3 public-access block with all four switches off, IMDSv1, unencrypted
  volumes, a plaintext-capable TLS policy, a disabled CloudTrail, and three
  shapes of wildcard IAM policy — produced **five findings, all of them the
  same rule (`missing_lifecycle`), none of them blocking**. Fourteen genuinely
  dangerous lines, none reported. The same corpus now produces twenty-two
  findings and blocks the merge.

  What is new:

  - `public_data_store` — `publicly_accessible = true` on RDS, Aurora,
    Redshift, DMS.
  - `public_acl` — `public-read`, `public-read-write`, and `authenticated-read`,
    which reads as a restriction and means every AWS user on earth.
  - `s3_public_access_block_disabled` — any of the four switches set to
    `false`, on the resource whose entire purpose is that they are true.
  - `imds_v1_allowed` — `http_tokens = "optional"`, the SSRF-to-credentials
    path of the 2019 Capital One breach.
  - `encryption_at_rest_disabled` / `encryption_in_transit_disabled` — six and
    four attribute spellings respectively, set to `false`.
  - `weak_tls_policy` — a policy still naming TLS 1.0/1.1.
  - `audit_logging_disabled` — a trail switched off, scoped by resource type
    so a paused autoscaling schedule is not reported as a compliance failure.
  - `skip_final_snapshot` — filed under `missing_lifecycle`, because it is the
    same concern the reader already has documentation for.
  - `iam_wildcard` (compiled) and two declarative rules for
    `aws_iam_policy_document`.

  **Written values only, never an absent one.** That is the discipline the
  whole group is built on: a missing `encrypted` is the provider default on
  hundreds of resource types, and a scanner reporting defaults gets muted,
  taking its true positives with it. `encrypted = false` is a decision
  somebody made and a reviewer can be asked about.

  Deliberately not reported: `Resource: "*"` on its own, since a large family
  of actions takes no ARN (`s3:ListAllMyBuckets`, `ec2:Describe*`); a
  `Principal: "*"` narrowed by any `Condition`, which is the correct org-wide
  pattern; and an HTTP listener, because a port-80 listener that redirects to
  443 is right and the matcher cannot see the sibling block that would tell
  them apart.

  Verified against noise as well as detection: zero findings from these
  categories on 28 files of real production Terraform, and a
  `insecure_config_clean.tf` fixture of correct code is pinned in the same
  golden file as the positive corpus — so widening a pattern to catch one
  more real case shows up immediately as noise appearing in the clean half.

- **`iam_wildcard`, a compiled rule, because the matcher cannot see into a
  policy.** The form the AWS documentation uses and generated Terraform
  reproduces is `policy = jsonencode({…})` — a function call over an object,
  which the parser resolves to nothing, so `value_matches` has nothing to
  match against. Writing the rule only for heredoc policies, which do arrive
  as literals, would have caught the rarer spelling and missed the common one.
  It reads the attribute's raw source range instead, the same technique
  `unpinned_version` already uses, and reports the line the wildcard is
  actually on rather than the line the attribute starts on.

- **A second golden file, run against the full rule set.** The existing one
  covers a single category's detectors, which cannot show a new rule
  double-reporting a line another rule already covers. `testdata/golden/insecure_config.txt`
  runs every default rule over both the positive and the negative fixture.

### Fixed
- **A credential in a nested block was found by nothing at all.** Not a gap
  but a dead zone, produced by two rules interacting: the value-pattern
  checks deliberately skip attributes whose *name* already looks like a
  credential, so as not to report the same line twice — and the name check
  only walked top-level attributes. A nested `client_secret` was therefore
  excluded from the value checks for having a credential name, and excluded
  from the name check for being nested.

  `service_principal { client_secret = "AKIA…" }` on an AKS cluster — a
  literal AWS key, in a block shape that is entirely ordinary — produced no
  finding whatsoever. `auth { password }` and `environment { variables }`
  were equally invisible.

  The name rule now walks nested attributes too, and says which block the
  finding is in. The suggested variable name carries the block type
  (`prod_service_principal_client_secret`), since one resource can hold two
  blocks declaring the same attribute and a shared variable name would have
  the second fix quietly redefine the first.

  Purely additive: over the corpus this adds one finding and changes none.
  It was invisible to the existing tests because each rule was correct on its
  own — only their combination lost the attribute.

### Added
- **Rule packs can extend the built-in ones instead of replacing them.**
  `extends: builtin` layers a pack over the compiled-in rules, matched by
  rule id: override one to change its severity or wording, `disabled: true`
  to switch a single detector off, a new id to add your own. Everything else
  is inherited, and the scan reports exactly what happened.

  The two things people want are opposites — adding an org's rule must not
  silently drop the built-in ones, and correcting a built-in that misfires
  must be possible at all, which an add-only mechanism cannot do. Overriding
  by id is both, and it makes "change one severity" a four-line file rather
  than a fork of the whole pack.

  An override keeps the position of the rule it replaces, because order
  carries meaning: a group's members are ordered alternatives. Disabling an
  id that does not exist is an error rather than a no-op — it is what a typo
  looks like, and the consequence of guessing would be that the rule you
  meant to switch off is still running. Merged packs are revalidated from
  scratch, since two valid packs can combine into an invalid one.

  This makes `custom_rules:` the legacy path. It is unchanged and is not
  going away — three lines of config is a fair way to say "we also forbid
  X" — but a pack does everything it does, in the same vocabulary as the
  built-in rules.

### Changed
- **The detection rules are data, not Go.** What each built-in rule looks
  for, its severity, the wording of its finding, the one-click fix it offers
  and the documentation a reader lands on are now declarations in a YAML rule
  pack (`internal/ruledef/rules.yaml`), embedded in the binary. `--print-rules`
  writes it out and `--rules <file>` runs against your edited copy — no Go
  toolchain, no release. A pattern that misfires on your repository is
  something you can correct today.

  Rules were in Go for no better reason than that the scanner is; the cost
  was that improving a sentence someone found confusing, or narrowing a
  regex that overfired, required a release. Four hundred lines of the rule
  documentation were Markdown inside Go string literals.

  What did *not* move is the more interesting half. Anchoring a finding to a
  line, offering a fix precise enough for GitHub's "Commit suggestion"
  button, and confirming a match by measuring it are exactly what a
  declarative matcher cannot express — and exactly what this scanner does
  that a plan-JSON policy engine does not. Those traversals stay compiled and
  declare themselves in the pack with an `engine:` key, so a rule's identity,
  parameters and documentation still live in one file. The vocabulary a rule
  may invoke is a fixed list of named predicates with no expression language
  and no plugin path: this runs inside other people's CI, and a rule format
  that can execute is one that can be weaponised.

  Verified by pinning all 27 findings a purpose-built corpus produces —
  messages, suggestions, fixes and notes in full — before the change and
  asserting them after, and by diffing a full scan of this project's own
  infrastructure: 39 findings, byte-identical. `docs/rules.md` regenerated
  from the pack differs from the previous version only in the line naming
  what generated it.

  `custom_rules:` in your config is untouched and still adds to the built-in
  rules. See `docs/rule-packs.md`.

### Added
- **Rule packs refresh themselves weekly.** A scheduled workflow resolves the
  newest AWS and Azure provider releases, regenerates both packs, verifies
  the scanner still builds and passes against them, and opens one PR per
  provider when anything changed.

  Staleness here is not reduced coverage, it is false positives: arguments
  added by a new provider release are absent from an old pack, so the
  unknown-attribute rule reports valid Terraform as hallucinated — at
  severity high, which blocks a PR. Both providers ship roughly weekly.

  It opens a PR rather than pushing: a pack change alters what every
  customer's CI blocks on, and the generation summary (types covered,
  ForceNew resolution rate) is exactly what a human should glance at first —
  a sharp drop in that rate means the provider restructured its source and
  the extractor needs attention, not that the data changed.

- **Unpinned module and provider versions are flagged.** A registry module
  with no `version`, a git source with no `?ref=`, a `?ref=main` anyone can
  move, or a provider in `required_providers` with no constraint. Two
  problems, and the second is the serious one: the plan a reviewer approved
  and the plan that runs an hour later can differ with no commit here to
  explain it, and whoever can push to that branch decides what runs against
  your cloud account with your credentials.

  It belongs beside the hallucination checks because generated Terraform
  almost never writes a version constraint — a model asked for "a VPC
  module" emits a source and moves on. Local modules (`./modules/vpc`) are
  never flagged: this repository's history is their version. Nor is a ref
  whose shape isn't recognised, since accusing someone's release scheme of
  being a branch would be a false positive.

- **`.tfvars` files are scanned.** They were invisible, which was the widest
  gap between what this tool claimed and what it did: a `.tfvars` file is by
  design the place values live, so someone told to move a password out of
  `main.tf` very often moves it into `terraform.tfvars` and commits that.
  The tool's own suggested fix even recommended "a tfvars file that isn't
  committed" — while never checking whether one was.

  `terraform.tfvars`, `*.auto.tfvars` and their `.json` forms are all
  covered, in every scan mode, with nested objects and lists walked so a
  credential inside a map of settings is found too. Values are judged by
  exactly the same standard as resource attributes — the credential-name,
  known-format, entropy and open-CIDR checks are shared, not reimplemented.

  Only git-tracked files reach the scanner, so a properly gitignored
  `.tfvars` is never flagged. And because the same scan runs pre-commit, the
  advice is worded as the condition it is: rotation is required *if the file
  is already committed*, not asserted as fact when nothing is disclosed yet.

### Fixed
- **A build command was reported as a leaked AWS secret key.** The 40-char
  base64 pattern matched any long run of `[a-z0-9/+]`, which an ordinary file
  path reaches easily — `infra/terraform/build/dashboard/bootstrap` is 41 —
  so a `local-exec` command was flagged at *critical* severity. Found by
  running the scanner against this project's own Terraform.

  A credential pattern may now carry a confirmation check applied to the
  matched text. The base64 one requires mixed case, digits and high entropy
  (which base64 of random bytes has and a lowercase path does not); the
  "high-entropy hex string" pattern now actually measures entropy, so a
  repetitive run of valid hex characters no longer qualifies. Detection of
  real keys is unchanged — AWS's own canonical example secret still matches.

- **A GCP repo was told it had coverage it never had.** `google` was listed
  as a fetchable provider in v1.1.0 while no GCP pack was ever generated, so
  a licensed scan announced that coverage "falls back to the embedded pack"
  for a provider with no embedded pack — degraded coverage reported where
  there was none. GCP is removed until a pack ships: a provider is listed
  once its packs exist, not before.

  The silent half of that defect is fixed too, for every provider. Value-based
  rules (credentials, entropy, open CIDRs, custom rules) need no schema and
  fire on any provider, so an uncovered one previously produced a report that
  looked complete while the schema-driven rules sat inert. The scan now names
  the uncovered providers and states exactly which checks did and did not run.
  Utility providers (`random`, `tls`, `null`, …) are exempt — they will never
  have a pack, and warning about them every scan would train people to skip
  the line that matters.

## [v1.1.0] — 2026-08-14

### Added
- **High-entropy secret detection.** Known formats (AWS keys, JWTs, PEM
  headers, GitHub tokens) were already caught by shape; the random API token
  some SaaS minted has no shape at all, and enumerating every vendor's
  format is a race that can't be won. Randomness is the one property they
  all share, so string literals ≥24 chars with per-character entropy above
  what any cloud identifier format produces are now flagged — at `high`, not
  `critical`, because a statistical accusation must not claim certainty.
  Tuned against false positives first: ARNs, resource IDs, UUIDs, URLs and
  Azure resource paths are excluded by prefix or fall below the threshold
  naturally, and the test pins both directions. Known formats still win —
  an AKIA key reports as an AWS key, never vaguely as entropy.

- **Cost estimation without a plan.** `cost_impact_threshold_usd` now works
  on repos that never wire a plan JSON into the scan: a static estimator
  reads the `.tf` diff directly — a new resource of a priced type at its
  list price, a pricing-driving attribute change as its before/after delta.
  Decreases never fire, and count/for_each are deliberately ignored rather
  than guessed at. When a plan JSON is supplied, only the plan-based
  estimator runs — the same PR is never billed twice by two estimators that
  could disagree.

- **`--rules-dry-run`.** Tests the config's `custom_rules` against the whole
  repo and prints what each rule matched — including "0 match(es)", which is
  the line a rule author most needs: a rule that silently matches nothing
  looks exactly like a working one until the incident it should have caught.
  Always exits 0 (except on a config that doesn't parse), posts nothing,
  reports no usage, applies no suppressions.

- **GitLab support.** The scanner detects GitLab CI's predefined variables
  and speaks merge requests natively: the report upserts as one MR note,
  applicable fixes post as inline discussions with the **Apply suggestion**
  button (GitLab's fence is range-relative — `suggestion:-0+2` — where
  GitHub's replaces the anchored range; the scanner renders whichever
  grammar the ambient forge uses, from the same Fix), and a new
  `--codequality-output` writes the Code Quality report GitLab's MR widget
  renders with no token at all. Suggestions refuse to post when the MR head
  moved since the scan — pinning one-click fixes to lines that no longer say
  what the scan saw is the one failure this feature must never have.
  Licensing identity falls back from `GITHUB_REPOSITORY` to
  `CI_PROJECT_PATH`, and the base ref defaults from
  `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`. See
  [docs/gitlab-ci.example.yml](docs/gitlab-ci.example.yml).

  The host-neutral parts (inline comment shape, diff-hunk arithmetic,
  outcome accounting) moved to `internal/forge`, which is what a Bitbucket
  client would implement if demand ever justifies one.

- **Azure support.** Rule packs for azurerm 4.81.0, generated the same way
  the AWS ones are: the full argument surface from `terraform providers
  schema -json` (1,141 resource types), ForceNew flags extracted from the
  provider's own Go source (1,054 types carry them; azurerm registers
  resources structurally rather than via AWS's doc annotations, so it got
  its own collector for both its untyped registration maps and its typed
  `ResourceType()`/`Arguments()` resources), plus hand-curated judgment: 44
  data-holding types that warrant `prevent_destroy`, and coarse monthly
  prices for 29 types. A 41-type base pack ships free in the binary; the
  full pack is served to licensed orgs like the AWS one.

  Writing the Azure packs surfaced two fixes that were latent for AWS. The
  credential name matcher was an exact-word list (`password`, `secret`, …)
  and simply missed Azure's vocabulary — `administrator_login_password`
  carrying `"Hunter2!"` sailed through; it now matches by suffix, with the
  key-ish names (`public_key`, `kms_key_id`, `partition_key`) explicitly
  kept out, and a test pinning both directions. And genpack's schema
  resolver, when it met `Schema: someFunc()`, walked past the call and could
  mistake a nested block's schema for the resource's top level — silently
  wrong ForceNew data, not just missing. The AWS packs were regenerated
  after the fix and came out identical, so that bug never shipped wrong AWS
  data; it just would have for Azure.

- **The scanner runs at your desk, not only in CI.** Releases now attach
  static binaries for Linux, macOS and Windows (amd64/arm64), and two new
  modes make them useful without a PR: `--uncommitted` scans everything
  changed since HEAD — staged, unstaged and untracked files alike, since the
  brand-new `main.tf` nobody has `git add`ed is exactly what the question is
  about — and `--staged` scans the git index, judging partial staging on
  what the commit will actually contain. Both work on a repo's very first
  commit, exit 1 at the block threshold like CI does, and never post
  comments or report usage.

  A `.pre-commit-hooks.yaml` makes it a three-line
  [pre-commit](https://pre-commit.com) hook. This is the moment the finding
  is cheapest: before a secret enters git history, removing it is an edit;
  after, it's a rotation.

  The binary is now `cmd/tf-predeploy-firewall` (was `cmd/scanner`), so
  `go install` produces a binary with the tool's actual name, and `--version`
  reports the release it was built from (also stamped into SARIF).

- **Multi-provider plumbing.** The knowledge base loads any number of rule
  packs for any number of providers side by side — resource type prefixes
  (`aws_`, `azurerm_`, `google_`) are the namespace, so lookups need no
  routing and one provider's answers cannot change because another's pack is
  loaded. Licensed scans fetch one extended pack per provider actually used
  in the changed files (detected from block headers; `providers:` overrides),
  instead of always and only fetching AWS. `genpack --provider azurerm`
  derives every path from the provider name. Coverage now records one
  provider version per provider — the single version field it replaces was
  silently overwritten by whichever pack loaded last.

  This is the plumbing that made shipping the Azure pack (above) a data
  drop instead of a code change; a GCP pack would land the same way.

- **Every finding links to the provider documentation** for its resource type,
  pinned to the provider version the rule pack was generated from. A scanner
  that says an argument doesn't exist and offers no way to check gets argued
  with; one that links the argument list gets believed or corrected, and both
  beat a standoff. The link rides on the resource address in the PR table, in
  the inline suggestion, and in each SARIF result's properties.

  Packs describe resource types only, so a data source with no resource of the
  same name (`aws_caller_identity`, `aws_availability_zones`) gets no link.
  Guessing the URL would work most of the time and send someone to a 404 the
  rest of the time, which is the worse failure for a link whose whole job is
  to let a finding be verified.

- **Rules explain themselves in Code Scanning.** Each SARIF rule now carries a
  full description, rendered help markdown, and a `helpUri` into the new
  [`docs/rules.md`](docs/rules.md) — what the rule detects, why it is worth
  interrupting a merge for, and how to suppress or tune it. An alert opened by
  someone who never ran the scan previously showed a single sentence.

  The documentation file is generated from the same source as the SARIF help,
  and a test fails if the two drift: a category with no section would be a
  dead link in somebody's security dashboard.

- **One-click fixes.** Findings whose fix is unambiguous are now posted as
  inline review comments carrying a GitHub `suggestion` block, applied with
  the **Commit suggestion** button rather than retyped. Covers the three
  `prevent_destroy` cases and credentials written inline as string literals.

  This is a deliberately narrow feature. A suggestion is committed to the
  branch by a button press, so anything less than byte-exact would commit
  broken HCL on someone's behalf: a fix is only offered when the value is
  written inline (not reached through a variable this tool can't rewrite), it
  occupies whole lines, and the generic fix is the only correct one. Every
  other finding keeps its pasteable snippet in the summary comment, which
  still lists everything.

  The credential suggestion notes that it leaves the variable undeclared —
  Terraform then fails loudly at plan time, which is a much better outcome
  than a committed password — and that the old value remains in the branch's
  git history and needs rotating.

  Two bounds, both reported on stderr rather than applied silently: GitHub
  only accepts comments on lines present in the PR diff, and no more than 20
  inline comments are posted per review. Re-running is safe — suggestions
  already on the PR are recognized by content, not by line number, so a
  rebase or an unrelated edit above them doesn't repost the set. Disable with
  `suggestions: false`.

- **Baseline mode (`--baseline`, `--write-baseline`)** — record the findings a
  repository already has, so they stop blocking merges while anything new
  still does. This is what makes the scanner adoptable on an existing estate:
  before it, the only response to a wall of pre-existing findings was to lower
  `block_threshold` until the tool went quiet, which is uninstalling it with
  extra steps.

  Baselined findings stay visible in the PR comment, in their own collapsed
  section — the debt is never hidden, just de-fanged. Matching is on
  category + resource + file, never on line number, so an unrelated edit above
  a finding doesn't resurrect it; entries that no longer match anything are
  reported as prunable rather than silently dropped.

- **`module` and `data` blocks are scanned.** The parser only ever looked at
  `resource` blocks, which meant a mature repo — mostly module calls — was
  largely invisible, and a `module "rds" { master_password = "hunter2" }` went
  straight through. Value-based rules now apply to all three kinds;
  schema-driven rules (unknown attributes, ForceNew, prevent_destroy) stay
  resource-only, since module inputs have no provider schema to check against.

- **`var.x` and `local.y` are resolved** from `variable` defaults and `locals`
  blocks, directory-scoped the way Terraform scopes them. A password sitting
  in a variable default is a hardcoded credential one indirection away, and it
  is the more common mistake of the two; previously a single reference was
  enough to hide from every value-based rule.

  Findings name the indirection — *"resolves to a hardcoded string literal
  (via var.db_password)"* — so a report on a line that merely reads
  `var.something` doesn't read as a false positive. Anything not statically
  resolvable stays unresolved and is skipped exactly as before, so this can
  only ever surface more findings, never different ones.

## [v1.0.0] — 2026-08-13

First tagged release since `v0`, and the one that matters: everything below
had been sitting on `main` unreleased, so every workflow pinned to `@v0` was
running the July build.

**If you are on `@v0`, you were getting false positives that blocked PRs on
valid Terraform.** The `v0` tag now points here too, so no one is left on the
old build; `@v1` is the tag to pin going forward.

Nothing was removed: every `v0` action input still exists and behaves the
same, and every resource type the old schema covered is still covered (39
types now, against 33, and 71 arguments on `aws_instance` against 29).

### Changed
- **Provider knowledge is now generated, not hand-curated.** All of it lives
  in *rule packs* built by the new `cmd/genpack` from two authoritative
  sources: `terraform providers schema -json` for the argument surface, and
  the AWS provider's own Go source for the ForceNew flags that schema
  doesn't expose (SDKv2 `ForceNew: true` and Framework `RequiresReplace()`,
  1234/1234 and 452/459 resources resolved respectively).

  Coverage went from 33 hand-listed resource types to **1,699**, and from 18
  types with ForceNew data to **1,485**. Nesting is now handled at any depth
  via dotted block paths, not just one level.

  This fixes wrong data in both directions:
  - The curated schema listed **29 arguments for `aws_instance`**; the
    provider declares **71**. Every omission (`launch_template`,
    `cpu_options`, `hibernation`, `network_interface`, …) was reported as a
    hallucinated attribute at severity `high` — a blocked PR on valid
    Terraform. This was the single largest source of false positives.
  - `identifier` was listed as ForceNew on `aws_db_instance`. It isn't: the
    provider renames in place. The scanner was warning that a rename would
    destroy a production database.

  `schema.AWS`'s map fields are replaced by accessors (`ResourceSchema`,
  `ForceNew`, `IsCritical`, `PricingFor`) so entries decode lazily — the full
  pack is ~14 MB of JSON and a scan touches a few dozen types.

- **Open-core split.** The scanner, every rule, and the free base pack (39
  common AWS types) stay MIT-licensed and work with no account and no network
  call. The extended pack (all 1,699 types) is fetched with a license key.
  Both packs are cut from the same generated data, so they can never disagree
  about a type they share.

### Added
- **Extended rule pack delivery** — `GET /v1/rulepacks/aws`, cached on the
  runner for 24h and revalidated with an ETag (steady state: a 304, no body).
  Fails soft in every direction: control plane unreachable → cached pack;
  no cache → the embedded base pack; corrupt pack → base pack. Each case
  warns on stderr rather than silently scanning with less coverage, and none
  of them can fail a scan. `TFPDF_CACHE_DIR` points the cache at a directory
  CI already restores.
- Every scan now logs which packs it loaded, the provider version they
  describe, and how many resource types they cover — so "why didn't it catch
  this?" has an answer.
- **Per-finding waivers (Starter+)** — an admin accepts a specific finding
  (matched by category + resource + file, not by line — line drifts on
  unrelated edits) from the dashboard instead of lowering `block_threshold`
  for everything else. Fetched once per scan (`GET /v1/waivers`, fails open
  if unreachable). A waived finding never disappears from the PR
  comment — it moves to a separate, collapsed section with its
  justification — and is excluded from SARIF output and the block decision.
- **Scheduled drift audit (`--full-repo-scan`)** — scans every `.tf` file
  currently in the repo, not just a PR's diff, for a cron-triggered job
  against the default branch. Catches Terraform that was clean when it
  merged but no longer is because the scanner's own rule/schema coverage
  grew since then. ForceNew-change detection naturally finds nothing
  (there's no diff to compare against); unknown-attribute, tutorial-pattern,
  and missing-lifecycle findings run at full strength against current
  content.
- **Terragrunt support** — `terragrunt.hcl` files' `inputs` and
  `remote_state.config` maps (recursively, including nested maps) are now
  scanned for the same hardcoded-credential and open-CIDR patterns
  `TutorialPatternRule` already applies inside `.tf` resource blocks.
  Previously invisible to the scanner entirely, since it only ever
  considered `*.tf` files — a real gap for Terragrunt users, since
  `inputs` commonly carries exactly the kind of secret this tool exists to
  catch. Picked up by both the PR-diff scan and `--full-repo-scan`.
- **Per-repo policy overrides** — `GetPolicy` accepts the scanning repo's
  full name and merges a repo-specific override on top of the org-wide
  policy, per field, so one repo can tighten (or loosen) just its block
  threshold without restating the whole policy.
- **Finding detail reporting** — usage reporting (`--license-key`) now
  sends each finding's category, severity, resource, file/line, and
  message, not just a bare count — the paid dashboard's Reports/Trends/
  Audit Log can finally show what was actually found, not just a number.
- Badge (static, shields.io) and step-by-step required-status-check
  instructions in the README — turning this from an FYI comment into an
  actual merge gate, and a lightweight organic-growth lever for public repos.

## [v0] — 2026-07-14

### Added
- **Phase 1: static scan** — no cloud credentials, no `terraform plan`, no state.
  Detects, on the `.tf` files changed in a PR:
  - Unknown/hallucinated attributes (curated AWS provider schema, 27 resource types).
  - Tutorial-copy patterns: hardcoded credentials (by attribute name *and* by value
    pattern — AWS keys, PEM keys, JWTs, GitHub tokens), `0.0.0.0/0` CIDRs (including
    inside `ingress`/`egress` nested blocks), generic placeholder names.
  - ForceNew attribute changes (top-level and nested-block) on pre-existing resources.
  - Missing `lifecycle { prevent_destroy = true }` on stateful/critical resources.
  - Suggested fixes: a pasteable HCL snippet in the PR comment for missing-lifecycle
    and hardcoded-credential findings (a suggestion, not a computed file patch —
    this tool never has write access to the repo).
- **Custom rules (policy-as-code)** — declarative YAML rules (`custom_rules` in
  config): resource type + optional nested block + optional attribute/regex match.
  No eval/exec surface by design — this tool runs inside other people's CI, so
  letting org config execute arbitrary code was never on the table. Findings
  appear under category `custom:<id>`.
- **Phase 2: `terraform plan` analysis (optional, `--plan-json`)** — still no cloud
  credentials or terraform execution in this tool; reads a plan the user already
  generated in their own job.
  - Confirmed destroy/replace, straight from the plan's own diff engine.
  - Unexpected drift: a sensitive attribute changes in the plan but wasn't touched
    by the PR's own `.tf` diff.
  - Large blast radius: too many destroy/replace actions in one plan (configurable
    threshold).
  - Cost impact: estimated monthly AWS bill increase from a curated, region-agnostic
    pricing table (configurable threshold, disabled by default) — an early-warning
    FinOps signal, not a billing-accurate quote.
  - Phase 1's ForceNew heuristic is deduplicated against phase 2's confirmed replace
    for the same resource, so a real plan doesn't produce two findings for one problem.
- Two-tier suppression: inline `# tf-firewall-ignore: <category>` comments, and a
  global `ignore_rules` list in `config/default.yml`.
- SARIF 2.1.0 output (`--sarif-output`) for GitHub Code Scanning inline PR annotations.
- PR comment is upserted (edited in place on re-runs), not reposted every push.
- Configurable severity gate (`block_threshold`, default `high`) via config file,
  env var, or GitHub Action input.
- Docker-based GitHub Action (`action.yml` + `Dockerfile`), ~51 MB image.
- Curated AWS knowledge lives entirely in `internal/schema/data/*.json` — extending
  coverage never requires a Go code change.

### Fixed
- Sensitive values from `terraform plan` (marked via `before_sensitive`/
  `after_sensitive`) are now redacted in drift findings instead of being printed
  in plaintext into PR comments and SARIF output.
- Plan addresses inside modules or behind `count`/`for_each`
  (`module.db.aws_db_instance.x[0]`) are normalized before matching against the
  PR's own `.tf` diff — previously every resource inside a module was misreported
  as drift, which is the standard real-world Terraform layout.
- Data source reads (`mode: "data"` in the plan) are excluded from all phase-2
  rules; they were never meant to trigger destroy/replace/drift findings.
- `loadConfig` now applies `SCANNER_BLOCK_THRESHOLD` /
  `SCANNER_PLAN_BLAST_RADIUS_THRESHOLD` env var overrides even when no config
  file is present — previously a missing file short-circuited before the env
  checks ran, so env-only configuration silently had no effect.

### Infrastructure
- Full test coverage across all 10 packages, including a black-box integration
  suite in `cmd/scanner` that builds the real binary and runs it against
  temporary git repositories.
- MIT license, `.dockerignore`, CI (`go build` / `go vet` / `go test` / Docker
  build) on every push and PR.

---

Earlier history (pre-`v0` tag) was the initial MVP scaffold: project structure,
the four phase-1 rules, and the first Docker action packaging.
