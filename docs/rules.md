<!-- Generated from tfpdf/ruledef/rules.py. Do not edit by hand:
     edit the pack, then run "pytest --update-docs". -->

# Rules

Every finding this scanner produces belongs to one of the categories below.
Each says what it detects, why it is worth interrupting a merge for, and how
to disagree with it — a rule you can't turn off is a rule that gets the whole
tool turned off.

Suppression works at four levels, narrowest first:

| Scope | How |
|---|---|
| One line | `# tf-firewall-ignore: <category>` above or on the line |
| One path | `ignore_paths:` in `.github/tf-firewall.yml`, optionally scoped to categories |
| One category, everywhere | `ignore_rules:` in the same file |
| Everything that exists today | a committed baseline (`--write-baseline`) — keeps findings visible but non-blocking |

## unknown_attribute

**Unknown/hallucinated attribute**

An argument that the provider does not declare for this resource type. Terraform rejects it at plan time; the value of catching it here is that nobody waits for a plan to find out.

### What this means

The argument isn't part of the resource type's schema in the provider version
this scanner checked against. Terraform will reject it with
`An argument named "…" is not expected here` — this finding is that
error, delivered before CI spends a plan on it.

Nested arguments are checked at every depth the schema describes: inside
blocks, such as a container in a Kubernetes pod template
(`spec.template.spec.container`), and inside object values, which is how
Cloudflare v5 and Helm 3 write nested settings (`rules = [{ ... }]`). An
unknown key in an object is the worse case: Terraform may drop it without an
error, so `terraform validate` passes and the setting silently does nothing.
Map values (`labels`, `data`, `tags`), dynamic blocks and objects with a
computed key are not judged.

The same check covers `data` sources, `provider` blocks
(`unknown_data_or_provider_argument`) and the inputs and outputs of the most
used public registry modules (`registry_module_mismatch`). A call without a
`version`, or open to releases newer than this scanner knows, is reported only
for a missing required input or a likely misspelling.

Other findings here are errors `terraform validate` stops on: a function that
does not exist, a missing required argument, an unknown block, a name that is
not declared, an input a local module does not have, a dependency cycle.

### Why it matters

This is the most reliable signature of generated Terraform. A model asked for
an argument that ought to exist will produce one that sounds exactly right,
and it fails only once the plan runs — often after a reviewer has already
approved the diff.

### How to fix it

Open the linked provider documentation for the resource type and compare the
argument list. Usually it is one of:

- a near-miss on a real argument name,
- an argument that belongs in a nested block rather than at the top level,
- an argument removed in a provider major version, such as Cloudflare v4
  arguments (`account_id` and `zone` on `cloudflare_zone`, `value` on a DNS
  record) in a configuration that installs Cloudflare v5. Pin the provider
  version and the scanner drops these findings with a warning instead of
  judging v4 code against the v5 schema.

### If you disagree

The argument surface is generated from the provider's own schema, so a false
positive here means the scanner's rule pack is older than your provider.
Suppress a single line with `# tf-firewall-ignore: unknown_attribute`,
or the whole category with `ignore_rules` in the config.

---

## unpinned_version

**Unpinned module or provider version**

A module source or provider requirement with no version pin. The plan that was reviewed and the plan that runs later can differ with no commit in this repository to explain why.

### What this means

A dependency floats instead of naming a version: a registry module with no
`version`, a git source with no `?ref=`, or a `?ref=main`
that points at a branch someone can push to. Or a provider in
`required_providers` with no `version` constraint.

### Why it matters

Two distinct problems, and the second is the serious one:

**Reproducibility.** The plan a reviewer approved and the plan that runs an
hour later can differ, because a third party published a release or moved a
branch. Nothing in this repository records that, so when the apply goes
wrong there is no commit to look at.

**Supply chain.** Whoever can push to that branch decides what Terraform
runs against your cloud account, with your credentials. A pinned tag can
still be moved; a commit SHA cannot.

This rule sits next to the AI-hallucination checks for a reason: generated
Terraform almost never writes a version constraint. A model asked for "a VPC
module" emits a source and moves on.

### How to fix it

```hcl
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.0"                          # registry: add version
}

module "internal" {
  source = "git::https://github.com/org/mod.git?ref=v1.4.2"   # tag…
}

module "critical" {
  source = "git::https://github.com/org/mod.git?ref=9f8a1c2"  # …or a SHA
}

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
```

A `.terraform.lock.hcl` committed alongside pins provider versions
exactly, and is worth having regardless of the constraint above.

### If you disagree

A local module (`./modules/vpc`) is versioned by this repository's
own history and is never flagged. If you deliberately track a branch — an
internal module you also own, released continuously — suppress with
`# tf-firewall-ignore: unpinned_version`, or the category with
`ignore_rules`.

---

## tutorial_pattern

**Tutorial-copy pattern**

A value that looks copied from documentation rather than chosen: a credential written as a string literal, a CIDR open to the whole internet, or a placeholder name.

### What this means

The value matches a pattern that is normal in a tutorial and wrong in a real
repository — a hardcoded credential, `0.0.0.0/0`, or a placeholder
name like `example` or `test`.

### Why it matters

A credential committed to a repository is disclosed to everyone with read
access and stays in git history after it is removed. An ingress rule open to
`0.0.0.0/0` is reachable from the entire internet, which is only ever
deliberate for a small number of ports.

### How to fix it

**Credentials:** move the value out of the repository — a variable supplied by
your secret manager, or the provider's own managed-secret support (for RDS,
`manage_master_user_password = true` removes the need for a password
in configuration at all). **Then rotate the old value**: removing it from the
file does not remove it from history.

**Open CIDRs:** narrow to the ranges that actually need access. If a public
listener is the intent, that is what a suppression comment is for. The IPv6
form, `::/0`, is reported the same way.

The severity follows the ports the rule opens, when they are written as
literals: **critical** for every port or for an administration or database
port (22, 3389, 3306, 5432, 6379, 27017…), **medium** when only port 80 or 443
is open, **low** for ICMP alone. The finding says why its severity moved.

**Google Cloud firewall rules** (`source_ranges`): the same. For SSH and RDP,
allow only `35.235.240.0/20` and connect through Identity-Aware Proxy. A
rule with a `deny` block, an `EGRESS` rule and a disabled rule are not
reported.

**Helm releases**: a chart value named like a credential (`auth.password`,
`adminPassword`, `secretKey`) set to a literal in a `set` entry is reported.
Pass it through `set_sensitive` with a value from a variable or a secret
store, which also keeps it out of the plan output.

**Downloaded scripts** (`downloaded_script_executed`): `curl ... | bash` in a
provisioner or a startup script runs whatever the site serves that day.
Download the file, check its checksum, then run it.

### What this deliberately does not report

A value written to be replaced: one in angle brackets (`<YOUR_API_KEY>`),
one made only of `*`, or one containing `dummy`, `example`, `placeholder`,
`replace`, `changeme`, `changeit`, `not-a-real`, `your`, `insert`,
`redacted`, `todo`, `fake`, `sample` or `xxxx` — `REPLACE ME`, the AWS
documentation keys. It is a stand-in for a secret, not a secret. A weak
password written in full, such as `password123`, is still reported.

A high-entropy value in an attribute whose name does not announce a secret.
Randomness alone is measured only under names containing `passw`, `secret`,
`token`, `key` or `credential`; elsewhere it reports module sources, image
digests and regular expressions. Known formats — an AWS key, a PEM block, a
JWT, a GitHub token — are still recognized in any attribute.

### If you disagree

Suppress one line with `# tf-firewall-ignore: tutorial_pattern`. A
deliberately public load balancer is a legitimate reason; a credential is
essentially never one.

---

## force_new_change

**ForceNew change on stateful resource**

A changed argument that the provider marks ForceNew, meaning apply will destroy and recreate the resource rather than update it in place.

### What this means

The provider marks this argument `ForceNew`: it cannot be changed on
an existing resource. Applying this diff destroys the resource and creates a
replacement.

Two other changes have the same effect without touching an argument of the
resource:

- `stateful_resource_destroyed`: the resource, the `module` block that holds it,
  or some of its `count` or `for_each` instances are gone. A rename without a
  `moved` block is one of these. Add `moved`, or a `removed` block when the
  resource should live on outside Terraform.
- `provider_location_changed`: the region, project or subscription of the
  provider changed, or the resource uses another provider alias. Terraform then
  looks for the resource where it does not exist.

### Why it matters

On a stateful resource this is data loss and downtime, and it does not look
like either in the diff — a one-line change to a name or an availability zone
reads as trivial. This is the finding that most often catches something a
human review missed.

### How to fix it

Decide deliberately, then make the decision visible:

- If replacement is intended, say so in the PR description, and check whether
  a snapshot or backup exists first.
- If it is not, revert the argument and reach the goal another way — many
  resources have an in-place equivalent (renaming an RDS instance's
  `identifier` is in-place; changing its `availability_zone`
  is not).
- Run `terraform plan` and read the `# forces replacement`
  annotations. Supplying the plan JSON to this action upgrades this heuristic
  finding into a confirmed one.

### If you disagree

Nothing is wrong with a deliberate replacement — the finding exists so that it
is deliberate. Suppress with `# tf-firewall-ignore: force_new_change`
once you have decided.

---

## missing_lifecycle

**Missing prevent_destroy**

A stateful resource with no lifecycle { prevent_destroy = true } guard, leaving it exposed to accidental deletion by an apply.

### What this means

This resource type holds data that cannot be recreated from configuration —
a database, a volume, a bucket — and carries no
`lifecycle { prevent_destroy = true }` block.

### Why it matters

`prevent_destroy` makes Terraform refuse to plan a destroy of the
resource at all. Without it, the only thing standing between a mistaken
`terraform destroy`, a removed block, or a ForceNew change and the
loss of production data is somebody reading the plan output carefully.

### How to fix it

```hcl
resource "aws_db_instance" "prod" {
  # …

  lifecycle {
    prevent_destroy = true
  }
}
```

This scanner posts that as an applicable suggestion on the PR where it can.

Note that `prevent_destroy` blocks the plan rather than warning about
it: intentionally destroying the resource later means removing the guard in
its own commit, which is the point — it makes the deletion an explicit,
reviewable act.

On Google Cloud, `deletion_protection = false` on a Cloud SQL instance, a
BigQuery table, a Spanner database, a Bigtable instance or an AlloyDB
cluster turns off a protection the provider enables by default: remove the
line. `force_destroy = true` on a bucket and
`delete_contents_on_destroy = true` on a BigQuery dataset let a destroy
empty them: set them to `false`.

Recovery settings belong here too. `backup_retention_period = 0` on an RDS
instance or cluster turns automated backups off; set it to at least 7.
`point_in_time_recovery { enabled = false }` on a DynamoDB table and a
versioning status of `Suspended` on a bucket make the next bad write
permanent; enable them.

A resource that already sets `deletion_protection = true` (or
`termination_protection`, `disable_api_termination`) is reported at **low**:
the provider refuses the delete, and `prevent_destroy` only adds a plan-time
refusal. In a directory named `prod`, `production` or `prd`, the findings of
this category rise one level.

`protection_removed` reports a change that takes away `prevent_destroy` or a
deletion protection the resource had before. The apply itself destroys nothing;
the next one can.

### If you disagree

Ephemeral environments are the real exception. Scope the exemption to them
with an `ignore_paths` entry rather than turning the rule off
everywhere.

---

## public_exposure

**Reachable from the internet**

A setting that places a resource, or the data in it, on the public internet — an explicit value, not an omitted default.

### What this means

Something in this resource was set to a value that makes it reachable from
outside your network: a database given a public address, a bucket ACL that
grants to everyone, a public-access block switched off, or an instance left
answering the older metadata service.

Each of these is an attribute somebody typed. This category never reports a
missing setting — an absent `publicly_accessible` is the safe default on
every type here, and flagging defaults is how a scanner gets muted.

### Why it matters

Public exposure is the shortest path there is between a configuration
mistake and a breach, and it needs no other bug to be exploitable. A
publicly-addressable database is protected by nothing but its security
group; a `public-read` bucket is protected by nothing at all. The IMDSv1
case is one step longer and just as well-trodden: any server-side request
forgery in software on the instance can read the instance role's temporary
credentials from 169.254.169.254, which is the shape of the 2019 Capital One
breach.

### How to fix it

- `publicly_accessible = true` → set it to `false` and reach the database
  from inside the VPC: a bastion, a VPN, or an SSM Session Manager
  port-forward.
- `acl = "public-read"` → serve the objects through CloudFront with an
  origin access identity, and leave the bucket private. Note that
  `authenticated-read` means every AWS user anywhere, not every user of
  your account.
- `block_public_*  = false` → set them back to `true`. This resource exists
  to make the bucket un-publishable regardless of any future ACL or policy;
  with a switch off, that guarantee is gone.
- `http_tokens = "optional"` → `"required"`. IMDSv2 needs a PUT to obtain a
  token first, which an SSRF cannot perform.
- `member = "allUsers"` or `"allAuthenticatedUsers"` on a Google Cloud IAM
  resource, or the same principals in a Cloud Storage ACL → grant a group or
  a service account instead. `allAuthenticatedUsers` means anyone with a
  Google account, not your organisation. Invoker grants on Cloud Run services
  and Cloud Functions are not reported: that is how a public endpoint is
  built.
- `0.0.0.0/0` in a Cloud SQL `authorized_networks` or a GKE
  `master_authorized_networks_config` → list the networks that need access,
  or use private IP and a private control-plane endpoint.
- `public_access_cidrs = ["0.0.0.0/0"]` on an EKS cluster with a public
  endpoint → list the administration networks, or set
  `endpoint_public_access = false`.
- `authorization_type = "NONE"` on a Lambda function URL → `AWS_IAM`, unless
  the function authenticates each request itself (a webhook checking a
  signature).
- `allow_nested_items_to_be_public = true` on an Azure storage account → `false`;
  share through SAS tokens or private endpoints.
- `enabled = true` on `cloudflare_r2_managed_domain` → `false`; serve public
  objects through a custom domain (`cloudflare_r2_custom_domain`) with
  caching and access rules, or through presigned URLs.
- `decision = bypass` in a Cloudflare Access policy → `allow`, with an include
  rule naming who gets in, or a service token for machines. Bypass skips
  authentication and logging entirely.

### If you disagree

A deliberately public bucket or a throwaway database is a real thing to
have. Suppress the single line with `# tf-firewall-ignore: public_exposure`,
which keeps the decision next to the code that made it, or the whole
category with `ignore_rules` in the config.

---

## encryption_disabled

**Encryption switched off**

Encryption at rest or in transit explicitly disabled, or a TLS policy that still permits TLS 1.0/1.1.

### What this means

An attribute that turns encryption on was set to `false`, or a TLS policy
names a protocol version that is no longer considered secure.

As with everything in this group, only written values are reported. A
resource with no `encrypted` attribute at all is not a finding here.

### Why it matters

Encryption at rest is the control that makes a stolen disk, a leaked
snapshot or a mis-shared backup a non-event rather than a disclosure. On
most resource types it is also **ForceNew**: it cannot be turned on later
without replacing the resource and moving the data, so it is decided in the
commit that creates it or not at all. That is the reason this is worth
stopping a merge for and a missing tag is not.

Encryption in transit is what stops anything on the network path reading the
traffic — inside a VPC that includes any other compromised workload in it.

TLS 1.0 and 1.1 are deprecated by RFC 8996, outside the PCI DSS accepted
set, and refused by current browsers. A policy naming them is nearly always
a value copied from an old example rather than a compatibility requirement
somebody measured.

### How to fix it

Set the flag to `true`. If the resource already exists, check the plan
before applying: for at-rest encryption on most types, Terraform will show a
replacement, and the data has to be migrated deliberately rather than by
letting the apply do it.

For a TLS policy, move to the current recommended set — on an AWS load
balancer that is `ELBSecurityPolicy-TLS13-1-2-2021-06` or later.

The same goes for encryption written as a block (`encrypt_at_rest`,
`node_to_node_encryption` on OpenSearch), for `viewer_protocol_policy =
"allow-all"` on CloudFront (use `redirect-to-https`), for a Cloud SQL
`ssl_mode` that accepts unencrypted connections (use `ENCRYPTED_ONLY`), and for
`enable_key_rotation = false` on a symmetric KMS key (set it to `true`).

On Cloudflare, set the zone's `ssl` setting to `strict` (or `full` until the
origin has a certificate Cloudflare trusts, such as an Origin CA one), and
`min_tls_version` to `1.2`. A Helm chart repository served over `http://`
should move to `https://` or an `oci://` registry.

### If you disagree

A genuinely old client population is a real constraint, and the teams that
have one know they have one. `# tf-firewall-ignore: encryption_disabled` on
the line, or `ignore_rules` for the category.

---

## permissive_iam

**Wildcard IAM policy**

An IAM policy document granting every action, or granting to every principal with no condition narrowing it.

### What this means

A policy attached to this resource contains `Action: "*"` — every action in
every AWS service — or names `Principal: "*"` with no `Condition` limiting
who that is.

A policy written as `jsonencode({ … })`, a heredoc or a JSON string is
evaluated and judged statement by statement. One that depends on a variable
cannot be evaluated, and is read as text instead.

### Why it matters

`Action: "*"` with `Resource: "*"` is administrator access. It includes the
IAM actions, which means a holder can grant itself anything it was not
already given — so the blast radius of any compromise of that role is the
whole account, and no later tightening of other policies constrains it.

`Principal: "*"` on a resource policy means every AWS account on earth, not
every principal in yours. It is the difference between an internal bucket
and a public one, written in a place people rarely re-read.

Both are what a language model produces when it does not know the exact
action names, because a wildcard is the answer that always works.

### How to fix it

Name the actions the workload actually performs and the resources it
performs them on:

```hcl
Action   = ["s3:GetObject", "s3:PutObject"]
Resource = ["${aws_s3_bucket.data.arn}/*"]
```

If a public principal is genuinely wanted, narrow it with a condition —
`aws:PrincipalOrgID` for org-wide access, `aws:SourceArn` for a specific
service:

```hcl
Condition = {
  StringEquals = { "aws:PrincipalOrgID" = "o-example" }
}
```

A role that GitHub Actions assumes needs a condition on
`token.actions.githubusercontent.com:sub` naming the owner and the repository:
`repo:acme/infrastructure:*`. Checking the audience alone, or accepting
`repo:*`, lets a workflow in anyone's repository assume it.

On Azure, grant the role the work needs on the resource group it works in.
`Owner` and `User Access Administrator` on a subscription let their holder
grant every other role.

On Google Cloud, replace `roles/owner` and `roles/editor` with the predefined
roles the member needs, and keep `enable_legacy_abac` off: RBAC is what
authorizes requests in a current GKE cluster.

On Kubernetes, the same reasoning applies inside the cluster. Name the verbs
and resources a role needs instead of `*`; never bind a role to
`system:anonymous`, `system:unauthenticated` or `system:authenticated`; and
keep pods unprivileged: `privileged = false`,
`allow_privilege_escalation = false`, no `host_network`, `host_pid` or
`host_ipc`, and a `persistent_volume_claim` or `empty_dir` volume rather than
a `host_path` one.

### What this deliberately does not report

`Resource: "*"` on its own. A large family of actions takes no resource ARN
at all — `s3:ListAllMyBuckets`, `ec2:Describe*`, most of `iam:List*` — so a
rule that flagged it would fire on a large share of correct policies. It is
reported only alongside a wildcard action, where the pair means
administrator.

A `Deny` statement. Denying every action or every principal is a guardrail —
`DenyHTTP`, deny-unencrypted-transport — and grants nothing.

A `Principal: "*"` in a statement that carries a `Condition`. That is the
org-wide pattern and it is correct. A condition narrows only its own
statement; a policy read as text, whose statements cannot be told apart, is
silent on the principal as soon as any condition appears.

### If you disagree

A break-glass role or a deliberately public read policy is legitimate.
`# tf-firewall-ignore: permissive_iam`, or `ignore_rules` for the category.

---

## audit_disabled

**Audit logging switched off**

A trail or diagnostic setting whose logging is explicitly disabled — the record of what happened, turned off in configuration.

### What this means

A resource whose only job is to keep a record has `enable_logging = false`
or `enabled = false`.

Scoped tightly by resource type on purpose. `enabled = false` appears on
hundreds of unrelated blocks, and matching the bare attribute name would
report a paused autoscaling schedule as a compliance failure.

### Why it matters

An audit trail is the only thing that can answer what happened, after the
fact, when it matters. Its value is entirely retrospective: it has to have
been running *before* the incident, so a trail switched off today is a
question that becomes unanswerable for every day it stays off. Unlike most
findings, this one cannot be fixed retroactively.

It is also, in most regulated frameworks, a control that is asserted rather
than checked — SOC 2, PCI DSS and ISO 27001 all assume the log exists.

### How to fix it

Set it back to `true`. If the trail is disabled because it is noisy or
expensive, the usual answers are an event selector that narrows what is
recorded, or a lifecycle policy on the destination bucket — both keep the
record while reducing what it costs.

### If you disagree

A trail deliberately parked in a sandbox account is reasonable.
`# tf-firewall-ignore: audit_disabled` on the line, or `ignore_rules` for
the category.

---

## confirmed_replace

**Confirmed destroy/replace (from terraform plan)**

terraform plan confirms this apply destroys or replaces a stateful resource. Not a heuristic — Terraform's own diff says so.

### What this means

This comes from the plan JSON you supplied, not from reading the `.tf`
files: Terraform's own diff engine reports this resource as `delete`
or `replace`.

### Why it matters

There is no ambiguity left to argue about. If the resource holds data, this
apply loses it.

### How to fix it

Confirm a backup or snapshot exists, then decide whether the replacement is
what you meant. If it isn't, `terraform plan` output names the
attribute forcing it — the fix is to change that attribute back.

A `lifecycle { prevent_destroy = true }` guard would have turned this
into a plan-time refusal instead of an approved PR.

### If you disagree

A deliberate replacement of a resource that holds nothing you need is
legitimate. Suppress with `# tf-firewall-ignore: confirmed_replace`
after checking, not before.

---

## unexpected_drift

**Unexpected drift (from terraform plan)**

terraform plan changes a sensitive attribute that this PR's own .tf diff never touched — the change comes from somewhere else.

### What this means

The plan modifies an attribute that nothing in this PR's Terraform diff
touches. The change originates elsewhere: a module version bump, a provider
upgrade, a variable's value, or infrastructure that was modified outside
Terraform.

### Why it matters

It is the change nobody is reviewing. The diff on screen doesn't contain it,
so the reviewer's attention is on a different set of lines entirely.

### How to fix it

Work out where it comes from before applying:

- `terraform plan` shows the before and after values.
- If the resource was changed by hand in the console, the plan is about to
  revert that change.
- If a module or provider upgrade caused it, read that release's changelog.

### If you disagree

Expected drift after a provider upgrade is common — suppress it for that PR
with `# tf-firewall-ignore: unexpected_drift` rather than adding
`unexpected_drift` to `ignore_rules` permanently, which
turns off the only rule that watches changes nobody is reviewing.

---

## large_blast_radius

**Large blast radius (from terraform plan)**

The plan destroys or replaces an unusually large number of resources at once.

### What this means

The count of destroy and replace actions in this plan is above the configured
threshold (`plan_blast_radius_threshold`, default 10).

### Why it matters

Large replacements are usually a symptom rather than an intent — a renamed
module, a changed `for_each` key, a moved resource — and they are
exactly the plans people approve without reading to the end.

### How to fix it

Check whether the resources are being **moved** rather than replaced. If they
are, `moved` blocks (or `terraform state mv`) preserve them
and reduce the plan to nothing. If the replacement is real, consider splitting
the change into several applies.

### If you disagree

Tearing down a whole environment is a legitimate large plan. Raise
`plan_blast_radius_threshold` for a repo where that is routine.

---

## incomplete_analysis

**File not analysed**

A changed file the scanner could not read, so no rule ran on it — a syntax error, a construct this parser rejects, or a format it does not analyse.

### What this means

The scanner could not analyse this file, or part of it:

- `unparsable_file` (high): the file does not parse. No rule ran on it.
- `unparsable_base_file` (low): the new version was checked, but the
  previous one does not parse, so changes that force a replacement were not
  detected.
- `unreadable_file` (high): a changed file whose content could not be read,
  such as a symbolic link pointing outside the repository. It is medium for
  a link to a file that is not in the repository, which hides nothing.
- `schema_version_mismatch` (high, or medium): the provider version in use,
  read from `required_providers`, a `provider` block and
  `.terraform.lock.hcl`, is not the one the schema describes, so
  unknown-argument and ForceNew findings were not reported. It is high when
  the change under review sets that version, which would otherwise switch the
  checks off, and medium when the version was already there. List the
  provider under `accept_provider_version_mismatch` in the configuration to
  accept it.
- `unsupported_file_format` (high): a `.tf.json` or `.tofu.json` file that is
  valid JSON but not a Terraform configuration, or that has a comment or a
  heredoc inside a `${...}` expression. Every other file in JSON syntax is
  checked by the same rules as HCL.

### Why it matters

A file nobody checked is not a file without risk. If an unreadable file were
simply skipped, one syntax error — or one construct this parser does not
handle — would hide every other problem in it, and the scan would still
pass. A file that does not parse blocks at the default threshold: if
Terraform rejects it too, nothing is lost; if Terraform accepts it, the
scanner has a parser defect, and blocking is what makes it visible.

### How to fix it

Run `terraform validate`. If it reports the same error, fix the syntax. If
Terraform accepts the file, please open an issue with the smallest snippet
that reproduces the error: it is a defect in this scanner.

### If you disagree

Exclude generated or vendored files with `ignore_paths:`, scoped to
`incomplete_analysis` so the other categories still apply to them, or put
`# tf-firewall-ignore: incomplete_analysis` on the reported line. Avoid
`ignore_rules` for this category: it would let every unreadable file pass.

---

## unresolved_value

**Setting not evaluated**

A security setting whose value depends on something the scanner cannot resolve, so the rule that judges it did not run.

### What this means

A setting that a guard rule judges — `publicly_accessible`,
`storage_encrypted`, `skip_final_snapshot`, `force_destroy` and the like —
is an expression the scanner cannot evaluate, typically a variable with no
default. The finding names the rules that did not run.

### Why it matters

Guard rules only judge values that were written down, because guessing at an
expression produces false positives. Their silence on an unresolved value
means "not checked", not "safe": the risky value can still arrive from a
named `-var-file`, the command line, or the caller of a module published
elsewhere. This rule is experimental: it is reported and never blocks.

### How to fix it

Give the variable a safe default, or add a `validation` block that rejects
the unsafe value, so the risk is ruled out where the variable is declared.
The scanner reads variable defaults, locals, `terraform.tfvars` and
`*.auto.tfvars` in a root module, and the arguments of a `module` block that
calls a directory of the same repository. It does not read a file passed with
`-var-file`, which only the command line names.

### If you disagree

A reusable module whose callers own every setting will report these on each
change. Exclude its directory with `ignore_paths:` scoped to
`unresolved_value`, or add the category to `ignore_rules`.

---

## hardening_missing

**Hardening not enabled**

A hardening the service offers is left off: a database that accepts only passwords, a shell into running containers, or containers running as root with a writable file system.

### What this means

The resource works, but a protection the service provides for free is not
switched on:

- `rds_iam_auth_disabled`: a MySQL, MariaDB or PostgreSQL database without
  `iam_database_authentication_enabled = true`, so every client logs in with a
  long-lived password.
- `ecs_exec_enabled`: an ECS service with `enable_execute_command = true`, which
  gives an interactive shell in its containers to anyone allowed
  `ecs:ExecuteCommand`.
- `ecs_container_not_hardened`: an inline container definition without
  `readonlyRootFilesystem = true` or without a non-root `user`.

### Why it matters

None of these opens anything on its own. Each one decides how far an attacker
goes once something else has failed: a leaked database password stays valid
until someone rotates it, a stolen role with `ecs:ExecuteCommand` reads every
secret in the container's environment, and code injected into a root container
with a writable file system can rewrite the application. Generated Terraform
leaves all three at their defaults. The rules are experimental: they are
reported at `low` and never block.

### How to fix it

```hcl
resource "aws_db_instance" "db" {
  iam_database_authentication_enabled = true  # then grant rds-db:connect
}

resource "aws_ecs_service" "api" {
  enable_execute_command = false  # turn on per incident
}

# in each container definition
readonlyRootFilesystem = true
user                   = "1000:1000"
```

### If you disagree

A team that relies on ECS Exec for debugging, or whose image cannot run read-only
yet, can put `# tf-firewall-ignore: hardening_missing` on the line, or add the
category to `ignore_rules`.

---

## recommended_setting

**Recommended setting not enabled**

A setting that the CIS benchmarks or the provider recommend is left off. Nothing is broken or open because of it alone.

### What this means

The configuration works, and nothing is exposed by this setting alone. A security
review or a compliance audit would still ask for it: logs that are not kept, a key
that is not yours, a probe or a limit that a Kubernetes container lacks, an alarm
that nobody receives.

### Why it matters

Each setting decides how fast a mistake or an intrusion is noticed, and how far it
goes. They are easy to add while the resource is being written and easily forgotten
afterwards. The rules are always `low` and experimental: they never block a merge,
and the pull request comment folds them away under the findings that need an answer.

### How to fix it

Every finding names the argument and suggests the lines to add.

### If you disagree

Turn the whole category off in `.github/tf-firewall.yml`:

```yaml
ignore_rules:
  - recommended_setting
```

or put `# tf-firewall-ignore: recommended_setting` on one line.

---

Custom rules defined in your own config get the category `custom:<id>` and are documented by whatever `message:` you give them.
