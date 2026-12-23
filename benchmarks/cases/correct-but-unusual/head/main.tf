variable "sidecars" { default = [] }
variable "extra" { default = [] }
variable "in_vpc" { type = bool }
variable "tag" { type = string }

data "aws_ami" "mac" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["amzn-ec2-macos-14*-arm64"]
  }
}
resource "aws_instance" "mac_arm" {
  ami           = data.aws_ami.mac.id
  instance_type = "mac2.metal"
}
data "aws_ami" "marketplace" {
  most_recent = true
  filter {
    name   = "product-code"
    values = ["cvugziknvmxgqna9noibqnnsy"]
  }
}
resource "aws_ecs_task_definition" "mixed" {
  family = "mixed"
  container_definitions = jsonencode([
    { name = "app", image = "x" },
    local.sidecar,
  ])
}
resource "aws_ecs_service" "mixed" {
  name            = "mixed"
  task_definition = aws_ecs_task_definition.mixed.arn
  load_balancer {
    target_group_arn = "x"
    container_name   = "proxy"
    container_port   = 80
  }
}
resource "aws_ecs_task_definition" "joined" {
  family                = "joined"
  container_definitions = jsonencode(concat([{ name = "app", image = "x" }], var.sidecars))
}
resource "aws_ecs_service" "joined" {
  name            = "joined"
  task_definition = aws_ecs_task_definition.joined.arn
  load_balancer {
    target_group_arn = "x"
    container_name   = "proxy"
    container_port   = 80
  }
}
resource "aws_iam_policy" "pass_limited" {
  name = "pass-limited"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "iam:PassRole", Resource = "*"
      Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } }
    }]
  })
}
resource "aws_iam_policy" "tag_limited" {
  name = "tag-limited"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "*"
      Condition = { StringEquals = { "aws:ResourceTag/team" = "payments" } }
    }]
  })
}
data "aws_iam_policy_document" "tag_limited" {
  statement {
    actions   = ["ssm:GetParameter"]
    resources = ["*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/team"
      values   = ["payments"]
    }
  }
}
resource "aws_kms_key" "joined" {
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat([{ Effect = "Allow", Principal = "*", Action = "kms:Decrypt", Resource = "*" }], var.extra)
  })
}
resource "aws_kms_key" "conditional" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = { Service = "logs.amazonaws.com" }, Action = ["kms:Decrypt"], Resource = "*" },
      local.admin_statement,
    ]
  })
}
resource "aws_iam_role" "fn" {
  name               = "fn"
  assume_role_policy = "{}"
}
module "vpc_access" {
  source = "./attach"
  role   = aws_iam_role.fn.name
}
resource "aws_lambda_function" "module_role" {
  function_name = "a"
  role          = aws_iam_role.fn.arn
  vpc_config {
    subnet_ids         = [aws_subnet.a.id]
    security_group_ids = []
  }
}
resource "aws_iam_role" "managed" {
  name                = "managed"
  assume_role_policy  = "{}"
  managed_policy_arns = ["arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"]
}
resource "aws_lambda_function" "managed_role" {
  function_name = "b"
  role          = aws_iam_role.managed.arn
  vpc_config {
    subnet_ids         = [aws_subnet.a.id]
    security_group_ids = []
  }
}
resource "aws_iam_role" "plain" {
  name               = "plain"
  assume_role_policy = "{}"
}
locals {
  subnets         = var.in_vpc ? [aws_subnet.a.id] : []
  sidecar         = { name = "proxy", image = "y" }
  admin_statement = { Effect = "Allow", Principal = { AWS = "arn:aws:iam::493827165034:root" }, Action = "kms:*", Resource = "*" }
}
resource "aws_lambda_function" "maybe_vpc" {
  function_name = "c"
  role          = aws_iam_role.plain.arn
  vpc_config {
    subnet_ids         = local.subnets
    security_group_ids = []
  }
}
resource "aws_subnet" "a" {
  vpc_id     = "vpc-1"
  cidr_block = "10.0.0.0/24"
}
resource "aws_lb" "nlb" {
  name               = "nlb"
  load_balancer_type = "network"
  subnets            = [aws_subnet.a.id]
}
resource "aws_lb" "mapped" {
  name = "mapped"
  subnet_mapping { subnet_id = aws_subnet.a.id }
}
resource "aws_cloudwatch_event_rule" "ok" {
  name                = "ok"
  schedule_expression = "cron(0/15 8-18 ? * MON-FRI *)"
}
resource "aws_instance" "big" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "u7i-12tb.224xlarge"
}
resource "aws_instance" "metal" {
  ami           = "ami-0abcdef1234567890"
  instance_type = "c7i.metal-24xl"
}
resource "aws_iam_policy" "deny_all_roles" {
  name = "deny"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Deny", Action = ["iam:PassRole", "iam:CreateAccessKey"], Resource = "*" }]
  })
}
resource "aws_db_instance" "restored" {
  identifier          = "restored"
  snapshot_identifier = "snap"
  instance_class      = "db.r6id.32xlarge"
}
resource "google_project_iam_member" "federated" {
  project = "p"
  role    = "roles/viewer"
  member  = "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/x/*"
}
resource "google_container_cluster" "dns" {
  name     = "dns"
  location = "europe-west1"
  control_plane_endpoints_config {
    dns_endpoint_config { allow_external_traffic = true }
    ip_endpoints_config { enabled = false }
  }
}
