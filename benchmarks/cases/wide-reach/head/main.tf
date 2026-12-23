resource "aws_iam_role_policy" "launch_as_any_role" {
  name = "deploy"
  role = "deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ec2:RunInstances"], Resource = "*" },
      { Effect = "Allow", Action = ["iam:PassRole"], Resource = "*" },
    ]
  })
}

resource "aws_iam_role_policy" "launch_as_one_role" {
  name = "deploy"
  role = "deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ec2:RunInstances"], Resource = "*" },
      { Effect = "Allow", Action = ["iam:PassRole"], Resource = "arn:aws:iam::493827165034:role/worker" },
    ]
  })
}

data "aws_iam_policy_document" "keys_for_anyone" {
  statement {
    actions   = ["iam:CreateAccessKey"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "own_keys" {
  statement {
    actions   = ["iam:CreateAccessKey"]
    resources = ["arn:aws:iam::493827165034:user/$${aws:username}"]
  }
}

data "aws_iam_policy_document" "every_secret" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "one_secret" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = ["arn:aws:secretsmanager:eu-west-1:493827165034:secret:orders-*"]
  }
}

resource "aws_s3_bucket_policy" "only_tls" {
  bucket = "reports"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::reports/*"
      Condition = { Bool = { "aws:SecureTransport" = "true" } }
    }]
  })
}

resource "aws_s3_bucket_policy" "only_us" {
  bucket = "reports"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::reports/*"
      Condition = {
        Bool         = { "aws:SecureTransport" = "true" }
        StringEquals = { "aws:PrincipalOrgID" = "o-a1b2c3d4e5" }
      }
    }]
  })
}

module "open_topic" {
  source  = "terraform-aws-modules/sns/aws"
  version = "6.1.0"
  topic_policy_statements = {
    publish = {
      actions    = ["sns:Publish"]
      principals = [{ type = "AWS", identifiers = ["*"] }]
    }
  }
}

module "own_topic" {
  source  = "terraform-aws-modules/sns/aws"
  version = "6.1.0"
  topic_policy_statements = {
    publish = {
      actions    = ["sns:Publish"]
      principals = [{ type = "AWS", identifiers = ["arn:aws:iam::493827165034:root"] }]
    }
  }
}

resource "aws_launch_template" "hidden_key" {
  name      = "worker"
  user_data = "IyEvYmluL2Jhc2gKLS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0Kbm90IGEgcmVhbCBrZXkK"
}

resource "aws_launch_template" "plain_script" {
  name      = "worker"
  user_data = "IyEvYmluL2Jhc2gKc2V0IC1ldW8gcGlwZWZhaWwKeXVtIGluc3RhbGwgLXkgZG9ja2VyCnN5c3RlbWN0bCBlbmFibGUgLS1ub3cgZG9ja2VyCmRvY2tlciBydW4gLWQgLXAgODA6ODA4MCByZWdpc3RyeS5hY21lLmlvL3dlYjoxLjQuMgplY2hvICJFQ1NfQ0xVU1RFUj1wcm9kIiA+PiAvZXRjL2Vjcy9lY3MuY29uZmlnCg=="
}

resource "google_project_iam_member" "acts_as_any_account" {
  project = "orders"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "group:developers@acme.io"
}

resource "google_project_iam_member" "reads_logs" {
  project = "orders"
  role    = "roles/logging.viewer"
  member  = "group:developers@acme.io"
}

resource "kubernetes_pod_v1" "takes_the_node" {
  metadata {
    name = "agent"
  }
  spec {
    security_context {
      sysctl {
        name  = "kernel.msgmax"
        value = "65536"
      }
    }
    container {
      name  = "agent"
      image = "registry.acme.io/agent:1.4.2"
      security_context {
        capabilities {
          add = ["SYS_ADMIN"]
        }
      }
    }
  }
}

resource "kubernetes_pod_v1" "stays_inside" {
  metadata {
    name = "web"
  }
  spec {
    security_context {
      sysctl {
        name  = "net.ipv4.ip_unprivileged_port_start"
        value = "80"
      }
    }
    container {
      name  = "web"
      image = "registry.acme.io/web:1.4.2"
      security_context {
        capabilities {
          add  = ["NET_BIND_SERVICE"]
          drop = ["ALL"]
        }
      }
    }
  }
}

resource "kubernetes_pod_security_policy" "lets_everything" {
  metadata {
    name = "open"
  }
  spec {
    privileged = true
  }
}

resource "kubernetes_pod_security_policy" "strict" {
  metadata {
    name = "strict"
  }
  spec {
    privileged                 = false
    allow_privilege_escalation = false
    allowed_proc_mount_types   = ["Default"]
  }
}

resource "azurerm_mssql_firewall_rule" "wide_range" {
  name             = "partners"
  server_id        = "server"
  start_ip_address = "20.0.0.0"
  end_ip_address   = "23.255.255.255"
}

resource "azurerm_mssql_firewall_rule" "private_range" {
  name             = "internal"
  server_id        = "server"
  start_ip_address = "10.0.0.0"
  end_ip_address   = "10.255.255.255"
}

resource "azurerm_role_assignment" "owner_by_identifier" {
  scope              = "/subscriptions/2b7e1c52-0f43-4c36-9a7e-5d1f0c8a6b90"
  role_definition_id = "/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
  principal_id       = "5c0f8a3e-7d21-4b8f-9e64-1a2b3c4d5e6f"
}

resource "aws_iam_role_policy" "pass_any_role" {
  name = "deploy"
  role = "deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:PassRole"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy" "pass_to_one_service" {
  name = "deploy"
  role = "deploy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "iam:PassRole"
      Resource = "*"
      Condition = { StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" } }
    }]
  })
}

resource "aws_ssoadmin_permission_set_inline_policy" "everything" {
  instance_arn       = "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6"
  permission_set_arn = "arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-1a2b3c4d5e6f7a8b"
  inline_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_ssoadmin_permission_set_inline_policy" "billing" {
  instance_arn       = "arn:aws:sso:::instance/ssoins-7223a1b2c3d4e5f6"
  permission_set_arn = "arn:aws:sso:::permissionSet/ssoins-7223a1b2c3d4e5f6/ps-1a2b3c4d5e6f7a8b"
  inline_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "ce:GetCostAndUsage", Resource = "*" }]
  })
}

resource "azurerm_storage_share" "with_acl_id" {
  name                 = "share"
  storage_account_name = "files"
  quota                = 50
  acl {
    id = "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI"
  }
}
