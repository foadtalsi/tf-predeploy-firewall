# --- 1. hallucinated_resource_type (5 positives + 3 near misses) ---

resource "aws_alarm" "hal_bad_1" { name = "a" }
resource "aws_eventbridge_rule" "hal_bad_2" { name = "b" }
resource "aws_dynamodb_table_artifact" "hal_bad_3" { name = "c" }
resource "aws_eks_cluster_auth" "hal_bad_4" { name = "d" }
resource "aws_subnet_group" "hal_bad_5" { name = "e" }

resource "aws_db_instnace" "hal_bad_6" {
  identifier = "typo"
}
resource "aws_s3_bucket_secure" "hal_bad_7" {
  bucket = "affixed"
}
resource "aws_region" "hal_bad_8" {
  name = "data-only-used-as-resource"
}

resource "aws_cloudwatch_metric_alarm" "hal_ok_1" { alarm_name = "a" }
resource "aws_cloudwatch_event_rule" "hal_ok_2" { name = "b" }
data "aws_eks_cluster_auth" "hal_ok_3" { name = "c" }
resource "aws_backup_plan" "hal_ok_4" { name = "documented-but-unpacked" }

# --- 2. duplicate_block_declaration (5 positives + 3 near misses in base.tf) ---

terraform {
  backend "s3" {
    bucket = "tfstate-2"
    key    = "app/terraform.tfstate"
    region = "eu-west-3"
  }
}

variable "dup_var_1" { type = string }
variable "dup_var_2" { type = string }
variable "dup_var_3" { type = string }
variable "dup_var_4" { type = string }

# --- 3. dynamic_module_source (5 positives + 3 near misses) ---

module "dyn_bad_1" { source = "envs/${var.env}" }
module "dyn_bad_2" { source = "./modules/${var.tier}" }
module "dyn_bad_3" { source = "git::https://example.com/${var.repo}.git" }
module "dyn_bad_4" { source = "../shared/${local.name}" }
module "dyn_bad_5" { source = "s3::https://s3.amazonaws.com/${var.bucket}/mod.zip" }

module "dyn_ok_1" { source = "./existing_mod" }
module "dyn_ok_2" { source = "terraform-aws-modules/vpc/aws" }
module "dyn_ok_3" { source = "registry.terraform.io/hashicorp/consul/aws" }

# --- 4. missing_local_module_path (5 positives + 3 near misses) ---

module "miss_bad_1" { source = "./does_not_exist_1" }
module "miss_bad_2" { source = "./does_not_exist_2" }
module "miss_bad_3" { source = "./modules/networking" }
module "miss_bad_4" { source = "./modules/data" }
module "miss_bad_5" { source = "./modules/eks" }

module "miss_ok_1" { source = "./existing_mod" }
module "miss_ok_2" { source = "terraform-aws-modules/vpc/aws" }
module "miss_ok_3" { source = "git::https://github.com/example/mod.git" }

# --- 5. invalid_cross_module_reference (5 positives + 3 near misses) ---

resource "aws_ssm_parameter" "xmod_bad_1" {
  name  = "/a"
  type  = "String"
  value = modules.networking.vpc_id
}
resource "aws_ssm_parameter" "xmod_bad_2" {
  name  = "/b"
  type  = "String"
  value = modules.security.sg_id
}
resource "aws_ssm_parameter" "xmod_bad_3" {
  name  = "/c"
  type  = "String"
  value = modules.data.endpoint
}
resource "aws_ssm_parameter" "xmod_bad_4" {
  name  = "/d"
  type  = "String"
  value = modules.eks.cluster_name
}
resource "aws_ssm_parameter" "xmod_bad_5" {
  name  = "/e"
  type  = "String"
  value = modules.edge.domain
}

resource "aws_ssm_parameter" "xmod_ok_1" {
  name  = "/ok1"
  type  = "String"
  value = module.dyn_ok_1.env
}
resource "aws_ssm_parameter" "xmod_ok_2" {
  name  = "/ok2"
  type  = "String"
  value = "modules.networking.vpc_id"
}
resource "aws_ssm_parameter" "xmod_ok_3" {
  name  = "/ok3"
  type  = "String"
  value = var.unique_var_1
}

# --- 6. iam_policy_attachment_exclusive (5 positives + 3 near misses) ---

resource "aws_iam_policy_attachment" "att_bad_1" { name = "a1" }
resource "aws_iam_policy_attachment" "att_bad_2" { name = "a2" }
resource "aws_iam_policy_attachment" "att_bad_3" { name = "a3" }
resource "aws_iam_policy_attachment" "att_bad_4" { name = "a4" }
resource "aws_iam_policy_attachment" "att_bad_5" { name = "a5" }

resource "aws_iam_role_policy_attachment" "att_ok_1" { role = "r1" }
resource "aws_iam_user_policy_attachment" "att_ok_2" { user = "u1" }
resource "aws_iam_group_policy_attachment" "att_ok_3" { group = "g1" }

# --- 7. iam_oidc_missing_condition (5 positives + 3 near misses) ---

resource "aws_iam_role" "oidc_bad_1" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" } }] })
}
resource "aws_iam_role" "oidc_bad_2" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/externalsso.provider" } }] })
}
resource "aws_iam_role" "oidc_bad_3" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-west-3.amazonaws.com/id/ABC" } }] })
}
resource "aws_iam_role" "oidc_bad_4" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "cognito-identity.amazonaws.com" } }] })
}
resource "aws_iam_role" "oidc_bad_5" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/gitlab.com" } }] })
}

resource "aws_iam_role" "oidc_ok_1" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRoleWithWebIdentity", Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com" }, Condition = { StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:org/app:ref:refs/heads/main" } } }] })
}
resource "aws_iam_role" "oidc_ok_2" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ecs-tasks.amazonaws.com" } }] })
}
resource "aws_iam_role" "oidc_ok_3" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::123456789012:root" } }] })
}

# --- 8. iam_example_account_id (5 positives + 3 near misses) ---

resource "aws_iam_role" "exacct_bad_1" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::111122223333:root" } }] })
}
resource "aws_iam_role" "exacct_bad_2" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::444455556666:root" } }] })
}
resource "aws_ssm_parameter" "exacct_bad_3" {
  name  = "/acct1"
  type  = "String"
  value = "111122223333"
}
resource "aws_ssm_parameter" "exacct_bad_4" {
  name  = "/acct2"
  type  = "String"
  value = "444455556666"
}
resource "aws_iam_policy" "exacct_bad_5" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:iam::111122223333:role/reader" }] })
}

resource "aws_iam_role" "exacct_ok_1" {
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" } }] })
}
resource "aws_ssm_parameter" "exacct_ok_2" {
  name  = "/ok_acct"
  type  = "String"
  value = var.unique_var_1
}
resource "aws_ssm_parameter" "exacct_ok_3" {
  name  = "/ok_acct2"
  type  = "String"
  value = "454492134174"
}

# --- 9. iam_unknown_aws_managed_policy (5 positives + 3 near misses) ---

resource "aws_iam_role_policy_attachment" "pol_bad_1" {
  role       = "r1"
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKNodePolicy"
}
resource "aws_iam_role_policy_attachment" "pol_bad_2" {
  role       = "r2"
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSNodePolicy"
}
resource "aws_iam_role_policy_attachment" "pol_bad_3" {
  role       = "r3"
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnly"
}
resource "aws_iam_role_policy_attachment" "pol_bad_4" {
  role       = "r4"
  policy_arn = "arn:aws:iam::aws:policy/AWSLambdaExecutionRole"
}
resource "aws_iam_role_policy_attachment" "pol_bad_5" {
  role       = "r5"
  policy_arn = "arn:aws:iam::aws:policy/AmazonECSTaskExecutionPolicy"
}
resource "aws_iam_role_policy_attachment" "pol_bad_6" {
  role       = "r6"
  policy_arn = "arn:aws:iam::aws:policy/AdministartorAccess"
}

resource "aws_iam_role_policy_attachment" "pol_ok_1" {
  role       = "r1"
  policy_arn = "arn:aws:iam::aws:policy/AmazonEKSWorkerNodePolicy"
}
resource "aws_iam_role_policy_attachment" "pol_ok_2" {
  role       = "r2"
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}
resource "aws_iam_role_policy_attachment" "pol_ok_3" {
  role       = "r3"
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"
}
resource "aws_iam_role_policy_attachment" "pol_ok_4" {
  role       = "r4"
  policy_arn = "arn:aws:iam::aws:policy/AmazonVPCFullAccess"
}

# --- 10. api_gateway_no_auth (5 positives + 3 near misses) ---

resource "aws_api_gateway_method" "apigw_bad_1" {
  http_method   = "POST"
  authorization = "NONE"
}
resource "aws_api_gateway_method" "apigw_bad_2" {
  http_method   = "PUT"
  authorization = "NONE"
}
resource "aws_api_gateway_method" "apigw_bad_3" {
  http_method   = "DELETE"
  authorization = "NONE"
}
resource "aws_api_gateway_method" "apigw_bad_4" {
  http_method   = "PATCH"
  authorization = "NONE"
}
resource "aws_api_gateway_method" "apigw_bad_5" {
  http_method   = "ANY"
  authorization = "NONE"
}

resource "aws_api_gateway_method" "apigw_ok_1" {
  http_method   = "POST"
  authorization = "AWS_IAM"
}
resource "aws_api_gateway_method" "apigw_ok_2" {
  http_method   = "POST"
  authorization = "COGNITO_USER_POOLS"
}
resource "aws_api_gateway_method" "apigw_ok_3" {
  http_method   = "GET"
  authorization = "NONE"
}

# --- 11. api_gateway_timestamp_redeploy (5 positives + 3 near misses) ---

resource "aws_api_gateway_deployment" "ts_bad_1" {
  triggers = { redeployment = sha1(timestamp()) }
}
resource "aws_api_gateway_deployment" "ts_bad_2" {
  triggers = { ts = timestamp() }
}
resource "aws_api_gateway_deployment" "ts_bad_3" {
  triggers = { hash = md5(timestamp()) }
}
resource "aws_api_gateway_deployment" "ts_bad_4" {
  triggers = { a = "1", b = timestamp() }
}
resource "aws_api_gateway_deployment" "ts_bad_5" {
  triggers = { deploy_at = sha256(timestamp()) }
}

resource "aws_api_gateway_deployment" "ts_ok_1" {
  triggers = { redeployment = sha1(jsonencode([aws_api_gateway_method.apigw_ok_1.id])) }
}
resource "aws_api_gateway_deployment" "ts_ok_2" {
  triggers = { version = "1.0.0" }
}
resource "aws_api_gateway_deployment" "ts_ok_3" {
  rest_api_id = "abc"
}

# --- 12. deprecated_waf_classic (5 positives + 3 near misses) ---

resource "aws_waf_web_acl" "waf_bad_1" { name = "w1" }
resource "aws_waf_ip_set" "waf_bad_2" { name = "w2" }
resource "aws_waf_rule" "waf_bad_3" { name = "w3" }
resource "aws_waf_rate_based_rule" "waf_bad_4" { name = "w4" }
resource "aws_wafregional_web_acl" "waf_bad_5" { name = "w5" }

resource "aws_wafv2_web_acl" "waf_ok_1" { name = "ok1" }
resource "aws_wafv2_ip_set" "waf_ok_2" { name = "ok2" }
resource "aws_wafv2_web_acl_association" "waf_ok_3" { resource_arn = "arn" }
