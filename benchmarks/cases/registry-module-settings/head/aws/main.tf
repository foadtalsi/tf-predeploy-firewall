module "balancer" {
  source                     = "terraform-aws-modules/alb/aws"
  version                    = "9.13.0"
  name                       = "shop"
  drop_invalid_header_fields = false
  enable_deletion_protection = false
}

module "balancer_safe" {
  source                     = "terraform-aws-modules/alb/aws"
  version                    = "9.13.0"
  name                       = "shop"
  drop_invalid_header_fields = true
  enable_deletion_protection = true
}

module "distribution" {
  source                 = "terraform-aws-modules/cloudfront/aws"
  version                = "3.4.1"
  viewer_certificate     = { minimum_protocol_version = "TLSv1" }
  default_cache_behavior = { target_origin_id = "shop", viewer_protocol_policy = "allow-all" }
}

module "distribution_safe" {
  source                 = "terraform-aws-modules/cloudfront/aws"
  version                = "3.4.1"
  viewer_certificate     = { minimum_protocol_version = "TLSv1.2_2021" }
  default_cache_behavior = { target_origin_id = "shop", viewer_protocol_policy = "redirect-to-https" }
}

module "table" {
  source                         = "terraform-aws-modules/dynamodb-table/aws"
  version                        = "4.2.0"
  name                           = "orders"
  hash_key                       = "id"
  attributes                     = [{ name = "id", type = "S" }]
  point_in_time_recovery_enabled = false
}

module "table_safe" {
  source                         = "terraform-aws-modules/dynamodb-table/aws"
  version                        = "4.2.0"
  name                           = "orders"
  hash_key                       = "id"
  attributes                     = [{ name = "id", type = "S" }]
  point_in_time_recovery_enabled = true
}

module "images" {
  source                          = "terraform-aws-modules/ecr/aws"
  version                         = "2.3.0"
  repository_name                 = "shop"
  repository_image_tag_mutability = "MUTABLE"
  repository_image_scan_on_push   = false
}

module "images_safe" {
  source                          = "terraform-aws-modules/ecr/aws"
  version                         = "2.3.0"
  repository_name                 = "shop"
  repository_image_tag_mutability = "IMMUTABLE"
  repository_image_scan_on_push   = true
}

module "cluster" {
  source                         = "terraform-aws-modules/eks/aws"
  version                        = "20.31.0"
  cluster_name                   = "shop"
  cluster_endpoint_public_access = true
  cluster_version                = "1.24"
}

module "cluster_safe" {
  source                         = "terraform-aws-modules/eks/aws"
  version                        = "20.31.0"
  cluster_name                   = "shop"
  cluster_endpoint_public_access = false
  cluster_version                = "1.35"
}

module "cluster_with_ranges" {
  source                       = "terraform-aws-modules/eks/aws"
  version                      = "21.0.0"
  name                         = "shop"
  endpoint_public_access       = true
  endpoint_public_access_cidrs = ["0.0.0.0/0"]
}

module "cluster_with_ranges_safe" {
  source                       = "terraform-aws-modules/eks/aws"
  version                      = "21.0.0"
  name                         = "shop"
  endpoint_public_access       = true
  endpoint_public_access_cidrs = ["198.51.100.0/24"]
}

module "passwords" {
  source                    = "terraform-aws-modules/iam/aws//modules/iam-account"
  version                   = "5.52.0"
  account_alias             = "shop"
  minimum_password_length   = 8
  password_reuse_prevention = 3
}

module "passwords_safe" {
  source                    = "terraform-aws-modules/iam/aws//modules/iam-account"
  version                   = "5.52.0"
  account_alias             = "shop"
  minimum_password_length   = 16
  password_reuse_prevention = 24
}

module "key" {
  source                  = "terraform-aws-modules/kms/aws"
  version                 = "3.1.0"
  description             = "orders"
  enable_key_rotation     = false
  deletion_window_in_days = 3
}

module "key_safe" {
  source                  = "terraform-aws-modules/kms/aws"
  version                 = "3.1.0"
  description             = "orders"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

module "function" {
  source                     = "terraform-aws-modules/lambda/aws"
  version                    = "7.20.0"
  function_name              = "orders"
  handler                    = "index.handler"
  create_lambda_function_url = true
  runtime                    = "nodejs12.x"
}

module "function_safe" {
  source                     = "terraform-aws-modules/lambda/aws"
  version                    = "7.20.0"
  function_name              = "orders"
  handler                    = "index.handler"
  create_lambda_function_url = true
  runtime                    = "nodejs22.x"
  authorization_type         = "AWS_IAM"
}

module "brokers" {
  source                              = "terraform-aws-modules/msk-kafka-cluster/aws"
  version                             = "2.11.0"
  name                                = "orders"
  encryption_in_transit_client_broker = "PLAINTEXT"
}

module "brokers_safe" {
  source                              = "terraform-aws-modules/msk-kafka-cluster/aws"
  version                             = "2.11.0"
  name                                = "orders"
  encryption_in_transit_client_broker = "TLS"
}

module "search" {
  source                  = "terraform-aws-modules/opensearch/aws"
  version                 = "1.5.0"
  domain_name             = "orders"
  domain_endpoint_options = { enforce_https = false }
}

module "search_safe" {
  source                  = "terraform-aws-modules/opensearch/aws"
  version                 = "1.5.0"
  domain_name             = "orders"
  domain_endpoint_options = { enforce_https = true }
}

module "aurora" {
  source                              = "terraform-aws-modules/rds-aurora/aws"
  version                             = "9.11.0"
  name                                = "orders"
  engine                              = "aurora-postgresql"
  iam_database_authentication_enabled = true
  deletion_protection                 = false
}

module "aurora_safe" {
  source                              = "terraform-aws-modules/rds-aurora/aws"
  version                             = "9.11.0"
  name                                = "orders"
  engine                              = "aurora-postgresql"
  iam_database_authentication_enabled = true
  deletion_protection                 = true
}

module "warehouse" {
  source                              = "terraform-aws-modules/redshift/aws"
  version                             = "5.4.0"
  cluster_identifier                  = "orders"
  automated_snapshot_retention_period = 1
}

module "warehouse_safe" {
  source                              = "terraform-aws-modules/redshift/aws"
  version                             = "5.4.0"
  cluster_identifier                  = "orders"
  automated_snapshot_retention_period = 14
}

module "queue" {
  source                  = "terraform-aws-modules/sqs/aws"
  version                 = "4.2.1"
  name                    = "orders"
  sqs_managed_sse_enabled = false
}

module "queue_safe" {
  source                  = "terraform-aws-modules/sqs/aws"
  version                 = "4.2.1"
  name                    = "orders"
  sqs_managed_sse_enabled = true
}
