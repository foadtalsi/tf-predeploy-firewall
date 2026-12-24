resource "aws_opensearch_domain" "open" {
  domain_name = "open"
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-0-2019-07"
  }
  cluster_config {
    zone_awareness_enabled   = false
    dedicated_master_enabled = false
  }
  encrypt_at_rest {
    enabled = true
  }
}

resource "aws_opensearch_domain" "safe" {
  domain_name = "safe"
  domain_endpoint_options {
    enforce_https       = true
    tls_security_policy = "Policy-Min-TLS-1-2-2019-07"
  }
  cluster_config {
    zone_awareness_enabled   = true
    dedicated_master_enabled = true
  }
  encrypt_at_rest {
    enabled = true
  }
}

resource "aws_api_gateway_method_settings" "open" {
  rest_api_id = "a1b2c3d4e5"
  stage_name  = "live"
  method_path = "*/*"
  settings {
    data_trace_enabled = true
  }
}

resource "aws_api_gateway_method_settings" "safe" {
  rest_api_id = "a1b2c3d4e5"
  stage_name  = "live"
  method_path = "*/*"
  settings {
    data_trace_enabled = false
  }
}

resource "aws_route53domains_registered_domain" "open" {
  domain_name   = "orders-shop.com"
  transfer_lock = false
}

resource "aws_route53domains_registered_domain" "safe" {
  domain_name   = "orders-shop.net"
  transfer_lock = true
}

resource "aws_efs_access_point" "open" {
  file_system_id = "fs-0a1b2c3d4e5f6a7b8"
}

resource "aws_efs_access_point" "safe" {
  file_system_id = "fs-0a1b2c3d4e5f6a7b8"
  posix_user {
    uid = 1000
    gid = 1000
  }
  root_directory {
    path = "/orders"
  }
}

resource "aws_secretsmanager_secret_rotation" "open" {
  secret_id = "orders"
  rotation_rules {
    automatically_after_days = 365
  }
}

resource "aws_secretsmanager_secret_rotation" "safe" {
  secret_id = "orders"
  rotation_rules {
    automatically_after_days = 30
  }
}

resource "aws_cognito_user_pool" "open" {
  name              = "open"
  mfa_configuration = "OFF"
  password_policy {
    minimum_length = 6
  }
}

resource "aws_cognito_user_pool" "safe" {
  name              = "safe"
  mfa_configuration = "ON"
  software_token_mfa_configuration {
    enabled = true
  }
  password_policy {
    minimum_length = 14
  }
}

resource "aws_instance" "open" {
  ami           = "ami-0a1b2c3d4e5f6a7b8"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 3
  }
}

resource "aws_instance" "safe" {
  ami                  = "ami-0a1b2c3d4e5f6a7b8"
  instance_type        = "t3.micro"
  iam_instance_profile = "orders"
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}

resource "aws_s3_bucket_versioning" "open" {
  bucket = "orders-open"
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_versioning" "safe" {
  bucket = "orders-safe"
  mfa    = var.mfa
  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Enabled"
  }
}

resource "aws_elasticache_replication_group" "open" {
  replication_group_id       = "open"
  description                = "orders"
  port                       = 6379
  transit_encryption_enabled = true
}

resource "aws_elasticache_replication_group" "safe" {
  replication_group_id       = "safe"
  description                = "orders"
  port                       = 56379
  transit_encryption_enabled = true
}

resource "aws_mq_broker" "open" {
  broker_name     = "open"
  deployment_mode = "SINGLE_INSTANCE"
}

resource "aws_mq_broker" "safe" {
  broker_name     = "safe"
  deployment_mode = "ACTIVE_STANDBY_MULTI_AZ"
}

resource "aws_kinesis_stream" "open" {
  name             = "open"
  retention_period = 24
  encryption_type  = "KMS"
  kms_key_id       = "alias/orders"
}

resource "aws_kinesis_stream" "safe" {
  name             = "safe"
  retention_period = 168
  encryption_type  = "KMS"
  kms_key_id       = "alias/orders"
}

resource "aws_acm_certificate" "open" {
  domain_name       = "orders-shop.com"
  validation_method = "DNS"
}

resource "aws_acm_certificate" "safe" {
  domain_name       = "orders-shop.net"
  validation_method = "DNS"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_emr_security_configuration" "open" {
  configuration = jsonencode({
    EncryptionConfiguration = {
      EnableInTransitEncryption = false
      EnableAtRestEncryption    = false
    }
  })
}

resource "aws_emr_security_configuration" "safe" {
  configuration = jsonencode({
    EncryptionConfiguration = {
      EnableInTransitEncryption = true
      EnableAtRestEncryption    = true
    }
  })
}

resource "aws_elastic_beanstalk_environment" "open" {
  name        = "open"
  application = "orders"
}

resource "aws_elastic_beanstalk_environment" "safe" {
  name        = "safe"
  application = "orders"
  setting {
    namespace = "aws:elasticbeanstalk:managedactions"
    name      = "ManagedActionsEnabled"
    value     = "true"
  }
}

resource "aws_autoscaling_group" "open" {
  min_size            = 1
  max_size            = 2
  target_group_arns   = [var.target_group_arn]
  vpc_zone_identifier = var.subnet_ids
}

resource "aws_autoscaling_group" "safe" {
  min_size            = 1
  max_size            = 2
  health_check_type   = "ELB"
  target_group_arns   = [var.target_group_arn]
  vpc_zone_identifier = var.subnet_ids
}

resource "aws_vpc_security_group_ingress_rule" "open" {
  security_group_id = "sg-0a1b2c3d4e5f6a7b8"
  cidr_ipv4         = "10.0.0.0/16"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_ingress_rule" "safe" {
  security_group_id = "sg-0a1b2c3d4e5f6a7b8"
  description       = "HTTPS from the network"
  cidr_ipv4         = "10.0.0.0/16"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_wafv2_web_acl" "open" {
  name  = "open"
  scope = "REGIONAL"
  default_action {
    allow {}
  }
}

resource "aws_wafv2_web_acl" "safe" {
  name  = "safe"
  scope = "REGIONAL"
  default_action {
    allow {}
  }
  rule {
    name     = "known-attacks"
    priority = 1
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }
  }
}

resource "aws_ecs_task_definition" "open" {
  family             = "open"
  execution_role_arn = var.start_role_arn
  task_role_arn      = var.start_role_arn
}

resource "aws_ecs_task_definition" "safe" {
  family             = "safe"
  execution_role_arn = var.start_role_arn
  task_role_arn      = var.application_role_arn
}

resource "aws_s3_bucket_lifecycle_configuration" "open" {
  bucket = "orders-open"
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = 30
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "safe" {
  bucket = "orders-safe"
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_cloudfront_response_headers_policy" "open" {
  name = "open"
}

resource "aws_cloudfront_response_headers_policy" "safe" {
  name = "safe"
  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      override                   = true
    }
  }
}

resource "aws_ec2_client_vpn_endpoint" "open" {
  client_cidr_block = "10.8.0.0/22"
  connection_log_options {
    enabled = false
  }
}

resource "aws_ec2_client_vpn_endpoint" "safe" {
  client_cidr_block = "10.12.0.0/22"
  connection_log_options {
    enabled              = true
    cloudwatch_log_group = "vpn"
  }
}

resource "aws_ram_resource_share" "open" {
  name                      = "open"
  allow_external_principals = true
}

resource "aws_ram_resource_share" "safe" {
  name                      = "safe"
  allow_external_principals = false
}

resource "aws_sns_topic_subscription" "open" {
  topic_arn = var.topic_arn
  protocol  = "http"
  endpoint  = "http://hooks.orders-shop.com/events"
}

resource "aws_sns_topic_subscription" "safe" {
  topic_arn = var.topic_arn
  protocol  = "https"
  endpoint  = "https://hooks.orders-shop.com/events"
}

resource "aws_ssm_document" "open" {
  name          = "open"
  document_type = "Command"
  content       = "{}"
  permissions = {
    type        = "Share"
    account_ids = "All"
  }
}

resource "aws_ssm_document" "safe" {
  name          = "safe"
  document_type = "Command"
  content       = "{}"
  permissions = {
    type        = "Share"
    account_ids = "482915637204"
  }
}

resource "aws_lambda_layer_version_permission" "open" {
  layer_name     = "orders"
  version_number = 1
  statement_id   = "share"
  action         = "lambda:GetLayerVersion"
  principal      = "*"
}

resource "aws_lambda_layer_version_permission" "safe" {
  layer_name      = "orders"
  version_number  = 1
  statement_id    = "share"
  action          = "lambda:GetLayerVersion"
  principal       = "*"
  organization_id = "o-a1b2c3d4e5"
}

resource "aws_emr_block_public_access_configuration" "open" {
  block_public_security_group_rules = false
}

resource "aws_emr_block_public_access_configuration" "safe" {
  block_public_security_group_rules = true
}

resource "aws_elasticache_user" "open" {
  user_id              = "open"
  user_name            = "orders"
  engine               = "redis"
  access_string        = "on ~orders:* +@read"
  no_password_required = true
}

resource "aws_elasticache_user" "safe" {
  user_id       = "safe"
  user_name     = "orders"
  engine        = "redis"
  access_string = "on ~orders:* +@read"
  passwords     = [var.cache_password]
}

resource "aws_ecr_repository" "open" {
  name = "open"
}

resource "aws_ecr_repository" "safe" {
  name = "safe"
}

resource "aws_ami" "open" {
  name = "open"
  ebs_block_device {
    device_name = "/dev/xvda"
    volume_size = 8
  }
}

resource "aws_ami" "safe" {
  name = "safe"
  ebs_block_device {
    device_name = "/dev/xvda"
    volume_size = 8
    encrypted   = true
  }
}

resource "aws_redshift_cluster" "open" {
  cluster_identifier = "open"
  node_type          = "ra3.large"
  database_name      = "dev"
  port               = 55439
}

resource "aws_redshift_cluster" "safe" {
  cluster_identifier = "safe"
  node_type          = "ra3.large"
  database_name      = "orders"
  port               = 55439
}

resource "aws_sagemaker_notebook_instance" "open" {
  name                   = "open"
  role_arn               = var.start_role_arn
  instance_type          = "ml.t3.medium"
  direct_internet_access = "Disabled"
  subnet_id              = "subnet-0a1b2c3d4e5f6a7b8"
}

resource "aws_sagemaker_notebook_instance" "safe" {
  name          = "safe"
  role_arn      = var.start_role_arn
  instance_type = "ml.t3.medium"
  instance_metadata_service_configuration {
    minimum_instance_metadata_service_version = "2"
  }
  direct_internet_access = "Disabled"
  subnet_id              = "subnet-0a1b2c3d4e5f6a7b8"
}

resource "aws_ecs_service" "open" {
  name             = "open"
  launch_type      = "FARGATE"
  platform_version = "1.3.0"
}

resource "aws_ecs_service" "safe" {
  name             = "safe"
  launch_type      = "FARGATE"
  platform_version = "LATEST"
}

resource "aws_msk_cluster" "open" {
  cluster_name        = "open"
  enhanced_monitoring = "DEFAULT"
}

resource "aws_msk_cluster" "safe" {
  cluster_name        = "safe"
  enhanced_monitoring = "PER_BROKER"
}

resource "aws_wafv2_rule_group" "open" {
  name     = "open"
  scope    = "REGIONAL"
  capacity = 10
  visibility_config {
    cloudwatch_metrics_enabled = false
    metric_name                = "open"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_rule_group" "safe" {
  name     = "safe"
  scope    = "REGIONAL"
  capacity = 10
  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "safe"
    sampled_requests_enabled   = true
  }
}

resource "aws_elb" "open" {
  name                = "open"
  connection_draining = false
  listener {
    instance_port      = 443
    instance_protocol  = "https"
    lb_port            = 443
    lb_protocol        = "https"
    ssl_certificate_id = var.certificate_arn
  }
}

resource "aws_elb" "safe" {
  name                = "safe"
  connection_draining = true
  listener {
    instance_port      = 443
    instance_protocol  = "https"
    lb_port            = 443
    lb_protocol        = "https"
    ssl_certificate_id = var.certificate_arn
  }
}

resource "aws_lb_target_group" "open" {
  name     = "open"
  vpc_id   = "vpc-0a1b2c3d4e5f6a7b8"
  port     = 8080
  protocol = "HTTP"
}

resource "aws_lb_target_group" "safe" {
  name     = "safe"
  vpc_id   = "vpc-0a1b2c3d4e5f6a7b8"
  port     = 8443
  protocol = "HTTPS"
}

resource "aws_transfer_server" "open" {
  security_policy_name = "TransferSecurityPolicy-2018-11"
}

resource "aws_transfer_server" "safe" {
  security_policy_name = "TransferSecurityPolicy-2024-01"
}

resource "aws_fsx_lustre_file_system" "open" {
  storage_capacity = 1200
  subnet_ids       = ["subnet-0a1b2c3d4e5f6a7b8"]
}

resource "aws_fsx_lustre_file_system" "safe" {
  storage_capacity     = 1200
  subnet_ids           = ["subnet-0a1b2c3d4e5f6a7b8"]
  copy_tags_to_backups = true
}

resource "aws_ecr_lifecycle_policy" "safe" {
  repository = aws_ecr_repository.safe.name
  policy     = "{}"
}
