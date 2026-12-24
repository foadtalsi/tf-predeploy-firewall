resource "aws_docdb_cluster_parameter_group" "clear" {
  name   = "clear"
  family = "docdb5.0"
  parameter {
    name  = "tls"
    value = "disabled"
  }
  parameter {
    name  = "audit_logs"
    value = "disabled"
  }
}

resource "aws_docdb_cluster_parameter_group" "encrypted" {
  name   = "encrypted"
  family = "docdb5.0"
  parameter {
    name  = "tls"
    value = "enabled"
  }
  parameter {
    name  = "audit_logs"
    value = "enabled"
  }
  parameter {
    name  = "ttl_monitor"
    value = "disabled"
  }
}

resource "aws_rds_global_cluster" "clear" {
  global_cluster_identifier = "clear"
  engine                    = "aurora-postgresql"
}

resource "aws_rds_global_cluster" "from_cluster" {
  global_cluster_identifier    = "from-cluster"
  source_db_cluster_identifier = "arn:aws:rds:eu-west-1:482915637204:cluster:orders"
}

resource "aws_appsync_api_cache" "clear" {
  api_id               = "orders"
  api_caching_behavior = "FULL_REQUEST_CACHING"
  type                 = "LARGE"
  ttl                  = 900
}

resource "aws_appsync_api_cache" "encrypted" {
  api_id                     = "orders"
  api_caching_behavior       = "FULL_REQUEST_CACHING"
  type                       = "LARGE"
  ttl                        = 900
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
}

resource "aws_ses_configuration_set" "clear" {
  name = "clear"
}

resource "aws_ses_configuration_set" "encrypted" {
  name = "encrypted"
  delivery_options {
    tls_policy = "Require"
  }
}

resource "aws_mwaa_environment" "public" {
  name                  = "public"
  dag_s3_path           = "dags/"
  execution_role_arn    = "arn:aws:iam::482915637204:role/airflow"
  source_bucket_arn     = "arn:aws:s3:::acme-airflow"
  webserver_access_mode = "PUBLIC_ONLY"
  network_configuration {
    security_group_ids = ["sg-0a1b2c3d4e5f60718"]
    subnet_ids         = ["subnet-0a1b2c3d4e5f60718", "subnet-0b1c2d3e4f5a60718"]
  }
}

resource "aws_mwaa_environment" "private" {
  name               = "private"
  dag_s3_path        = "dags/"
  execution_role_arn = "arn:aws:iam::482915637204:role/airflow"
  source_bucket_arn  = "arn:aws:s3:::acme-airflow"
  logging_configuration {
    scheduler_logs {
      enabled   = true
      log_level = "WARNING"
    }
    webserver_logs {
      enabled   = true
      log_level = "WARNING"
    }
  }
  network_configuration {
    security_group_ids = ["sg-0a1b2c3d4e5f60718"]
    subnet_ids         = ["subnet-0a1b2c3d4e5f60718", "subnet-0b1c2d3e4f5a60718"]
  }
}

resource "aws_ecs_task_definition" "sees_the_host" {
  family                = "agent"
  network_mode          = "awsvpc"
  pid_mode              = "host"
  container_definitions = "[]"
}

resource "aws_ecs_task_definition" "alone" {
  family                = "api"
  network_mode          = "awsvpc"
  pid_mode              = "task"
  container_definitions = "[]"
}

resource "aws_eks_node_group" "ssh_for_everyone" {
  cluster_name  = "main"
  node_role_arn = "arn:aws:iam::482915637204:role/nodes"
  subnet_ids    = ["subnet-0a1b2c3d4e5f60718"]
  remote_access {
    ec2_ssh_key = "operations"
  }
  scaling_config {
    desired_size = 2
    max_size     = 3
    min_size     = 2
  }
}

resource "aws_eks_node_group" "ssh_from_bastion" {
  cluster_name  = "main"
  node_role_arn = "arn:aws:iam::482915637204:role/nodes"
  subnet_ids    = ["subnet-0a1b2c3d4e5f60718"]
  remote_access {
    ec2_ssh_key               = "operations"
    source_security_group_ids = ["sg-0a1b2c3d4e5f60718"]
  }
  scaling_config {
    desired_size = 2
    max_size     = 3
    min_size     = 2
  }
}

resource "aws_load_balancer_policy" "breakable_cipher" {
  load_balancer_name = "web"
  policy_name        = "old"
  policy_type_name   = "SSLNegotiationPolicyType"
  policy_attribute {
    name  = "RC4-SHA"
    value = "true"
  }
}

resource "aws_load_balancer_policy" "modern_cipher" {
  load_balancer_name = "web"
  policy_name        = "modern"
  policy_type_name   = "SSLNegotiationPolicyType"
  policy_attribute {
    name  = "ECDHE-RSA-AES128-GCM-SHA256"
    value = "true"
  }
}

resource "aws_instance" "scratch_disk" {
  ami           = "ami-0a1b2c3d4e5f60718"
  instance_type = "m5d.large"
  root_block_device {
    encrypted = true
  }
  ephemeral_block_device {
    device_name  = "/dev/sdb"
    virtual_name = "ephemeral0"
  }
}
