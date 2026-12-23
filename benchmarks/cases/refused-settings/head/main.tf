resource "aws_lb" "long_name" {
  name     = "production-application-load-balancer-main"
  internal = true
  subnets  = var.subnet_ids
}

resource "aws_lb" "short_name" {
  name     = "production-application-lb"
  internal = true
  subnets  = var.subnet_ids
}

resource "aws_s3_bucket" "capitals" {
  bucket = "Acme_Invoices"
}

resource "aws_s3_bucket" "lowercase" {
  bucket = "acme.invoices-2026"
}

resource "aws_s3_bucket" "computed" {
  bucket = "Acme_${var.suffix}"
}

resource "aws_ecr_repository" "capitals" {
  name = "PaymentApi"
}

resource "aws_ecr_repository" "path" {
  name = "payments/api_v2"
}

resource "azurerm_storage_account" "hyphens" {
  name                     = "acme-invoices"
  resource_group_name      = "acme"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "GRS"
}

resource "azurerm_storage_account" "plain" {
  name                     = "acmeinvoices"
  resource_group_name      = "acme"
  location                 = "westeurope"
  account_tier             = "Standard"
  account_replication_type = "GRS"
}

resource "kubernetes_namespace" "underscore" {
  metadata {
    name = "payment_api"
  }
}

resource "kubernetes_namespace" "hyphen" {
  metadata {
    name = "payment-api"
  }
}

resource "aws_cloudwatch_log_group" "no_such_retention" {
  name              = "/app/api"
  retention_in_days = 45
}

resource "aws_cloudwatch_log_group" "year" {
  name              = "/app/api"
  retention_in_days = 365
}

resource "aws_cloudwatch_event_rule" "unix_cron" {
  name                = "nightly"
  schedule_expression = "cron(0 3 * * *)"
}

resource "aws_cloudwatch_event_rule" "both_days" {
  name                = "nightly"
  schedule_expression = "cron(0 3 * * * *)"
}

resource "aws_cloudwatch_event_rule" "aws_cron" {
  name                = "nightly"
  schedule_expression = "cron(0 3 * * ? *)"
}

resource "aws_cloudwatch_event_rule" "rate" {
  name                = "nightly"
  schedule_expression = "rate(5 minutes)"
}

resource "aws_autoscaling_group" "reversed" {
  min_size            = 5
  max_size            = 2
  desired_capacity    = 3
  vpc_zone_identifier = var.subnet_ids
  launch_template {
    id = "lt-0a1b2c3d4e5f60718"
  }
}

resource "aws_autoscaling_group" "wanted_above" {
  min_size            = 1
  max_size            = 2
  desired_capacity    = 6
  vpc_zone_identifier = var.subnet_ids
  launch_template {
    id = "lt-0a1b2c3d4e5f60718"
  }
}

resource "aws_autoscaling_group" "ordered" {
  min_size            = 1
  max_size            = 4
  desired_capacity    = 2
  vpc_zone_identifier = var.subnet_ids
  launch_template {
    id = "lt-0a1b2c3d4e5f60718"
  }
}

resource "aws_autoscaling_group" "from_variable" {
  min_size            = var.min_size
  max_size            = 2
  desired_capacity    = 2
  vpc_zone_identifier = var.subnet_ids
  launch_template {
    id = "lt-0a1b2c3d4e5f60718"
  }
}

resource "aws_sqs_queue" "fifo_without_suffix" {
  name       = "orders"
  fifo_queue = true
}

resource "aws_sqs_queue" "fifo" {
  name       = "orders.fifo"
  fifo_queue = true
}

resource "aws_sqs_queue" "standard" {
  name = "orders"
}

resource "aws_subnet" "too_small" {
  vpc_id     = "vpc-0a1b2c3d"
  cidr_block = "10.0.1.0/30"
}

resource "aws_subnet" "smallest" {
  vpc_id     = "vpc-0a1b2c3d"
  cidr_block = "10.0.1.0/28"
}

resource "aws_db_subnet_group" "one_zone" {
  subnet_ids = [aws_subnet.smallest.id]
}

resource "aws_db_subnet_group" "two_zones" {
  subnet_ids = [aws_subnet.smallest.id, "subnet-0a1b2c3d"]
}

resource "aws_db_subnet_group" "splat" {
  subnet_ids = aws_subnet.smallest[*].id
}

resource "aws_lb" "network_one_zone" {
  name               = "ingest"
  internal           = true
  load_balancer_type = "network"
  subnets            = [aws_subnet.smallest.id]
}

resource "aws_dynamodb_table" "no_capacity" {
  name     = "orders"
  hash_key = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "on_demand" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_dynamodb_table" "provisioned" {
  name           = "orders"
  read_capacity  = 5
  write_capacity = 5
  hash_key       = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_db_instance" "reserved_user" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "17.6"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  username                    = "admin"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_db_instance" "mysql_admin" {
  identifier                  = "orders"
  engine                      = "mysql"
  engine_version              = "8.4.7"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  username                    = "admin"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_db_instance" "no_such_class" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "17.6"
  instance_class              = "db.t4g.huge"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_iam_role" "dated_today" {
  assume_role_policy = jsonencode({
    Version   = "2026-12-01"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_role" "app" {
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
}

resource "aws_iam_instance_profile" "by_arn" {
  role = aws_iam_role.app.arn
}

resource "aws_iam_instance_profile" "by_name" {
  role = aws_iam_role.app.name
}

resource "aws_route53_record" "apex" {
  zone_id = aws_route53_zone.main.zone_id
  name    = "acme.io"
  type    = "CNAME"
  ttl     = 300
  records = ["acme.netlify.app"]
}

resource "aws_route53_record" "www" {
  zone_id = aws_route53_zone.main.zone_id
  name    = "www.acme.io"
  type    = "CNAME"
  ttl     = 300
  records = ["acme.netlify.app"]
}

resource "aws_route53_zone" "main" {
  name = "acme.io"
}

resource "aws_cloudfront_distribution" "unknown_origin" {
  enabled = true
  origin {
    domain_name = "origin.acme.io"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "website"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "known_origin" {
  enabled = true
  origin {
    domain_name = "origin.acme.io"
    origin_id   = "site"
  }
  default_cache_behavior {
    target_origin_id       = "site"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "aws_cloudfront_distribution" "computed_origin" {
  enabled = true
  origin {
    domain_name = "origin.acme.io"
    origin_id   = aws_s3_bucket.lowercase.id
  }
  default_cache_behavior {
    target_origin_id       = "website"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }
  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

resource "google_project_iam_member" "no_kind" {
  project = "acme"
  role    = "roles/viewer"
  member  = "jane@acme.io"
}

resource "google_project_iam_member" "no_prefix" {
  project = "acme"
  role    = "storage.objectViewer"
  member  = "user:jane@acme.io"
}

resource "google_project_iam_member" "complete" {
  project = "acme"
  role    = "roles/viewer"
  member  = "user:jane@acme.io"
}

resource "google_project_iam_member" "custom_role" {
  project = "acme"
  role    = "projects/acme/roles/reader"
  member  = "group:ops@acme.io"
}

resource "google_compute_instance" "region_as_zone" {
  name         = "worker"
  machine_type = "e2-small"
  zone         = "europe-west1"
  network_interface {
    network = "main"
  }
}

resource "google_compute_instance" "zone" {
  name         = "worker"
  machine_type = "e2-small"
  zone         = "europe-west1-b"
  network_interface {
    network = "main"
  }
}

resource "azurerm_virtual_network" "main" {
  name                = "main"
  resource_group_name = "acme"
  location            = "westeurope"
  address_space       = ["10.0.0.0/16", "10.8.0.0/16"]
}

resource "azurerm_subnet" "outside" {
  name                 = "app"
  resource_group_name  = "acme"
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.1.0.0/24"]
}

resource "azurerm_subnet" "inside" {
  name                 = "app"
  resource_group_name  = "acme"
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = ["10.8.3.0/24"]
}

resource "aws_db_instance" "postgres_9" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "9.6"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_db_instance" "mysql_8_0" {
  identifier                  = "orders"
  engine                      = "mysql"
  engine_version              = "8.0.43"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_db_instance" "postgres_17" {
  identifier                  = "orders"
  engine                      = "postgres"
  engine_version              = "17.6"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_db_instance" "mysql_8" {
  identifier                  = "orders"
  engine                      = "mysql"
  engine_version              = "8"
  instance_class              = "db.t4g.small"
  allocated_storage           = 20
  username                    = "orders"
  manage_master_user_password = true
  storage_encrypted           = true
}

resource "aws_eks_cluster" "retired" {
  name     = "apps"
  version  = "1.29"
  role_arn = "arn:aws:iam::493827165034:role/eks"
  vpc_config {
    subnet_ids              = var.subnet_ids
    endpoint_public_access  = false
    endpoint_private_access = true
  }
}

resource "aws_eks_cluster" "current" {
  name     = "apps"
  version  = "1.36"
  role_arn = "arn:aws:iam::493827165034:role/eks"
  vpc_config {
    subnet_ids              = var.subnet_ids
    endpoint_public_access  = false
    endpoint_private_access = true
  }
}

variable "subnet_ids" {
  type = list(string)
}

variable "suffix" {
  type = string
}

variable "min_size" {
  type = number
}
