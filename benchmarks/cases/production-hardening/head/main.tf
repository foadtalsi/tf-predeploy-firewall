# Positives: settings a production review rejects.
resource "aws_security_group_rule" "ssh_ipv6" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  ipv6_cidr_blocks  = ["::/0"]
  security_group_id = "sg-0123456789abcdef0"
}

resource "aws_vpc_security_group_ingress_rule" "https_ipv6" {
  security_group_id = "sg-0123456789abcdef0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  cidr_ipv6         = "::/0"
}

resource "aws_security_group" "dual_stack" {
  name   = "web"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["10.0.0.0/8"]
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_db_instance" "no_backups" {
  identifier              = "orders"
  engine                  = "postgres"
  instance_class          = "db.t4g.micro"
  backup_retention_period = 0
}

resource "aws_rds_cluster" "no_backups" {
  cluster_identifier      = "ledger"
  engine                  = "aurora-postgresql"
  backup_retention_period = 0
}

resource "aws_dynamodb_table" "no_pitr" {
  name         = "sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = false
  }
}

resource "aws_s3_bucket_versioning" "suspended" {
  bucket = "invoices-archive"

  versioning_configuration {
    status = "Suspended"
  }
}

resource "aws_kms_key" "no_rotation" {
  description         = "orders data"
  enable_key_rotation = false
}

resource "aws_lambda_function_url" "open" {
  function_name      = "orders-api"
  authorization_type = "NONE"
}

resource "aws_eks_cluster" "open_api" {
  name     = "platform"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0"]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_cloudfront_distribution" "plain_http" {
  enabled = true

  default_cache_behavior {
    target_origin_id       = "web"
    viewer_protocol_policy = "allow-all"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
}

resource "aws_opensearch_domain" "unencrypted" {
  domain_name = "search"

  encrypt_at_rest {
    enabled = false
  }

  node_to_node_encryption {
    enabled = false
  }
}

resource "azurerm_storage_account" "public_blobs" {
  name                            = "ordersexports"
  resource_group_name             = "orders"
  location                        = "westeurope"
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  allow_nested_items_to_be_public = true
}

resource "google_sql_database_instance" "plaintext" {
  name             = "orders"
  database_version = "POSTGRES_15"

  settings {
    tier = "db-custom-2-7680"

    ip_configuration {
      ssl_mode = "ALLOW_UNENCRYPTED_AND_ENCRYPTED"
    }
  }
}

# Near misses: the same resources configured safely, and values that only look alike.
resource "aws_security_group_rule" "egress_ipv6" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  ipv6_cidr_blocks  = ["::/0"]
  security_group_id = "sg-0123456789abcdef0"
}

resource "aws_security_group" "narrow_ipv6" {
  name   = "internal"
  vpc_id = "vpc-0123456789abcdef0"

  ingress {
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    ipv6_cidr_blocks = ["2001:db8::/32"]
  }

  egress {
    from_port        = 0
    to_port          = 0
    protocol         = "-1"
    ipv6_cidr_blocks = ["::/0"]
  }
}

resource "aws_route" "ipv6_default" {
  route_table_id              = "rtb-0123456789abcdef0"
  destination_ipv6_cidr_block = "::/0"
  egress_only_gateway_id      = "eigw-0123456789abcdef0"
}

resource "aws_db_instance" "with_backups" {
  identifier              = "billing"
  engine                  = "postgres"
  instance_class          = "db.t4g.micro"
  backup_retention_period = 7
}

resource "aws_dynamodb_table" "with_pitr" {
  name         = "carts"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_s3_bucket_versioning" "enabled" {
  bucket = "invoices"

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_kms_key" "rotated" {
  description         = "billing data"
  enable_key_rotation = true
}

resource "aws_kms_key" "asymmetric" {
  description              = "signing"
  customer_master_key_spec = "RSA_2048"
  enable_key_rotation      = false
}

resource "aws_lambda_function_url" "iam" {
  function_name      = "billing-api"
  authorization_type = "AWS_IAM"
}

resource "aws_eks_cluster" "private_api" {
  name     = "internal"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0"]
    endpoint_public_access = false
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_eks_cluster" "office_api" {
  name     = "office"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids          = ["subnet-0123456789abcdef0"]
    public_access_cidrs = ["203.0.113.0/24"]
  }
}

resource "aws_cloudfront_distribution" "https" {
  enabled = true

  default_cache_behavior {
    target_origin_id       = "web"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
  }
}

resource "aws_opensearch_domain" "encrypted" {
  domain_name = "logs"

  encrypt_at_rest {
    enabled = true
  }

  node_to_node_encryption {
    enabled = true
  }
}

resource "aws_dynamodb_table" "aws_owned_key" {
  name         = "events"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }

  server_side_encryption {
    enabled = false
  }
}

resource "azurerm_storage_account" "private_blobs" {
  name                            = "ordersprivate"
  resource_group_name             = "orders"
  location                        = "westeurope"
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  allow_nested_items_to_be_public = false
}

resource "google_sql_database_instance" "encrypted_only" {
  name             = "billing"
  database_version = "POSTGRES_15"

  settings {
    tier = "db-custom-2-7680"

    ip_configuration {
      ssl_mode = "ENCRYPTED_ONLY"
    }
  }
}
