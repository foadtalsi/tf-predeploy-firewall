# A small configuration with the mistakes this scanner looks for. Never apply it.
#
#   tf-predeploy-firewall --repo-dir demo --full-repo-scan --format text

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "create_logs_bucket" {
  type    = bool
  default = true
}

# A password in the source stays in the Git history.
resource "aws_db_instance" "billing" {
  identifier        = "billing"
  engine            = "postgres"
  instance_class    = "db.t4g.medium"
  allocated_storage = 50
  username          = "billing"
  password          = "billing-2026-prod"
  storage_encrypted = true

  # The database gets a public address.
  publicly_accessible = true

  # This argument does not exist: the real one is deletion_protection.
  enable_deletion_protection = true

  lifecycle {
    prevent_destroy = true
  }
}

# SSH open to the whole internet.
resource "aws_security_group" "bastion" {
  name        = "bastion"
  description = "Administration access"

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "logs" {
  count  = var.create_logs_bucket ? 1 : 0
  bucket = "billing-logs-2026"

  lifecycle {
    prevent_destroy = true
  }
}

# Fails as soon as create_logs_bucket is false.
output "logs_bucket" {
  value = aws_s3_bucket.logs[0].arn
}

# The same reads written safely are not reported.
output "logs_bucket_or_nothing" {
  value = one(aws_s3_bucket.logs[*].arn)
}
