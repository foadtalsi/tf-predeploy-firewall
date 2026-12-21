module "public_database" {
  source  = "terraform-aws-modules/rds/aws"
  version = "6.0.0"

  publicly_accessible     = true
  skip_final_snapshot     = true
  backup_retention_period = 0
}

module "private_database" {
  source  = "terraform-aws-modules/rds/aws"
  version = "6.0.0"

  publicly_accessible     = false
  skip_final_snapshot     = false
  backup_retention_period = 14
}

module "open_bucket" {
  source  = "terraform-aws-modules/s3-bucket/aws"
  version = "4.0.0"

  block_public_policy = false
  force_destroy       = true
}

module "user" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-user"
  version = "5.0.0"

  name          = "deploy"
  force_destroy = true
}

module "ssh_open" {
  source  = "terraform-aws-modules/security-group/aws"
  version = "5.0.0"

  ingress_with_cidr_blocks = [
    { from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = "0.0.0.0/0" },
  ]
}

module "web_open" {
  source  = "terraform-aws-modules/security-group/aws"
  version = "5.0.0"

  ingress_with_cidr_blocks = [
    { from_port = 443, to_port = 443, protocol = "tcp", cidr_blocks = "0.0.0.0/0" },
    { rule = "http-80-tcp", cidr_blocks = "0.0.0.0/0" },
    { rule = "postgresql-tcp", cidr_blocks = "10.0.0.0/8" },
  ]
}

module "kept_here" {
  source = "./local"

  skip_final_snapshot = true
}
