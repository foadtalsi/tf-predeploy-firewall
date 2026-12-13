variable "skip_snapshot" {}
# --- 1. deprecated_attribute (5 positives + 3 near misses) ---

resource "aws_iam_role" "dep_bad_1" {
  name               = "r1"
  assume_role_policy = "{}"
  inline_policy {
    name   = "p"
    policy = "{}"
  }
}
resource "aws_iam_role" "dep_bad_2" {
  name                = "r2"
  assume_role_policy  = "{}"
  managed_policy_arns = ["arn:aws:iam::aws:policy/ReadOnlyAccess"]
}
resource "aws_s3_bucket" "dep_bad_3" {
  bucket = "b-dep-3"
  acl    = "private"
}
resource "aws_eip" "dep_bad_4" {
  vpc = true
}
resource "aws_db_instance" "dep_bad_5" {
  engine            = "postgres"
  name              = "mydb"
  storage_encrypted = true
}

resource "aws_iam_role" "dep_ok_1" {
  name               = "r-ok"
  assume_role_policy = "{}"
}
resource "aws_eip" "dep_ok_2" {
  domain = "vpc"
}
resource "aws_db_instance" "dep_ok_3" {
  engine            = "postgres"
  db_name           = "mydb"
  storage_encrypted = true
}

# --- 2. conflicting_arguments (5 positives + 3 near misses) ---

resource "aws_db_instance" "conf_bad_1" {
  engine                      = "postgres"
  storage_encrypted           = true
  password                    = var.db_pw
  manage_master_user_password = false
}
resource "aws_rds_cluster" "conf_bad_2" {
  engine                      = "aurora-postgresql"
  storage_encrypted           = true
  master_password             = var.db_pw
  manage_master_user_password = true
}
resource "aws_s3_bucket" "conf_bad_3" {
  bucket        = "my-bucket"
  bucket_prefix = "my-prefix-"
}
resource "aws_ecs_service" "conf_bad_4" {
  name        = "svc"
  launch_type = "FARGATE"
  capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
  }
}
resource "aws_iam_role" "conf_bad_5" {
  name               = "my-role"
  name_prefix        = "my-role-"
  assume_role_policy = "{}"
}

resource "aws_db_instance" "conf_ok_1" {
  engine                    = "postgres"
  storage_encrypted         = true
  password                  = var.db_pw
  skip_final_snapshot       = false
  final_snapshot_identifier = "snap-final"
}
resource "aws_db_instance" "conf_ok_4" {
  engine                    = "postgres"
  storage_encrypted         = true
  password                  = var.db_pw
  skip_final_snapshot       = var.skip_snapshot
  final_snapshot_identifier = "snap-final"
}
resource "aws_db_instance" "conf_ok_5" {
  engine                    = "postgres"
  storage_encrypted         = true
  password                  = var.db_pw
  skip_final_snapshot       = true
  final_snapshot_identifier = "snap-final"
}
resource "aws_s3_bucket" "conf_ok_2" {
  bucket_prefix = "my-prefix-"
}
resource "aws_ecs_service" "conf_ok_3" {
  name = "svc-ok"
  capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
  }
}
