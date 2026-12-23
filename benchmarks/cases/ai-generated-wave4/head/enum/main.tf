# invalid_aws_enum_or_type

variable "protect_pool" {
  type    = bool
  default = true
}

resource "aws_eks_access_entry" "enum_bad_1" {
  cluster_name  = "main"
  principal_arn = "arn:aws:iam::123456789012:role/nodes"
  type          = "EC2_NODE"
}

resource "aws_cognito_user_pool" "enum_bad_2" {
  name                = "enum-bad-2"
  deletion_protection = true
}

resource "aws_cognito_user_pool" "enum_bad_3" {
  name                = "enum-bad-3"
  deletion_protection = var.protect_pool
}

resource "aws_dx_private_virtual_interface" "enum_bad_4" {
  connection_id  = "dxcon-abc"
  name           = "enum-bad-4"
  vlan           = 4094
  address_family = "ipv4"
  bgp_asn        = 65352
  mtu            = 8500
}

resource "aws_codebuild_project" "enum_bad_5" {
  name         = "enum-bad-5"
  service_role = "arn:aws:iam::123456789012:role/codebuild"
  artifacts {
    type = "NO_ARTIFACTS"
  }
  environment {
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = "aws/codebuild/standard:7.0"
    type         = "LINUX_CONTAINER"
  }
  source {
    type = "NO_SOURCE"
  }
  cache {
    type = "LOCAL"
  }
}

resource "aws_eks_access_entry" "enum_ok_1" {
  cluster_name  = "main"
  principal_arn = "arn:aws:iam::123456789012:role/nodes"
  type          = "EC2_LINUX"
}

resource "aws_cognito_user_pool" "enum_ok_2" {
  name                = "enum-ok-2"
  deletion_protection = "ACTIVE"
}

resource "aws_dx_private_virtual_interface" "enum_ok_3" {
  connection_id  = "dxcon-abc"
  name           = "enum-ok-3"
  vlan           = 4093
  address_family = "ipv4"
  bgp_asn        = 65352
  mtu            = 9001
}

resource "aws_codebuild_project" "enum_ok_4" {
  name         = "enum-ok-4"
  service_role = "arn:aws:iam::123456789012:role/codebuild"
  artifacts {
    type = "NO_ARTIFACTS"
  }
  environment {
    compute_type = "BUILD_GENERAL1_SMALL"
    image        = "aws/codebuild/standard:7.0"
    type         = "LINUX_CONTAINER"
  }
  source {
    type = "NO_SOURCE"
  }
  cache {
    type  = "LOCAL"
    modes = ["LOCAL_DOCKER_LAYER_CACHE", "LOCAL_SOURCE_CACHE"]
  }
}

resource "aws_db_instance" "enum_bad_6" {
  identifier     = "enum-bad-6"
  engine         = "postgres-superfast"
  instance_class = "db.t2.tiny"
}

resource "aws_rds_cluster" "enum_bad_7" {
  cluster_identifier = "enum-bad-7"
  engine             = "aurora-mysql-superfast"
}

resource "aws_db_instance" "enum_ok_5" {
  identifier     = "enum-ok-5"
  engine         = "postgres"
  instance_class = "db.t3.micro"
}

resource "aws_rds_cluster" "enum_ok_6" {
  cluster_identifier = "enum-ok-6"
  engine             = "aurora-postgresql"
}
