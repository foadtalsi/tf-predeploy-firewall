# --- Shared route tables for networking tests ---

resource "aws_route_table" "private_shared" { vpc_id = aws_vpc.main.id }
resource "aws_route_table" "private_per_az" {
  count  = 3
  vpc_id = aws_vpc.main.id
}

# --- 1. route_table_duplicate_default_route (5 positives + 3 near misses) ---

resource "aws_route" "rt_bad_1" {
  count                  = 3
  route_table_id         = aws_route_table.private_shared.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.nat[count.index].id
}
resource "aws_route" "rt_bad_2" {
  count                  = length(aws_subnet.priv_ok_1.*.id)
  route_table_id         = aws_route_table.private_shared.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.nat[count.index].id
}
resource "aws_route" "rt_bad_3" {
  count                  = 2
  route_table_id         = aws_route_table.private_shared.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.nat[count.index].id
}
resource "aws_route" "rt_bad_4" {
  count                       = 3
  route_table_id              = aws_route_table.private_shared.id
  destination_ipv6_cidr_block = "::/0"
  egress_only_gateway_id      = aws_egress_only_internet_gateway.egw.id
}
resource "aws_route" "rt_bad_5" {
  route_table_id         = aws_route_table.private_shared.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.nat[0].id
}

resource "aws_route" "rt_ok_1" {
  count                  = 3
  route_table_id         = aws_route_table.private_per_az[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.nat[count.index].id
}
resource "aws_route" "rt_ok_2" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.igw.id
}
resource "aws_route" "rt_ok_3" {
  count                  = 3
  route_table_id         = aws_route_table.private_shared.id
  destination_cidr_block = "10.99.0.0/16"
  vpc_peering_connection_id = aws_vpc_peering_connection.p.id
}

# --- 2. subnet_missing_route_table_association (5 positives + 3 near misses) ---

resource "aws_subnet" "private_bad_1" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "data_bad_2" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "db_bad_3" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "app_bad_4" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "internal_bad_5" { vpc_id = aws_vpc.main.id }

resource "aws_subnet" "priv_ok_1" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "private_ok_2" { vpc_id = aws_vpc.main.id }
resource "aws_subnet" "public_ok_3" { vpc_id = aws_vpc.main.id }

resource "aws_route_table_association" "rta_ok_2" {
  subnet_id      = aws_subnet.private_ok_2.id
  route_table_id = aws_route_table.private_shared.id
}

# --- 3. vpc_peering_overlapping_cidr (5 positives + 3 near misses) ---

module "peer_bad_1" {
  source       = "terraform-aws-modules/vpc/aws"
  vpc_cidr     = "10.1.0.0/16"
  partner_cidr = "10.1.0.0/16"
}
module "peer_bad_2" {
  source       = "terraform-aws-modules/vpc/aws"
  vpc_cidr     = "10.2.0.0/16"
  partner_cidr = "10.2.1.0/24"
}
module "peer_bad_3" {
  source    = "terraform-aws-modules/vpc/aws"
  vpc_cidr  = "172.16.0.0/16"
  peer_cidr = "172.16.0.0/12"
}
module "peer_bad_4" {
  source       = "terraform-aws-modules/vpc/aws"
  vpc_cidr     = "192.168.1.0/24"
  peering_cidr = "192.168.0.0/16"
}
module "peer_bad_5" {
  source      = "terraform-aws-modules/vpc/aws"
  vpc_cidr    = "10.50.0.0/16"
  remote_cidr = "10.50.0.0/16"
}

module "peer_ok_1" {
  source       = "terraform-aws-modules/vpc/aws"
  vpc_cidr     = "10.1.0.0/16"
  partner_cidr = "10.2.0.0/16"
}
module "peer_ok_2" {
  source    = "terraform-aws-modules/vpc/aws"
  vpc_cidr  = "10.0.0.0/16"
  peer_cidr = "172.16.0.0/16"
}
module "peer_ok_3" {
  source       = "terraform-aws-modules/vpc/aws"
  vpc_cidr     = "10.10.0.0/16"
  partner_cidr = "10.20.0.0/16"
}

# --- 4. s3_invalid_glacier_transition (5 positives + 3 near misses) ---

resource "aws_s3_bucket_lifecycle_configuration" "gl_bad_1" {
  bucket = "b1"
  rule {
    id     = "r1"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "GLACIER"
    }
    transition {
      days          = 90
      storage_class = "GLACIER_IR"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "gl_bad_2" {
  bucket = "b2"
  rule {
    id     = "r2"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "DEEP_ARCHIVE"
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "gl_bad_3" {
  bucket = "b3"
  rule {
    id     = "r3"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "GLACIER"
    }
    transition {
      days          = 60
      storage_class = "STANDARD_IA"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "gl_bad_4" {
  bucket = "b4"
  rule {
    id     = "r4"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "DEEP_ARCHIVE"
    }
    transition {
      days          = 180
      storage_class = "STANDARD_IA"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "gl_bad_5" {
  bucket = "b5"
  rule {
    id     = "r5"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "ONEZONE_IA"
    }
    transition {
      days          = 90
      storage_class = "STANDARD_IA"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "gl_ok_1" {
  bucket = "ok1"
  rule {
    id     = "ok1"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "GLACIER_IR"
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
    transition {
      days          = 180
      storage_class = "DEEP_ARCHIVE"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "gl_ok_2" {
  bucket = "ok2"
  rule {
    id     = "ok2"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }
    transition {
      days          = 90
      storage_class = "GLACIER"
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "gl_ok_3" {
  bucket = "ok3"
  rule {
    id     = "ok3"
    status = "Enabled"
    transition {
      days          = 30
      storage_class = "GLACIER"
    }
  }
}

# --- 5. aurora_unsupported_instance_class (5 positives + 3 near misses) ---

resource "aws_rds_cluster_instance" "aur_bad_1" { instance_class = "db.t3.small" }
resource "aws_rds_cluster_instance" "aur_bad_2" { instance_class = "db.t3.micro" }
resource "aws_rds_cluster_instance" "aur_bad_3" { instance_class = "db.t2.small" }
resource "aws_rds_cluster_instance" "aur_bad_4" { instance_class = "db.t2.medium" }
module "aur_bad_5" {
  source                  = "terraform-aws-modules/rds-aurora/aws"
  postgres_instance_class = "db.t3.small"
}

resource "aws_rds_cluster_instance" "aur_ok_1" { instance_class = "db.t3.medium" }
resource "aws_rds_cluster_instance" "aur_ok_2" { instance_class = "db.r6g.large" }
resource "aws_rds_cluster_instance" "aur_ok_3" { instance_class = "db.t4g.medium" }

# --- 6. backup_schedule_name_mismatch (5 positives + 3 near misses) ---

resource "aws_backup_plan" "bk_bad_1" {
  name = "p1"
  rule {
    rule_name = "daily-retention"
    schedule  = "cron(0 * * * ? *)"
  }
}
resource "aws_backup_plan" "bk_bad_2" {
  name = "p2"
  rule {
    rule_name = "weekly-backup"
    schedule  = "cron(15 * * * ? *)"
  }
}
resource "aws_backup_plan" "bk_bad_3" {
  name = "p3"
  rule {
    rule_name = "monthly-archive"
    schedule  = "cron(0 * * * ? *)"
  }
}
resource "aws_backup_plan" "bk_bad_4" {
  name = "p4"
  rule {
    rule_name = "nightly-snapshot"
    schedule  = "rate(1 hour)"
  }
}
resource "aws_backup_plan" "bk_bad_5" {
  name = "p5"
  rule {
    rule_name = "daily_db_backup"
    schedule  = "cron(30 * * * ? *)"
  }
}

resource "aws_backup_plan" "bk_ok_1" {
  name = "ok1"
  rule {
    rule_name = "daily-retention"
    schedule  = "cron(0 3 * * ? *)"
  }
}
resource "aws_backup_plan" "bk_ok_2" {
  name = "ok2"
  rule {
    rule_name = "hourly-backup"
    schedule  = "cron(0 * * * ? *)"
  }
}
resource "aws_backup_plan" "bk_ok_3" {
  name = "ok3"
  rule {
    rule_name = "weekly-backup"
    schedule  = "cron(0 2 ? * SUN *)"
  }
}

# --- 1b. duplicate default routes mixing inline and standalone blocks ---

resource "aws_route_table" "rt_inline_6" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}
resource "aws_route" "rt_bad_6" {
  route_table_id         = aws_route_table.rt_inline_6.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.igw.id
}

resource "aws_route_table" "rt_inline_ok" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}
resource "aws_route" "rt_ok_4" {
  route_table_id            = aws_route_table.rt_inline_ok.id
  destination_cidr_block    = "10.99.0.0/16"
  vpc_peering_connection_id = aws_vpc_peering_connection.p.id
}

# --- 3b. overlapping CIDRs on linked aws_vpc resources ---

resource "aws_vpc" "peer_a" { cidr_block = "10.9.0.0/16" }
resource "aws_vpc" "peer_b" { cidr_block = "10.9.0.0/16" }
resource "aws_vpc_peering_connection" "peer_bad_6" {
  vpc_id      = aws_vpc.peer_a.id
  peer_vpc_id = aws_vpc.peer_b.id
}

resource "aws_vpc" "peer_c" { cidr_block = "10.10.0.0/16" }
resource "aws_vpc" "peer_d" { cidr_block = "10.11.0.0/16" }
resource "aws_vpc_peering_connection" "peer_ok_4" {
  vpc_id      = aws_vpc.peer_c.id
  peer_vpc_id = aws_vpc.peer_d.id
}

# --- 7. s3_versioning_not_enabled (experimental: reports, never blocks) ---

resource "aws_s3_bucket" "ver_bad_1" { bucket = "ver-bad-1" }
resource "aws_s3_bucket" "ver_bad_2" { bucket = "ver-bad-2" }

resource "aws_s3_bucket" "ver_ok_1" { bucket = "ver-ok-1" }
resource "aws_s3_bucket_versioning" "ver_ok_1" {
  bucket = aws_s3_bucket.ver_ok_1.id
  versioning_configuration {
    status = "Enabled"
  }
}
resource "aws_s3_bucket" "ver_ok_2" { bucket = "app-logs-archive" }
