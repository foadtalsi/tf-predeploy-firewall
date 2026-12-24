module "database_not_saved" {
  source         = "terraform-aws-modules/rds/aws"
  version        = "6.10.0"
  identifier     = "orders"
  engine         = "postgres"
  engine_version = "16"
  instance_class = "db.t4g.medium"
}

module "database_saved" {
  source                  = "terraform-aws-modules/rds/aws"
  version                 = "6.10.0"
  identifier              = "invoices"
  engine                  = "postgres"
  engine_version          = "16"
  instance_class          = "db.t4g.medium"
  backup_retention_period = 14
}

module "bucket_not_logged" {
  source     = "terraform-aws-modules/s3-bucket/aws"
  version    = "4.2.2"
  bucket     = "acme-orders"
  versioning = { enabled = true }
}

module "bucket_logged" {
  source     = "terraform-aws-modules/s3-bucket/aws"
  version    = "4.2.2"
  bucket     = "acme-invoices"
  versioning = { enabled = true }
  logging    = { target_bucket = "acme-logs" }
}

resource "google_container_cluster" "rapid" {
  name     = "rapid"
  location = "europe-west1"
  release_channel {
    channel = "RAPID"
  }
}

resource "google_container_cluster" "regular" {
  name     = "regular"
  location = "europe-west1"
  release_channel {
    channel = "REGULAR"
  }
}
