terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 3.0"
    }
  }
}

resource "aws_s3_bucket" "kept" {
  bucket = "acme-kept"
  versioning {
    enabled = true
  }
}

resource "aws_s3_bucket" "overwritten" {
  bucket = "acme-overwritten"
  versioning {
    enabled = false
  }
}
