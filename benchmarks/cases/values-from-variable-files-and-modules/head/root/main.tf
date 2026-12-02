variable "public" {
  type = bool
}

variable "skip" {
  type = bool
}

variable "keep_snapshot" {
  type = bool
}

variable "named_only" {
  type = bool
}

resource "aws_db_instance" "public_from_tfvars" {
  publicly_accessible = var.public
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_db_instance" "snapshot_from_auto_tfvars" {
  skip_final_snapshot = var.skip
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_db_instance" "overridden_by_a_later_file" {
  skip_final_snapshot = var.keep_snapshot
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_db_instance" "only_in_a_named_file" {
  publicly_accessible = var.named_only
  lifecycle {
    prevent_destroy = true
  }
}
