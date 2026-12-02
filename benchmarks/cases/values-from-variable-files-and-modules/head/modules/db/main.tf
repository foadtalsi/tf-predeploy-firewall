variable "public" {
  type    = bool
  default = false
}

variable "never" {
  type    = bool
  default = false
}

resource "aws_db_instance" "module_database" {
  publicly_accessible = var.public
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_db_instance" "module_never_public" {
  publicly_accessible = var.never
  lifecycle {
    prevent_destroy = true
  }
}
