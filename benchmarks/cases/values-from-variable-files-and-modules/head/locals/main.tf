variable "exposure" {
  default = "public"
}

locals {
  is_public = var.exposure == "public"
  exposed   = local.is_public
}

resource "aws_db_instance" "public_from_local" {
  publicly_accessible = local.exposed
  lifecycle {
    prevent_destroy = true
  }
}
