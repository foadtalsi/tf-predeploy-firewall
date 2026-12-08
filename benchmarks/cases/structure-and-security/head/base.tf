# Sibling file holding the first declarations for duplicate_block_declaration.
terraform {
  backend "s3" {
    bucket = "tfstate"
    key    = "app/terraform.tfstate"
    region = "eu-west-3"
  }
}

variable "dup_var_1" { type = string }
variable "dup_var_2" { type = string }
variable "dup_var_3" { type = string }
variable "dup_var_4" { type = string }

variable "unique_var_1" { type = string }
variable "unique_var_2" { type = string }
variable "unique_var_3" { type = string }
