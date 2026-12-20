# Remote state is strongly recommended before the first real deployment.
# Create the bucket (and optionally the lock table) once, then uncomment this
# block and run `terraform init -migrate-state`.
#
# terraform {
#   backend "s3" {
#     bucket       = "my-company-terraform-state"
#     key          = "fooddelivery/prod/terraform.tfstate"
#     region       = "eu-west-3"
#     encrypt      = true
#     use_lockfile = true # Terraform >= 1.10, S3 native locking
#     # dynamodb_table = "terraform-locks" # only needed with Terraform < 1.10
#   }
# }
