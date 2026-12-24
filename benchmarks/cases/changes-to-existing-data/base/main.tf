module "removed" {
  source = "./modules/table"
}

module "renamed" {
  source = "./modules/table"
}

module "moved" {
  source = "./modules/table"
}

module "forgotten" {
  source = "./modules/table"
}

module "fewer" {
  source = "./modules/table"
  count  = 2
}

module "kept" {
  source = "./modules/table"
}

module "stateless_removed" {
  source = "./modules/logs"
}

module "database" {
  source  = "terraform-aws-modules/rds/aws"
  version = "6.10.0"
}

module "queue" {
  source  = "terraform-aws-modules/sqs/aws"
  version = "4.2.0"
}

module "replaced" {
  source = "./modules/table"
}

