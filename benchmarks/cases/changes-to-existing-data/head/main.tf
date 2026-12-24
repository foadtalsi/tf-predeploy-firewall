module "renamed_since" {
  source = "./modules/table"
}

module "moved_since" {
  source = "./modules/table"
}

moved {
  from = module.moved
  to   = module.moved_since
}

removed {
  from = module.forgotten
  lifecycle {
    destroy = false
  }
}

module "fewer" {
  source = "./modules/table"
  count  = 1
}

module "kept" {
  source = "./modules/table"
}

module "replaced" {
  source = "./modules/logs"
}

