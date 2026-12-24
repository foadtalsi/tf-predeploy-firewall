module "unknown_input" {
  source = "./queue"
  name   = "a"
  delays = 5
}

module "missing_input" {
  source = "./queue"
}

module "default_kept" {
  source = "./queue"
  name   = "b"
}

module "repeated" {
  source   = "./queue"
  for_each = toset(["a", "b"])
  name     = each.value
  delay    = 5
}

output "arns" {
  value = [module.default_kept.arn, module.repeated["a"].arn]
}
