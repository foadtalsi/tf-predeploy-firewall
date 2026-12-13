# one_on_for_each_map_without_distinct

resource "aws_ecr_repository" "one_bad_1" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_bad_1_registry" {
  value = one(values({ for key, repository in aws_ecr_repository.one_bad_1 : key => repository.registry_id }))
}

resource "aws_ecr_repository" "one_bad_2" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_bad_2_registry" {
  value = one(values({ for key, repository in aws_ecr_repository.one_bad_2 : key => repository.registry_id }))
}

resource "aws_ecr_repository" "one_bad_3" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_bad_3_registry" {
  value = one(values({ for key, repository in aws_ecr_repository.one_bad_3 : key => repository.registry_id }))
}

resource "aws_ecr_repository" "one_bad_4" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_bad_4_registry" {
  value = one(values({ for key, repository in aws_ecr_repository.one_bad_4 : key => repository.registry_id }))
}

resource "aws_ecr_repository" "one_bad_5" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_bad_5_registry" {
  value = one(values({ for key, repository in aws_ecr_repository.one_bad_5 : key => repository.registry_id }))
}

resource "aws_ecr_repository" "one_ok_1" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_ok_1_registry" {
  value = one(distinct(values({ for key, repository in aws_ecr_repository.one_ok_1 : key => repository.registry_id })))
}

resource "aws_ecr_repository" "one_ok_2" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_ok_2_registry" {
  value = values({ for key, repository in aws_ecr_repository.one_ok_2 : key => repository.registry_id })
}

resource "aws_ecr_repository" "one_ok_3" {
  for_each = toset(["api", "worker"])
  name     = each.key
}

output "one_ok_3_registry" {
  value = one(distinct([for repository in aws_ecr_repository.one_ok_3 : repository.registry_id]))
}
