locals {
  name_prefix = "${var.project_name}-${var.environment}"

  azs = slice(data.aws_availability_zones.available.names, 0, var.az_count)

  nat_gateway_count = var.single_nat_gateway ? 1 : length(local.azs)

  common_tags = merge(
    {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
    },
    var.extra_tags,
  )

  # Used by the ECS task definition until the real API image is deployed.
  placeholder_image = "hashicorp/http-echo:latest"

  # Cognito domain prefixes are global, so add a random suffix.
  cognito_domain_prefix = "${var.project_name}-${var.environment}-${random_id.suffix.hex}"

  github_oidc_provider_arn = var.create_github_oidc_provider ? try(aws_iam_openid_connect_provider.github[0].arn, "") : var.existing_github_oidc_provider_arn
}
