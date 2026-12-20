# ---------------------------------------------------------------------------
# Networking
# ---------------------------------------------------------------------------

output "vpc_id" {
  description = "ID of the VPC."
  value       = aws_vpc.this.id
}

output "public_subnet_ids" {
  description = "IDs of the public subnets (ALB, NAT gateways)."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "IDs of the private subnets (ECS tasks, RDS)."
  value       = aws_subnet.private[*].id
}

output "nat_gateway_public_ips" {
  description = "Elastic IPs used by the NAT gateways."
  value       = aws_eip.nat[*].public_ip
}

# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

output "api_url" {
  description = "Public HTTPS URL of the API."
  value       = "https://${var.api_domain_name}"
}

output "alb_dns_name" {
  description = "DNS name of the load balancer."
  value       = aws_lb.api.dns_name
}

output "acm_validation_records" {
  description = "DNS records to create manually when route53_zone_id is not set."
  value       = local.acm_validation_records
}

output "ecr_repository_url" {
  description = "ECR repository the API image is pushed to."
  value       = aws_ecr_repository.api.repository_url
}

output "ecs_cluster_name" {
  description = "Name of the ECS cluster."
  value       = aws_ecs_cluster.this.name
}

output "ecs_service_name" {
  description = "Name of the API ECS service."
  value       = aws_ecs_service.api.name
}

output "ecs_task_definition_arn" {
  description = "ARN of the initial API task definition."
  value       = aws_ecs_task_definition.api.arn
}

# ---------------------------------------------------------------------------
# Data stores
# ---------------------------------------------------------------------------

output "db_endpoint" {
  description = "Hostname of the orders PostgreSQL instance."
  value       = aws_db_instance.orders.address
}

output "db_name" {
  description = "Name of the orders database."
  value       = aws_db_instance.orders.db_name
}

output "db_secret_arn" {
  description = "Secrets Manager secret holding the database credentials."
  value       = aws_secretsmanager_secret.db.arn
}

output "photos_bucket_name" {
  description = "S3 bucket holding restaurant photos."
  value       = aws_s3_bucket.photos.bucket
}

output "cloudfront_domain_name" {
  description = "CloudFront domain serving the photos."
  value       = aws_cloudfront_distribution.photos.domain_name
}

# ---------------------------------------------------------------------------
# Order pipeline
# ---------------------------------------------------------------------------

output "order_events_queue_url" {
  description = "URL of the order events queue."
  value       = aws_sqs_queue.order_events.id
}

output "order_events_dlq_url" {
  description = "URL of the order events dead-letter queue."
  value       = aws_sqs_queue.order_events_dlq.id
}

output "order_notifications_topic_arn" {
  description = "SNS topic that receives order notifications."
  value       = aws_sns_topic.order_notifications.arn
}

output "notifier_lambda_name" {
  description = "Name of the order notifier Lambda."
  value       = aws_lambda_function.order_notifier.function_name
}

# ---------------------------------------------------------------------------
# Auth, CI and observability
# ---------------------------------------------------------------------------

output "cognito_user_pool_id" {
  description = "Cognito user pool for customers."
  value       = aws_cognito_user_pool.customers.id
}

output "cognito_client_id" {
  description = "Cognito public client used by the web/mobile app."
  value       = aws_cognito_user_pool_client.web.id
}

output "cognito_hosted_ui_url" {
  description = "Cognito hosted UI base URL."
  value       = "https://${aws_cognito_user_pool_domain.customers.domain}.auth.${var.aws_region}.amazoncognito.com"
}

output "github_actions_role_arn" {
  description = "IAM role assumed by GitHub Actions through OIDC."
  value       = aws_iam_role.github_deploy.arn
}

output "alerts_topic_arn" {
  description = "SNS topic receiving operational alerts."
  value       = aws_sns_topic.alerts.arn
}

output "cloudwatch_dashboard_name" {
  description = "Name of the CloudWatch overview dashboard."
  value       = aws_cloudwatch_dashboard.main.dashboard_name
}
