variable "project_name" {
  description = "Short project name used as a prefix for every resource (2-14 lowercase characters)."
  type        = string
  default     = "fooddelivery"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,13}$", var.project_name))
    error_message = "project_name must be 2-14 lowercase letters, digits or hyphens and start with a letter."
  }
}

variable "environment" {
  description = "Deployment environment, for example prod or staging (2-8 lowercase characters)."
  type        = string
  default     = "prod"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,7}$", var.environment))
    error_message = "environment must be 2-8 lowercase letters, digits or hyphens and start with a letter."
  }
}

variable "aws_region" {
  description = "AWS region to deploy into."
  type        = string
  default     = "eu-west-3"
}

variable "extra_tags" {
  description = "Additional tags applied to every resource."
  type        = map(string)
  default     = {}
}

# ---------------------------------------------------------------------------
# Networking
# ---------------------------------------------------------------------------

variable "vpc_cidr" {
  description = "CIDR block for the VPC. It must be large enough for 16 /20 subnets."
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "az_count" {
  description = "Number of availability zones to spread the stack across."
  type        = number
  default     = 3

  validation {
    condition     = var.az_count >= 2 && var.az_count <= 3
    error_message = "az_count must be between 2 and 3."
  }
}

variable "single_nat_gateway" {
  description = "Use one NAT gateway for all AZs (cheaper, but a single point of failure). Set false for production HA."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------------------
# API, TLS and DNS
# ---------------------------------------------------------------------------

variable "api_domain_name" {
  description = "Public DNS name for the API (the ALB), for example api.example.com."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$", var.api_domain_name)) && length(var.api_domain_name) <= 253
    error_message = "api_domain_name must be a lowercase DNS name such as api.example.com."
  }
}

variable "route53_zone_id" {
  description = "Route 53 hosted zone that owns api_domain_name. Leave empty to create DNS records manually (see DEPLOYMENT.md)."
  type        = string
  default     = ""
}

variable "existing_certificate_arn" {
  description = "Existing ACM certificate ARN for api_domain_name. When empty, a certificate is requested and validated."
  type        = string
  default     = ""
}

variable "enable_deletion_protection" {
  description = "Enable deletion protection on the ALB and the database. Disable it before destroying the stack."
  type        = bool
  default     = true
}

# ---------------------------------------------------------------------------
# ECS API
# ---------------------------------------------------------------------------

variable "container_image" {
  description = "Container image for the API. The default placeholder serves a healthy /health endpoint until your real image is pushed to ECR."
  type        = string
  default     = "hashicorp/http-echo:latest"
}

variable "container_port" {
  description = "Port the API container listens on."
  type        = number
  default     = 8080
}

variable "health_check_path" {
  description = "HTTP path used by the ALB health check."
  type        = string
  default     = "/health"
}

variable "ecs_cpu" {
  description = "Fargate task CPU units (256, 512, 1024, 2048, 4096...)."
  type        = number
  default     = 512
}

variable "ecs_memory" {
  description = "Fargate task memory in MiB."
  type        = number
  default     = 1024
}

variable "ecs_desired_count" {
  description = "Initial number of API tasks. Autoscaling manages it afterwards."
  type        = number
  default     = 2
}

variable "ecs_min_count" {
  description = "Minimum number of API tasks for autoscaling."
  type        = number
  default     = 2
}

variable "ecs_max_count" {
  description = "Maximum number of API tasks for autoscaling."
  type        = number
  default     = 10
}

# ---------------------------------------------------------------------------
# RDS PostgreSQL
# ---------------------------------------------------------------------------

variable "db_instance_class" {
  description = "RDS instance class for the orders database."
  type        = string
  default     = "db.t4g.small"
}

variable "db_engine_version" {
  description = "PostgreSQL engine version (major version such as 16, or a full version such as 16.4)."
  type        = string
  default     = "16"

  validation {
    condition     = can(regex("^[0-9]+(\\.[0-9]+)?$", var.db_engine_version))
    error_message = "db_engine_version must look like 16 or 16.4."
  }
}

variable "db_allocated_storage" {
  description = "Initial database storage in GiB."
  type        = number
  default     = 50
}

variable "db_max_allocated_storage" {
  description = "Maximum database storage in GiB for storage autoscaling (0 disables it)."
  type        = number
  default     = 200
}

variable "db_username" {
  description = "Master username for the orders database."
  type        = string
  default     = "orders_admin"
}

variable "db_name" {
  description = "Name of the initial PostgreSQL database."
  type        = string
  default     = "orders"
}

variable "db_multi_az" {
  description = "Run the database in Multi-AZ mode (strongly recommended for production)."
  type        = bool
  default     = true
}

variable "db_backup_retention_period" {
  description = "Automated backup retention in days (0-35)."
  type        = number
  default     = 7

  validation {
    condition     = var.db_backup_retention_period >= 0 && var.db_backup_retention_period <= 35
    error_message = "db_backup_retention_period must be between 0 and 35 days."
  }
}

# ---------------------------------------------------------------------------
# Media, Cognito and observability
# ---------------------------------------------------------------------------

variable "photos_cors_allowed_origins" {
  description = "Origins allowed to upload restaurant photos directly to S3 with presigned URLs."
  type        = list(string)
  default     = ["*"]
}

variable "cloudfront_price_class" {
  description = "CloudFront price class for the photo CDN."
  type        = string
  default     = "PriceClass_100"

  validation {
    condition     = contains(["PriceClass_100", "PriceClass_200", "PriceClass_All"], var.cloudfront_price_class)
    error_message = "cloudfront_price_class must be PriceClass_100, PriceClass_200 or PriceClass_All."
  }
}

variable "cognito_callback_urls" {
  description = "Allowed callback URLs for the Cognito hosted UI / web client."
  type        = list(string)
  default     = ["http://localhost:3000/auth/callback"]
}

variable "cognito_logout_urls" {
  description = "Allowed logout URLs for the Cognito hosted UI / web client."
  type        = list(string)
  default     = ["http://localhost:3000"]
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention for the API, Lambda and VPC flow logs."
  type        = number
  default     = 30
}

variable "alert_emails" {
  description = "Email addresses subscribed to the operational alerts topic. AWS sends a confirmation email to each one."
  type        = list(string)
  default     = []
}

# ---------------------------------------------------------------------------
# GitHub Actions deploys
# ---------------------------------------------------------------------------

variable "github_org" {
  description = "GitHub organisation or user that owns the application repository."
  type        = string
}

variable "github_repo" {
  description = "GitHub repository allowed to deploy (without the organisation prefix)."
  type        = string
}

variable "github_branch" {
  description = "Branch allowed to assume the deploy role."
  type        = string
  default     = "main"
}

variable "create_github_oidc_provider" {
  description = "Create the GitHub Actions OIDC provider. Set false when the account already has one."
  type        = bool
  default     = true
}

variable "existing_github_oidc_provider_arn" {
  description = "ARN of an existing GitHub Actions OIDC provider, used when create_github_oidc_provider is false."
  type        = string
  default     = ""
}
