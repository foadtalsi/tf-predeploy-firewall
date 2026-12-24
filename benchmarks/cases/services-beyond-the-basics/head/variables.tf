variable "application_role_arn" {
  type = string
}

variable "cache_password" {
  type = string
}

variable "cdn_endpoint_id" {
  type = string
}

variable "certificate_arn" {
  type = string
}

variable "client_application_id" {
  type = string
}

variable "cluster_application_id" {
  type = string
}

variable "mfa" {
  type = string
}

variable "start_role_arn" {
  type = string
}

variable "subnet_ids" {
  type = list(string)
}

variable "target_group_arn" {
  type = string
}

variable "tenant_id" {
  type = string
}

variable "topic_arn" {
  type = string
}

variable "workspace_id" {
  type = string
}
