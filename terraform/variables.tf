variable "project" {
  description = "Short project name used in resource names."
  type        = string
  default     = "rpg-sec"

  validation {
    condition     = can(regex("^[a-z0-9-]{3,20}$", var.project))
    error_message = "project must be 3-20 chars: lowercase letters, digits, hyphens."
  }
}

variable "environment" {
  description = "Environment name."
  type        = string
  default     = "staging"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be dev, staging or prod."
  }
}

variable "aws_region" {
  description = "Primary AWS region (EU for data residency)."
  type        = string
  default     = "eu-central-1"

  validation {
    condition     = startswith(var.aws_region, "eu-")
    error_message = "Only EU regions are allowed (data residency)."
  }
}

variable "security_alert_email" {
  description = "Email subscribed to the security alerts SNS topic. Empty = no subscription."
  type        = string
  default     = ""
}

variable "github_repository" {
  description = "owner/repo allowed to assume the CI role via OIDC."
  type        = string
  default     = "Arun-Singh-Chauhan-09/roompricegenie-secure-aws-baseline"
}

variable "log_retention_days" {
  description = "Retention for audit logs in S3 (days). ISO 27001 A.8.15 — keep at least 1 year."
  type        = number
  default     = 400

  validation {
    condition     = var.log_retention_days >= 365
    error_message = "Audit logs must be kept for at least 365 days."
  }
}

variable "access_key_max_age_days" {
  description = "Maximum age of IAM access keys before AWS Config flags them."
  type        = number
  default     = 90
}

variable "enable_cloudflare" {
  description = "Create Cloudflare DNS, TLS and WAF resources."
  type        = bool
  default     = true
}

variable "cloudflare_zone_id" {
  description = "Cloudflare zone ID for the API hostname."
  type        = string
  default     = "00000000000000000000000000000000"
}

variable "api_hostname" {
  description = "Public hostname of the pricing API (record name inside the zone)."
  type        = string
  default     = "api"
}

variable "api_origin" {
  description = "Origin the Cloudflare record points to (e.g. the ALB DNS name)."
  type        = string
  default     = "origin.example.com"
}

variable "enable_datadog" {
  description = "Create Datadog security monitors."
  type        = bool
  default     = true
}

variable "datadog_api_url" {
  description = "Datadog site API URL (EU site by default)."
  type        = string
  default     = "https://api.datadoghq.eu/"
}

variable "datadog_notify" {
  description = "Datadog notification handle, e.g. @slack-security or @pagerduty-sec."
  type        = string
  default     = "@slack-security-alerts"
}
