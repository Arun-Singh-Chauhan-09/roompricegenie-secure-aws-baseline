variable "name" {
  description = "Name prefix."
  type        = string
}

variable "region" {
  description = "AWS region."
  type        = string
}

variable "partition" {
  description = "AWS partition."
  type        = string
}

variable "audit_bucket_name" {
  description = "Bucket where AWS Config delivers configuration history."
  type        = string
}

variable "access_key_max_age_days" {
  description = "Max IAM access key age for the ACCESS_KEYS_ROTATED rule."
  type        = number
}

variable "alert_topic_arn" {
  description = "SNS topic for security alerts."
  type        = string
}
