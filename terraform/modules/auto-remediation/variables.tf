variable "name" {
  description = "Name prefix."
  type        = string
}

variable "account_id" {
  description = "AWS account ID."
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

variable "kms_key_arn" {
  description = "KMS key for logs, env vars and DLQ."
  type        = string
}

variable "alert_topic_arn" {
  description = "SNS topic for security alerts."
  type        = string
}

variable "lambda_src_dir" {
  description = "Directory with the Lambda handler source."
  type        = string
}
