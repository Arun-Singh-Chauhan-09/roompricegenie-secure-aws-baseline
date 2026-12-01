output "audit_bucket_name" {
  description = "S3 bucket holding CloudTrail and AWS Config history (encrypted, object-locked)."
  value       = module.audit_logging.bucket_name
}

output "cloudtrail_arn" {
  description = "Multi-region CloudTrail trail."
  value       = module.audit_logging.trail_arn
}

output "security_alert_topic_arn" {
  description = "SNS topic for security alerts."
  value       = aws_sns_topic.security_alerts.arn
}

output "ci_plan_role_arn" {
  description = "Role GitHub Actions assumes via OIDC to run terraform plan (read-only)."
  value       = module.iam_baseline.ci_plan_role_arn
}

output "guardduty_detector_id" {
  description = "GuardDuty detector."
  value       = module.detection.guardduty_detector_id
}
