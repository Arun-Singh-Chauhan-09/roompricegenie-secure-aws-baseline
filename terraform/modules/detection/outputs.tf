output "guardduty_detector_id" {
  description = "GuardDuty detector ID."
  value       = aws_guardduty_detector.this.id
}

output "config_rule_names" {
  description = "AWS Config rules keyed by short name."
  value       = { for k, r in aws_config_config_rule.managed : k => r.name }
}
