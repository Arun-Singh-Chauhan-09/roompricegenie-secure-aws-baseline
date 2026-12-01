output "ci_plan_role_arn" {
  description = "Read-only CI role ARN."
  value       = aws_iam_role.ci_plan.arn
}

output "github_oidc_provider_arn" {
  description = "GitHub OIDC provider ARN."
  value       = aws_iam_openid_connect_provider.github.arn
}
