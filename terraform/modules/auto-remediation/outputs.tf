output "function_arn" {
  description = "Leaked-key remediation Lambda."
  value       = aws_lambda_function.this.arn
}
