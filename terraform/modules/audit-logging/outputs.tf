output "bucket_name" {
  description = "Audit log bucket."
  value       = aws_s3_bucket.audit.id
}

output "trail_arn" {
  description = "CloudTrail ARN."
  value       = aws_cloudtrail.this.arn
}

output "kms_key_arn" {
  description = "Audit KMS key ARN."
  value       = aws_kms_key.audit.arn
}
