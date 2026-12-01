# Detection: GuardDuty (threats), Security Hub (posture vs CIS / AWS FSBP),
# AWS Config (continuous control checks with ISO 27001 tags) and automatic
# remediation of public S3 buckets. High-severity findings go to SNS.

# ----------------------------- GuardDuty ----------------------------------
resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:Single-account baseline; org-wide GuardDuty needs AWS Organizations (see README trade-offs)
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "s3" {
  detector_id = aws_guardduty_detector.this.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

# ---------------------------- Security Hub --------------------------------
resource "aws_securityhub_account" "this" {
  enable_default_standards = false
  auto_enable_controls     = true
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:${var.partition}:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:${var.partition}:securityhub:${var.region}::standards/cis-aws-foundations-benchmark/v/3.0.0"
  depends_on    = [aws_securityhub_account.this]
}

# ----------------------------- AWS Config ---------------------------------
data "aws_iam_policy_document" "config_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "config" {
  name               = "${var.name}-aws-config"
  assume_role_policy = data.aws_iam_policy_document.config_assume.json
}

resource "aws_iam_role_policy_attachment" "config" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${var.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "this" {
  name     = "${var.name}-recorder"
  role_arn = aws_iam_role.config.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "this" {
  name           = "${var.name}-channel"
  s3_bucket_name = var.audit_bucket_name
  s3_key_prefix  = "config"

  snapshot_delivery_properties {
    delivery_frequency = "TwentyFour_Hours"
  }

  depends_on = [aws_config_configuration_recorder.this]
}

resource "aws_config_configuration_recorder_status" "this" {
  name       = aws_config_configuration_recorder.this.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

# Each managed rule is tagged with the ISO 27001:2022 Annex A control it
# provides evidence for. scripts/evidence_collector.py groups results by tag.
locals {
  config_rules = {
    "s3-bucket-public-read-prohibited" = {
      identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
      iso        = "A.8.3"
      params     = null
    }
    "s3-bucket-public-write-prohibited" = {
      identifier = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
      iso        = "A.8.3"
      params     = null
    }
    "s3-bucket-ssl-requests-only" = {
      identifier = "S3_BUCKET_SSL_REQUESTS_ONLY"
      iso        = "A.8.24"
      params     = null
    }
    "s3-default-encryption-kms" = {
      identifier = "S3_DEFAULT_ENCRYPTION_KMS"
      iso        = "A.8.24"
      params     = null
    }
    "ec2-ebs-encryption-by-default" = {
      identifier = "EC2_EBS_ENCRYPTION_BY_DEFAULT"
      iso        = "A.8.24"
      params     = null
    }
    "rds-storage-encrypted" = {
      identifier = "RDS_STORAGE_ENCRYPTED"
      iso        = "A.8.24"
      params     = null
    }
    "cloudtrail-enabled" = {
      identifier = "CLOUD_TRAIL_ENABLED"
      iso        = "A.8.15"
      params     = null
    }
    "cloudtrail-log-file-validation" = {
      identifier = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
      iso        = "A.8.15"
      params     = null
    }
    "vpc-flow-logs-enabled" = {
      identifier = "VPC_FLOW_LOGS_ENABLED"
      iso        = "A.8.16"
      params     = null
    }
    "guardduty-enabled" = {
      identifier = "GUARDDUTY_ENABLED_CENTRALIZED"
      iso        = "A.8.16"
      params     = null
    }
    "iam-password-policy" = {
      identifier = "IAM_PASSWORD_POLICY"
      iso        = "A.5.17"
      params = {
        MinimumPasswordLength      = "14"
        RequireUppercaseCharacters = "true"
        RequireLowercaseCharacters = "true"
        RequireNumbers             = "true"
        RequireSymbols             = "true"
        PasswordReusePrevention    = "24"
        MaxPasswordAge             = "90"
      }
    }
    "access-keys-rotated" = {
      identifier = "ACCESS_KEYS_ROTATED"
      iso        = "A.5.17"
      params     = { maxAccessKeyAge = tostring(var.access_key_max_age_days) }
    }
    "iam-user-unused-credentials" = {
      identifier = "IAM_USER_UNUSED_CREDENTIALS_CHECK"
      iso        = "A.5.18"
      params     = { maxCredentialUsageAge = "90" }
    }
    "mfa-enabled-for-console" = {
      identifier = "MFA_ENABLED_FOR_IAM_CONSOLE_ACCESS"
      iso        = "A.8.5"
      params     = null
    }
    "root-account-mfa-enabled" = {
      identifier = "ROOT_ACCOUNT_MFA_ENABLED"
      iso        = "A.8.2"
      params     = null
    }
    "iam-root-access-key-check" = {
      identifier = "IAM_ROOT_ACCESS_KEY_CHECK"
      iso        = "A.8.2"
      params     = null
    }
    "restricted-ssh" = {
      identifier = "INCOMING_SSH_DISABLED"
      iso        = "A.8.20"
      params     = null
    }
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = local.config_rules

  name             = "${var.name}-${each.key}"
  input_parameters = each.value.params == null ? null : jsonencode(each.value.params)

  source {
    owner             = "AWS"
    source_identifier = each.value.identifier
  }

  tags = {
    iso27001 = each.value.iso
  }

  depends_on = [aws_config_configuration_recorder_status.this]
}

# ------------- Auto-remediation: public S3 bucket (drill 02) ---------------
data "aws_iam_policy_document" "remediation_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ssm.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "s3_remediation" {
  name               = "${var.name}-s3-public-remediation"
  assume_role_policy = data.aws_iam_policy_document.remediation_assume.json
}

data "aws_iam_policy_document" "s3_remediation" {
  statement {
    sid       = "BlockPublicAccess"
    actions   = ["s3:PutBucketPublicAccessBlock", "s3:GetBucketPublicAccessBlock"]
    resources = ["arn:${var.partition}:s3:::*"]
  }
}

resource "aws_iam_role_policy" "s3_remediation" {
  name   = "block-public-access"
  role   = aws_iam_role.s3_remediation.id
  policy = data.aws_iam_policy_document.s3_remediation.json
}

resource "aws_config_remediation_configuration" "s3_public_read" {
  config_rule_name           = aws_config_config_rule.managed["s3-bucket-public-read-prohibited"].name
  target_type                = "SSM_DOCUMENT"
  target_id                  = "AWS-DisableS3BucketPublicReadWrite"
  automatic                  = true
  maximum_automatic_attempts = 3
  retry_attempt_seconds      = 60

  parameter {
    name         = "AutomationAssumeRole"
    static_value = aws_iam_role.s3_remediation.arn
  }

  parameter {
    name           = "S3BucketName"
    resource_value = "RESOURCE_ID"
  }
}

# ------------------- Route high-severity findings to SNS -------------------
resource "aws_cloudwatch_event_rule" "guardduty_high" {
  name        = "${var.name}-guardduty-high"
  description = "GuardDuty findings with severity >= 7"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
    }
  })
}

resource "aws_cloudwatch_event_rule" "securityhub_critical" {
  name        = "${var.name}-securityhub-critical"
  description = "New CRITICAL/HIGH Security Hub findings"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = { Label = ["CRITICAL", "HIGH"] }
        Workflow = { Status = ["NEW"] }
      }
    }
  })
}

resource "aws_cloudwatch_event_rule" "config_noncompliant" {
  name        = "${var.name}-config-noncompliant"
  description = "AWS Config rule turned NON_COMPLIANT"
  event_pattern = jsonencode({
    source        = ["aws.config"]
    "detail-type" = ["Config Rules Compliance Change"]
    detail = {
      newEvaluationResult = { complianceType = ["NON_COMPLIANT"] }
    }
  })
}

locals {
  alert_rules = {
    guardduty   = aws_cloudwatch_event_rule.guardduty_high.name
    securityhub = aws_cloudwatch_event_rule.securityhub_critical.name
    config      = aws_cloudwatch_event_rule.config_noncompliant.name
  }
}

resource "aws_cloudwatch_event_target" "alerts" {
  for_each = local.alert_rules
  rule     = each.value
  arn      = var.alert_topic_arn
}
