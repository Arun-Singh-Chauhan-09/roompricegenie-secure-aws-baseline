data "aws_caller_identity" "current" {}
data "aws_region" "current" {}
data "aws_partition" "current" {}

locals {
  name       = "${var.project}-${var.environment}"
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.name
  partition  = data.aws_partition.current.partition
}

# ---------------------------------------------------------------------------
# Shared KMS key for security tooling (alert topic, Lambda logs, DLQ).
# ISO 27001 A.8.24 use of cryptography — customer-managed key, yearly rotation.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "security_kms" {
  # KMS key policies: Resource "*" means "this key" (the policy is attached to it).
  #checkov:skip=CKV_AWS_109:KMS key policy, resource is the key itself
  #checkov:skip=CKV_AWS_111:KMS key policy, resource is the key itself
  #checkov:skip=CKV_AWS_356:KMS key policy, resource is the key itself
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "CloudWatchLogs"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${local.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${local.region}:${local.account_id}:log-group:*"]
    }
  }

  statement {
    sid       = "EventBridgePublishToEncryptedTopic"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_kms_key" "security" {
  description             = "${local.name} security tooling key"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.security_kms.json
}

resource "aws_kms_alias" "security" {
  name          = "alias/${local.name}-security"
  target_key_id = aws_kms_key.security.key_id
}

# ---------------------------------------------------------------------------
# Security alert topic — every detection and auto-remediation reports here.
# ---------------------------------------------------------------------------
resource "aws_sns_topic" "security_alerts" {
  name              = "${local.name}-security-alerts"
  kms_master_key_id = aws_kms_key.security.arn
}

data "aws_iam_policy_document" "security_alerts_topic" {
  statement {
    sid       = "AllowEventBridgePublish"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn    = aws_sns_topic.security_alerts.arn
  policy = data.aws_iam_policy_document.security_alerts_topic.json
}

resource "aws_sns_topic_subscription" "security_email" {
  count     = var.security_alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.security_alert_email
}

# ---------------------------------------------------------------------------
# Modules
# ---------------------------------------------------------------------------
module "audit_logging" {
  source             = "./modules/audit-logging"
  name               = local.name
  account_id         = local.account_id
  region             = local.region
  partition          = local.partition
  log_retention_days = var.log_retention_days
}

module "iam_baseline" {
  source            = "./modules/iam-baseline"
  name              = local.name
  partition         = local.partition
  github_repository = var.github_repository
}

module "detection" {
  source                  = "./modules/detection"
  name                    = local.name
  region                  = local.region
  partition               = local.partition
  audit_bucket_name       = module.audit_logging.bucket_name
  access_key_max_age_days = var.access_key_max_age_days
  alert_topic_arn         = aws_sns_topic.security_alerts.arn
}

module "auto_remediation" {
  source          = "./modules/auto-remediation"
  name            = local.name
  account_id      = local.account_id
  region          = local.region
  partition       = local.partition
  kms_key_arn     = aws_kms_key.security.arn
  alert_topic_arn = aws_sns_topic.security_alerts.arn
  lambda_src_dir  = "${path.root}/../lambda/disable_access_key"
}

module "cloudflare_edge" {
  count        = var.enable_cloudflare ? 1 : 0
  source       = "./modules/cloudflare-edge"
  zone_id      = var.cloudflare_zone_id
  api_hostname = var.api_hostname
  api_origin   = var.api_origin
}

module "datadog_monitors" {
  count       = var.enable_datadog ? 1 : 0
  source      = "./modules/datadog-monitors"
  environment = var.environment
  notify      = var.datadog_notify
}
