# Drill 01: a leaked IAM access key is disabled automatically.
# Triggers:
#   - AWS Health AWS_RISK_CREDENTIALS_EXPOSED (AWS found the key in a public repo)
#   - GuardDuty findings showing an IAM user's credentials used from an
#     unusual place (credential exfiltration / anomalous behaviour)
# ISO 27001: A.5.26 response to information security incidents, A.5.17.

locals {
  function_name = "${var.name}-disable-leaked-key"
}

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = var.lambda_src_dir
  output_path = "${path.module}/.build/disable_access_key.zip"
  excludes    = ["__pycache__", "tests"]
}

# ------------------------------ IAM ---------------------------------------
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "${local.function_name}-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

data "aws_iam_policy_document" "lambda" {
  statement {
    sid = "DisableUserKeys"
    actions = [
      "iam:UpdateAccessKey",
      "iam:ListAccessKeys",
      "iam:GetAccessKeyLastUsed",
      "iam:TagUser",
    ]
    resources = ["arn:${var.partition}:iam::${var.account_id}:user/*"]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [var.alert_topic_arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.lambda.arn}:*"]
  }

  statement {
    sid       = "DeadLetter"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.dlq.arn]
  }

  statement {
    sid       = "UseSecurityKey"
    actions   = ["kms:GenerateDataKey", "kms:Decrypt"]
    resources = [var.kms_key_arn]
  }

  statement {
    sid       = "Tracing"
    actions   = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  name   = "disable-leaked-key"
  role   = aws_iam_role.lambda.id
  policy = data.aws_iam_policy_document.lambda.json
}

# ------------------------------ Lambda ------------------------------------
resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = 400
  kms_key_id        = var.kms_key_arn
}

resource "aws_sqs_queue" "dlq" {
  name                      = "${local.function_name}-dlq"
  kms_master_key_id         = var.kms_key_arn
  message_retention_seconds = 1209600
}

resource "aws_lambda_function" "this" {
  function_name                  = local.function_name
  description                    = "Disables an IAM access key reported as leaked or misused"
  role                           = aws_iam_role.lambda.arn
  runtime                        = "python3.12"
  handler                        = "handler.lambda_handler"
  filename                       = data.archive_file.lambda.output_path
  source_code_hash               = data.archive_file.lambda.output_base64sha256
  timeout                        = 30
  memory_size                    = 128
  reserved_concurrent_executions = 5
  kms_key_arn                    = var.kms_key_arn

  environment {
    variables = {
      ALERT_TOPIC_ARN = var.alert_topic_arn
      DRY_RUN         = "false"
    }
  }

  dead_letter_config {
    target_arn = aws_sqs_queue.dlq.arn
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]
}

# ---------------------------- EventBridge ---------------------------------
resource "aws_cloudwatch_event_rule" "leaked_key" {
  name        = "${local.function_name}-trigger"
  description = "Leaked or misused IAM user access key"
  event_pattern = jsonencode({
    "$or" = [
      {
        source        = ["aws.health"]
        "detail-type" = ["AWS Health Event"]
        detail        = { eventTypeCode = ["AWS_RISK_CREDENTIALS_EXPOSED"] }
      },
      {
        source        = ["aws.guardduty"]
        "detail-type" = ["GuardDuty Finding"]
        detail = {
          type = [
            { prefix = "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration" },
            { prefix = "UnauthorizedAccess:IAMUser/MaliciousIPCaller" },
            { prefix = "CredentialAccess:IAMUser/AnomalousBehavior" },
          ]
          resource = { resourceType = ["AccessKey"] }
        }
      }
    ]
  })
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.leaked_key.name
  arn  = aws_lambda_function.this.arn

  retry_policy {
    maximum_retry_attempts       = 3
    maximum_event_age_in_seconds = 3600
  }
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.this.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.leaked_key.arn
}
