# Datadog monitors on CloudTrail logs (forwarded to Datadog) for the
# events an auditor and an incident responder care about most.
# ISO 27001: A.8.16 monitoring activities, A.5.25 assessment of events.

terraform {
  required_providers {
    datadog = {
      source = "DataDog/datadog"
    }
  }
}

locals {
  base_tags = ["team:security", "env:${var.environment}", "managed-by:terraform"]

  monitors = {
    root_login = {
      name     = "[Security] Root account used"
      query    = "logs(\"source:cloudtrail @userIdentity.type:Root -@evt.name:ConsoleLogin\").index(\"*\").rollup(\"count\").last(\"5m\") > 0"
      priority = 1
      iso      = "iso27001:a.8.2"
      runbook  = "drills/README.md"
    }
    console_login_without_mfa = {
      name     = "[Security] Console login without MFA"
      query    = "logs(\"source:cloudtrail @evt.name:ConsoleLogin @additionalEventData.MFAUsed:No @responseElements.ConsoleLogin:Success\").index(\"*\").rollup(\"count\").last(\"5m\") > 0"
      priority = 2
      iso      = "iso27001:a.8.5"
      runbook  = "compliance/iso27001-control-map.md"
    }
    cloudtrail_tampering = {
      name     = "[Security] CloudTrail stopped or deleted"
      query    = "logs(\"source:cloudtrail @evt.name:(StopLogging OR DeleteTrail OR UpdateTrail)\").index(\"*\").rollup(\"count\").last(\"5m\") > 0"
      priority = 1
      iso      = "iso27001:a.8.15"
      runbook  = "compliance/iso27001-control-map.md"
    }
    iam_policy_change = {
      name     = "[Security] IAM policy changed outside CI"
      query    = "logs(\"source:cloudtrail @evt.name:(PutUserPolicy OR AttachUserPolicy OR CreateAccessKey OR PutRolePolicy OR AttachRolePolicy) -@userIdentity.arn:*ci-apply*\").index(\"*\").rollup(\"count\").last(\"15m\") > 0"
      priority = 2
      iso      = "iso27001:a.8.32"
      runbook  = "compliance/iso27001-control-map.md"
    }
    s3_made_public = {
      name     = "[Security] S3 public access block removed"
      query    = "logs(\"source:cloudtrail @evt.name:(DeleteBucketPublicAccessBlock OR PutBucketAcl OR PutBucketPolicy)\").index(\"*\").rollup(\"count\").last(\"5m\") > 0"
      priority = 2
      iso      = "iso27001:a.8.3"
      runbook  = "drills/02-public-s3-bucket/README.md"
    }
    access_key_disabled = {
      name     = "[Security] Leaked access key auto-disabled"
      query    = "logs(\"source:cloudtrail @evt.name:UpdateAccessKey @requestParameters.status:Inactive @userIdentity.arn:*disable-leaked-key*\").index(\"*\").rollup(\"count\").last(\"5m\") > 0"
      priority = 1
      iso      = "iso27001:a.5.26"
      runbook  = "drills/01-leaked-access-key/README.md"
    }
  }
}

resource "datadog_monitor" "security" {
  for_each = local.monitors

  name     = each.value.name
  type     = "log alert"
  query    = each.value.query
  priority = each.value.priority
  message  = <<-EOT
    ${each.value.name} in ${var.environment}.
    Runbook: ${each.value.runbook}
    Open an incident ticket and record evidence (ISO 27001 A.5.28).
    ${var.notify}
  EOT

  monitor_thresholds {
    critical = 0
  }

  notify_no_data      = false
  require_full_window = false
  include_tags        = true
  tags                = concat(local.base_tags, [each.value.iso])
}
