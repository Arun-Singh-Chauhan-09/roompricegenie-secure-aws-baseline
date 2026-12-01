"""Disable an IAM access key reported as leaked or misused.

Triggered by EventBridge for:
  * AWS Health ``AWS_RISK_CREDENTIALS_EXPOSED`` (AWS found the key in public code)
  * GuardDuty findings on an IAM user access key

The key is set to *Inactive* (not deleted) so the incident can be investigated
and the change reverted if it was a false positive. Every action is reported
to the security SNS topic and tagged on the user as evidence.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)

ACCESS_KEY_RE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{16}$")


@dataclass(frozen=True)
class LeakedKey:
    access_key_id: str
    user_name: str | None
    source: str
    reference: str


def parse_event(event: dict[str, Any]) -> list[LeakedKey]:
    """Extract the affected access key(s) from a Health or GuardDuty event."""
    source = event.get("source", "")
    detail = event.get("detail") or {}

    if source == "aws.health":
        keys = []
        for entity in detail.get("affectedEntities", []):
            key_id = entity.get("entityValue", "")
            if ACCESS_KEY_RE.match(key_id):
                keys.append(LeakedKey(key_id, None, "aws.health", detail.get("eventArn", "unknown")))
        return keys

    if source == "aws.guardduty":
        details = (detail.get("resource") or {}).get("accessKeyDetails") or {}
        key_id = details.get("accessKeyId", "")
        user = details.get("userName")
        # Only long-term IAM user keys (AKIA...) can be disabled this way.
        if key_id.startswith("AKIA") and ACCESS_KEY_RE.match(key_id):
            return [LeakedKey(key_id, user, "aws.guardduty", detail.get("id", "unknown"))]
        return []

    return []


def resolve_user(iam: Any, key: LeakedKey) -> str | None:
    if key.user_name:
        return key.user_name
    resp = iam.get_access_key_last_used(AccessKeyId=key.access_key_id)
    return resp.get("UserName")


def disable_key(iam: Any, user_name: str, key: LeakedKey, dry_run: bool) -> str:
    """Set the key Inactive. Returns the action taken."""
    if dry_run:
        return "dry-run"
    iam.update_access_key(UserName=user_name, AccessKeyId=key.access_key_id, Status="Inactive")
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%MZ")
    iam.tag_user(
        UserName=user_name,
        Tags=[
            {"Key": "security-incident", "Value": f"{key.source} {now}"[:256]},
            {"Key": "disabled-access-key", "Value": key.access_key_id},
        ],
    )
    return "disabled"


def process(event: dict[str, Any], iam: Any, sns: Any, topic_arn: str, dry_run: bool) -> list[dict]:
    results = []
    for key in parse_event(event):
        masked = key.access_key_id[:4] + "..." + key.access_key_id[-4:]
        user = resolve_user(iam, key)
        if not user:
            action = "user-not-found"
        else:
            action = disable_key(iam, user, key, dry_run)
        result = {
            "accessKey": masked,
            "user": user,
            "action": action,
            "source": key.source,
            "reference": key.reference,
        }
        LOG.info(json.dumps(result))
        if topic_arn:
            sns.publish(
                TopicArn=topic_arn,
                Subject=f"[SECURITY] Access key {masked} {action}",
                Message=json.dumps(result, indent=2),
            )
        results.append(result)
    if not results:
        LOG.info("No IAM user access key in event; nothing to do")
    return results


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    import boto3  # imported lazily so unit tests do not need boto3

    results = process(
        event,
        iam=boto3.client("iam"),
        sns=boto3.client("sns"),
        topic_arn=os.environ.get("ALERT_TOPIC_ARN", ""),
        dry_run=os.environ.get("DRY_RUN", "false").lower() == "true",
    )
    return {"results": results}
