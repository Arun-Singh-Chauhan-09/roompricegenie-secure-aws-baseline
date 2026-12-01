#!/usr/bin/env python3
"""Collect ISO 27001 technical evidence from an AWS account (read-only).

Checks the controls this repository implements and writes a timestamped
report an auditor can read: what was checked, the result, and the raw
evidence behind it.

    python scripts/evidence_collector.py --out evidence/          # writes .md + .json
    python scripts/evidence_collector.py --fail-on-findings       # exit 1 on any FAIL

Needs only read permissions (the CI plan role or SecurityAudit is enough).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PASS, FAIL, ERROR = "PASS", "FAIL", "ERROR"


@dataclass
class Result:
    control: str  # ISO 27001:2022 Annex A reference
    check: str
    status: str
    evidence: dict[str, Any] = field(default_factory=dict)


ClientFactory = Callable[[str], Any]


# --------------------------------------------------------------------------
# Individual checks. Each takes a client factory so tests can pass fakes.
# --------------------------------------------------------------------------
def check_cloudtrail(client: ClientFactory) -> Result:
    ct = client("cloudtrail")
    trails = ct.describe_trails().get("trailList", [])
    good = []
    for t in trails:
        if t.get("IsMultiRegionTrail") and t.get("LogFileValidationEnabled") and t.get("KmsKeyId"):
            status = ct.get_trail_status(Name=t["TrailARN"])
            if status.get("IsLogging"):
                good.append(t["Name"])
    return Result(
        "A.8.15",
        "Multi-region CloudTrail is logging, KMS-encrypted, with log file validation",
        PASS if good else FAIL,
        {"compliant_trails": good, "trails_found": [t.get("Name") for t in trails]},
    )


def check_guardduty(client: ClientFactory) -> Result:
    gd = client("guardduty")
    ids = gd.list_detectors().get("DetectorIds", [])
    enabled = [d for d in ids if gd.get_detector(DetectorId=d).get("Status") == "ENABLED"]
    return Result(
        "A.8.16",
        "GuardDuty threat detection enabled",
        PASS if enabled else FAIL,
        {"enabled_detectors": enabled},
    )


def check_ebs_encryption(client: ClientFactory) -> Result:
    enabled = client("ec2").get_ebs_encryption_by_default().get("EbsEncryptionByDefault", False)
    return Result(
        "A.8.24",
        "EBS encryption by default",
        PASS if enabled else FAIL,
        {"EbsEncryptionByDefault": enabled},
    )


def check_s3_public_access(client: ClientFactory, account_id: str) -> Result:
    cfg = (
        client("s3control")
        .get_public_access_block(AccountId=account_id)
        .get("PublicAccessBlockConfiguration", {})
    )
    flags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
    ok = all(cfg.get(f) for f in flags)
    return Result("A.8.3", "S3 account-level public access block", PASS if ok else FAIL, cfg)


def check_password_policy(client: ClientFactory) -> Result:
    policy = client("iam").get_account_password_policy().get("PasswordPolicy", {})
    ok = (
        policy.get("MinimumPasswordLength", 0) >= 14
        and policy.get("RequireSymbols")
        and policy.get("RequireNumbers")
        and policy.get("RequireUppercaseCharacters")
        and policy.get("RequireLowercaseCharacters")
        and policy.get("PasswordReusePrevention", 0) >= 24
    )
    return Result("A.5.17", "IAM password policy meets baseline", PASS if ok else FAIL, policy)


def check_root_account(client: ClientFactory) -> Result:
    summary = client("iam").get_account_summary().get("SummaryMap", {})
    mfa = summary.get("AccountMFAEnabled", 0) == 1
    no_keys = summary.get("AccountAccessKeysPresent", 0) == 0
    return Result(
        "A.8.2",
        "Root account has MFA and no access keys",
        PASS if (mfa and no_keys) else FAIL,
        {"AccountMFAEnabled": mfa, "AccountAccessKeysPresent": not no_keys},
    )


def check_config_rules(client: ClientFactory) -> list[Result]:
    """One result per AWS Config rule, labelled with its iso27001 tag."""
    cfg = client("config")
    rules = cfg.describe_config_rules().get("ConfigRules", [])
    compliance = {
        c["ConfigRuleName"]: c.get("Compliance", {}).get("ComplianceType", "INSUFFICIENT_DATA")
        for c in cfg.describe_compliance_by_config_rule().get("ComplianceByConfigRules", [])
    }
    results = []
    for rule in rules:
        tags = cfg.list_tags_for_resource(ResourceArn=rule["ConfigRuleArn"]).get("Tags", [])
        iso = next((t["Value"] for t in tags if t["Key"] == "iso27001"), None)
        if not iso:
            continue
        state = compliance.get(rule["ConfigRuleName"], "INSUFFICIENT_DATA")
        status = {"COMPLIANT": PASS, "NON_COMPLIANT": FAIL}.get(state, ERROR)
        results.append(
            Result(iso, f"AWS Config rule {rule['ConfigRuleName']}", status, {"compliance": state})
        )
    return results


# --------------------------------------------------------------------------
def collect(client: ClientFactory, account_id: str) -> list[Result]:
    checks: list[tuple[str, Callable[[], Result | list[Result]]]] = [
        ("cloudtrail", lambda: check_cloudtrail(client)),
        ("guardduty", lambda: check_guardduty(client)),
        ("ebs-encryption", lambda: check_ebs_encryption(client)),
        ("s3-public-access", lambda: check_s3_public_access(client, account_id)),
        ("password-policy", lambda: check_password_policy(client)),
        ("root-account", lambda: check_root_account(client)),
        ("config-rules", lambda: check_config_rules(client)),
    ]
    results: list[Result] = []
    for name, check in checks:
        try:
            out = check()
            results.extend(out if isinstance(out, list) else [out])
        except Exception as exc:  # report, never hide, a failed check
            results.append(Result("n/a", name, ERROR, {"error": str(exc)}))
    return sorted(results, key=lambda r: (r.control, r.check))


def to_markdown(results: list[Result], account_id: str, generated_at: str) -> str:
    total = len(results)
    passed = sum(r.status == PASS for r in results)
    lines = [
        "# ISO 27001 technical evidence report",
        "",
        f"- Account: `{account_id}`",
        f"- Generated (UTC): {generated_at}",
        f"- Result: {passed}/{total} checks passed",
        "",
        "| Annex A | Check | Status |",
        "|---|---|---|",
    ]
    lines += [f"| {r.control} | {r.check} | {r.status} |" for r in results]
    lines += ["", "Raw evidence is in the matching .json file."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default="evidence", help="output directory")
    parser.add_argument("--region", default=None)
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args(argv)

    import boto3

    session = boto3.Session(region_name=args.region)
    account_id = session.client("sts").get_caller_identity()["Account"]
    results = collect(session.client, account_id)

    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"evidence-{stamp}.md").write_text(to_markdown(results, account_id, now.isoformat()))
    (out / f"evidence-{stamp}.json").write_text(
        json.dumps(
            {"account": account_id, "generated_at": now.isoformat(), "results": [asdict(r) for r in results]},
            indent=2,
            default=str,
        )
    )
    failed = [r for r in results if r.status != PASS]
    print(f"{len(results) - len(failed)}/{len(results)} passed -> {out}/evidence-{stamp}.md")
    return 1 if (failed and args.fail_on_findings) else 0


if __name__ == "__main__":
    sys.exit(main())
