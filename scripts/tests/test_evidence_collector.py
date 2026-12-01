import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import evidence_collector as ec  # noqa: E402


class Fake:
    """Returns canned responses per method name."""

    def __init__(self, **responses):
        self._r = responses

    def __getattr__(self, name):
        value = self._r[name]
        return value if callable(value) else (lambda **_: value)


def factory(compliant=True):
    clients = {
        "cloudtrail": Fake(
            describe_trails={
                "trailList": [
                    {
                        "Name": "org-trail",
                        "TrailARN": "arn:trail",
                        "IsMultiRegionTrail": True,
                        "LogFileValidationEnabled": compliant,
                        "KmsKeyId": "arn:kms",
                    }
                ]
            },
            get_trail_status={"IsLogging": True},
        ),
        "guardduty": Fake(list_detectors={"DetectorIds": ["d1"]}, get_detector={"Status": "ENABLED"}),
        "ec2": Fake(get_ebs_encryption_by_default={"EbsEncryptionByDefault": compliant}),
        "s3control": Fake(
            get_public_access_block={
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": compliant,
                }
            }
        ),
        "iam": Fake(
            get_account_password_policy={
                "PasswordPolicy": {
                    "MinimumPasswordLength": 14,
                    "RequireSymbols": True,
                    "RequireNumbers": True,
                    "RequireUppercaseCharacters": True,
                    "RequireLowercaseCharacters": True,
                    "PasswordReusePrevention": 24,
                }
            },
            get_account_summary={"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        ),
        "config": Fake(
            describe_config_rules={
                "ConfigRules": [
                    {"ConfigRuleName": "rpg-cloudtrail-enabled", "ConfigRuleArn": "arn:r1"},
                    {"ConfigRuleName": "untagged-rule", "ConfigRuleArn": "arn:r2"},
                ]
            },
            describe_compliance_by_config_rule={
                "ComplianceByConfigRules": [
                    {
                        "ConfigRuleName": "rpg-cloudtrail-enabled",
                        "Compliance": {"ComplianceType": "COMPLIANT" if compliant else "NON_COMPLIANT"},
                    },
                ]
            },
            list_tags_for_resource=lambda ResourceArn: {
                "Tags": [{"Key": "iso27001", "Value": "A.8.15"}] if ResourceArn == "arn:r1" else []
            },
        ),
    }
    return clients.__getitem__


def test_compliant_account_passes_everything():
    results = ec.collect(factory(compliant=True), "123456789012")
    assert results and all(r.status == ec.PASS for r in results)


def test_noncompliant_account_is_reported():
    results = ec.collect(factory(compliant=False), "123456789012")
    failed = {r.control for r in results if r.status == ec.FAIL}
    assert {"A.8.15", "A.8.24", "A.8.3"} <= failed


def test_only_iso_tagged_config_rules_are_reported():
    results = ec.check_config_rules(factory())
    assert [r.check for r in results] == ["AWS Config rule rpg-cloudtrail-enabled"]


def test_a_broken_check_becomes_error_not_crash():
    def broken(name):
        if name == "guardduty":
            raise RuntimeError("AccessDenied")
        return factory()(name)

    results = ec.collect(broken, "123456789012")
    errors = [r for r in results if r.status == ec.ERROR]
    assert errors[0].check == "guardduty"
    assert "AccessDenied" in errors[0].evidence["error"]


def test_markdown_report_has_summary_line():
    results = ec.collect(factory(), "123456789012")
    md = ec.to_markdown(results, "123456789012", "2026-12-01T00:00:00+00:00")
    assert f"{len(results)}/{len(results)} checks passed" in md
