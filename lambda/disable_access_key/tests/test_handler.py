import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import handler  # noqa: E402

# Fake keys, built at runtime so secret scanners do not flag test fixtures.
KEY = "AKIA" + "0" * 16
STS_KEY = "ASIA" + "0" * 16


class FakeIAM:
    def __init__(self, owner="svc-pricing-sync"):
        self.owner = owner
        self.updated = []
        self.tagged = []

    def get_access_key_last_used(self, AccessKeyId):
        return {"UserName": self.owner} if self.owner else {}

    def update_access_key(self, **kwargs):
        self.updated.append(kwargs)

    def tag_user(self, **kwargs):
        self.tagged.append(kwargs)


class FakeSNS:
    def __init__(self):
        self.messages = []

    def publish(self, **kwargs):
        self.messages.append(kwargs)


def health_event(key=KEY):
    return {
        "source": "aws.health",
        "detail-type": "AWS Health Event",
        "detail": {
            "eventTypeCode": "AWS_RISK_CREDENTIALS_EXPOSED",
            "eventArn": "arn:aws:health:global::event/RISK/AWS_RISK_CREDENTIALS_EXPOSED/x",
            "affectedEntities": [{"entityValue": key}],
        },
    }


def guardduty_event(key=KEY, user="ci-legacy"):
    return {
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "detail": {
            "id": "finding-123",
            "type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller",
            "resource": {
                "resourceType": "AccessKey",
                "accessKeyDetails": {"accessKeyId": key, "userName": user},
            },
        },
    }


def test_health_event_disables_key_and_notifies():
    iam, sns = FakeIAM(), FakeSNS()
    results = handler.process(health_event(), iam, sns, "arn:topic", dry_run=False)

    assert results[0]["action"] == "disabled"
    assert iam.updated == [{"UserName": "svc-pricing-sync", "AccessKeyId": KEY, "Status": "Inactive"}]
    assert len(sns.messages) == 1


def test_guardduty_event_uses_user_from_finding():
    iam, sns = FakeIAM(owner=None), FakeSNS()
    results = handler.process(guardduty_event(), iam, sns, "arn:topic", dry_run=False)

    assert results[0]["user"] == "ci-legacy"
    assert iam.updated[0]["UserName"] == "ci-legacy"


def test_key_is_masked_in_notifications():
    iam, sns = FakeIAM(), FakeSNS()
    handler.process(health_event(), iam, sns, "arn:topic", dry_run=False)

    assert KEY not in sns.messages[0]["Message"]
    assert KEY not in sns.messages[0]["Subject"]


def test_dry_run_changes_nothing():
    iam, sns = FakeIAM(), FakeSNS()
    results = handler.process(health_event(), iam, sns, "arn:topic", dry_run=True)

    assert results[0]["action"] == "dry-run"
    assert iam.updated == []


def test_temporary_credentials_are_ignored():
    # ASIA... keys are STS session credentials; they cannot be disabled via IAM.
    iam, sns = FakeIAM(), FakeSNS()
    results = handler.process(guardduty_event(key=STS_KEY), iam, sns, "arn:topic", dry_run=False)
    assert results == []


def test_unknown_event_is_ignored():
    iam, sns = FakeIAM(), FakeSNS()
    assert handler.process({"source": "aws.ec2"}, iam, sns, "arn:topic", dry_run=False) == []


def test_unknown_owner_is_reported_not_crashed():
    iam, sns = FakeIAM(owner=None), FakeSNS()
    results = handler.process(health_event(), iam, sns, "arn:topic", dry_run=False)
    assert results[0]["action"] == "user-not-found"
    assert iam.updated == []
