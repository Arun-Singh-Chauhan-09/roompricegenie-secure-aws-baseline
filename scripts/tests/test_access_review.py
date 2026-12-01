import sys
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import access_review as ar  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=UTC)

HEADER = (
    "user,arn,password_enabled,mfa_active,"
    "access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date"
)


def report(*rows):
    return "\n".join([HEADER, *rows]) + "\n"


def issues(findings):
    return {(f.user, f.issue) for f in findings}


def test_clean_user_has_no_findings():
    csv = report("alice,arn,true,true,true,2026-10-01T00:00:00+00:00,2026-11-30T00:00:00+00:00,false,N/A,N/A")
    assert ar.review(csv, 90, NOW) == []


def test_console_user_without_mfa():
    csv = report("bob,arn,true,false,false,N/A,N/A,false,N/A,N/A")
    assert ("bob", "console-without-mfa") in issues(ar.review(csv, 90, NOW))


def test_old_and_unused_key():
    csv = report(
        "svc-old,arn,false,false,true,2026-01-01T00:00:00+00:00,2026-03-01T00:00:00+00:00,false,N/A,N/A"
    )
    found = issues(ar.review(csv, 90, NOW))
    assert ("svc-old", "key-not-rotated") in found
    assert ("svc-old", "key-unused") in found


def test_key_never_used():
    csv = report("svc-new,arn,false,false,true,2026-05-01T00:00:00+00:00,N/A,false,N/A,N/A")
    assert ("svc-new", "key-never-used") in issues(ar.review(csv, 90, NOW))


def test_inactive_keys_are_ignored():
    csv = report("carol,arn,false,false,false,2020-01-01T00:00:00+00:00,N/A,false,N/A,N/A")
    assert ar.review(csv, 90, NOW) == []


def test_root_access_key_is_flagged():
    csv = report("<root_account>,arn,not_supported,true,true,2026-01-01T00:00:00+00:00,N/A,false,N/A,N/A")
    assert ("<root_account>", "root-access-key") in issues(ar.review(csv, 90, NOW))
