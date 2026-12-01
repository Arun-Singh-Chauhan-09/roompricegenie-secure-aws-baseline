#!/usr/bin/env python3
"""Quarterly IAM access review from the AWS credential report (read-only).

Flags what an access review must look at (ISO 27001 A.5.18 access rights):
  * console users without MFA
  * active access keys unused for N days, or never used and older than N days
  * active access keys older than the rotation limit
  * any root access key

    python scripts/access_review.py --max-age 90 --out review.md

The output is a table a manager can sign off; the ticket number of that
sign-off is the audit evidence.
"""

from __future__ import annotations

import argparse
import csv
import io
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime

NA = {"N/A", "no_information", "not_supported", ""}


@dataclass(frozen=True)
class Finding:
    user: str
    issue: str
    detail: str


def _date(value: str) -> datetime | None:
    if value in NA:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _days(since: datetime | None, now: datetime) -> int | None:
    return None if since is None else (now - since).days


def review(report_csv: str, max_age: int, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(UTC)
    findings: list[Finding] = []

    for row in csv.DictReader(io.StringIO(report_csv)):
        user = row["user"]

        if user == "<root_account>":
            for n in ("1", "2"):
                if row.get(f"access_key_{n}_active") == "true":
                    findings.append(Finding(user, "root-access-key", f"key {n} is active"))
            continue

        if row.get("password_enabled") == "true" and row.get("mfa_active") != "true":
            findings.append(Finding(user, "console-without-mfa", "password login without MFA"))

        for n in ("1", "2"):
            if row.get(f"access_key_{n}_active") != "true":
                continue
            age = _days(_date(row.get(f"access_key_{n}_last_rotated", "")), now)
            last_used = _days(_date(row.get(f"access_key_{n}_last_used_date", "")), now)

            if age is not None and age > max_age:
                findings.append(Finding(user, "key-not-rotated", f"key {n} is {age} days old"))
            if last_used is None and age is not None and age > max_age:
                findings.append(Finding(user, "key-never-used", f"key {n} never used, {age} days old"))
            elif last_used is not None and last_used > max_age:
                findings.append(Finding(user, "key-unused", f"key {n} unused for {last_used} days"))

    return findings


def to_markdown(findings: list[Finding], max_age: int) -> str:
    lines = [
        "# IAM access review",
        "",
        f"Generated (UTC): {datetime.now(UTC).isoformat(timespec='seconds')}",
        f"Threshold: {max_age} days",
        "",
        "| User | Issue | Detail | Decision (keep / remove) | Reviewer |",
        "|---|---|---|---|---|",
    ]
    lines += [f"| {f.user} | {f.issue} | {f.detail} | | |" for f in findings]
    if not findings:
        lines.append("| - | none | no findings | | |")
    return "\n".join(lines) + "\n"


def fetch_report(iam) -> str:
    for _ in range(10):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(2)
    return iam.get_credential_report()["Content"].decode()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="IAM access review")
    parser.add_argument("--max-age", type=int, default=90)
    parser.add_argument("--out", default="access-review.md")
    args = parser.parse_args(argv)

    import boto3

    findings = review(fetch_report(boto3.client("iam")), args.max_age)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(to_markdown(findings, args.max_age))
    print(f"{len(findings)} findings -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
