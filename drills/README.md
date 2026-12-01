# Security drills

Each drill: **break** something on purpose → check it is **detected** →
**fix** → write down how it is **prevented** next time. Written in
postmortem format because that is what incident response produces.

| # | Drill | Detection | Response | Where it runs |
|---|---|---|---|---|
| 01 | [Leaked IAM access key](01-leaked-access-key/README.md) | AWS Health / GuardDuty → EventBridge | Lambda disables the key, tags the user, alerts | Lambda logic tested in CI; AWS path needs a sandbox account |
| 02 | [Public S3 bucket](02-public-s3-bucket/README.md) | AWS Config rule → NON_COMPLIANT | Config auto-remediation re-enables Block Public Access | Needs a sandbox account |
| 03 | [Critical CVE in the image](03-critical-cve-blocked/README.md) | Trivy in CI | Pipeline fails before anything ships | Runs in GitHub Actions |

**Status:** the Terraform is validated and security-scanned in CI, and the
remediation logic is unit-tested. It has not been applied to a live AWS
account yet; drills 01 and 02 describe the expected behaviour and the exact
commands to run them in a sandbox account.
