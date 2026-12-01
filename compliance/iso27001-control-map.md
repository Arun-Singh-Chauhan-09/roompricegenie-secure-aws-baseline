# ISO 27001:2022 Annex A / NIS2 control map

Which technical control in this repo covers which requirement, and where an
auditor finds the evidence. Scope: technical controls only. Organisational
controls (policies, training, supplier contracts, HR) are out of scope for
a code repository.

**Legend.** *Evidence* = what you hand the auditor. *Auto* = produced by
`scripts/evidence_collector.py` or AWS Config without manual work.

| Annex A | Control | NIS2 Art. 21(2) | Implemented by | Evidence | Auto |
|---|---|---|---|---|---|
| A.5.9 | Inventory of assets | (i) | `default_tags` on every AWS resource (owner, classification); AWS Config resource inventory | Config inventory export; tag report | ✅ |
| A.5.15 | Access control | (i) | `iam-baseline`: role-based access, OIDC CI role scoped to one repo and branch | Role trust policies in Git; Access Analyzer findings | ✅ |
| A.5.17 | Authentication information | (j) | Password policy (14+ chars, 24 reuse, 90 days); Config `access-keys-rotated` | `evidence_collector` A.5.17 rows | ✅ |
| A.5.18 | Access rights review | (i) | `scripts/access_review.py`; Access Analyzer *unused access*; Config `iam-user-unused-credentials` | Signed quarterly review table + ticket | ✅ / manual sign-off |
| A.5.23 | Security for use of cloud services | (d) | Security Hub with CIS AWS v3.0 and AWS FSBP standards | Security Hub compliance score export | ✅ |
| A.5.25 / A.5.26 | Assess and respond to incidents | (b) | GuardDuty + Security Hub + Config → SNS; auto-disable of leaked keys (`auto-remediation`); Datadog monitors | Alert history, Lambda logs, user tags `security-incident`, postmortems in `drills/` | ✅ |
| A.5.28 | Collection of evidence | (b), (f) | CloudTrail with log file validation into Object-Locked S3 (cannot be altered for 400 days) | `aws cloudtrail validate-logs` output | ✅ |
| A.8.2 | Privileged access rights | (i), (j) | Config `root-account-mfa-enabled`, `iam-root-access-key-check`; Datadog *Root account used* | `evidence_collector` A.8.2 row | ✅ |
| A.8.3 | Information access restriction | (i) | Account-level S3 Block Public Access; Config rules + **automatic remediation** of public buckets | Config remediation history | ✅ |
| A.8.4 | Access to source code | (e) | Branch protection, required CI checks, CODEOWNERS (GitHub settings) | GitHub ruleset export | manual |
| A.8.5 | Secure authentication | (j) | Config `mfa-enabled-for-console`; Datadog *console login without MFA*; no long-lived keys in CI (OIDC) | Config compliance, Datadog monitor history | ✅ |
| A.8.7 | Protection against malware | (e) | GuardDuty (incl. S3 data events); container image scanning | GuardDuty status, Trivy reports | ✅ |
| A.8.8 | Technical vulnerabilities | (e) | Trivy (blocks fixable CRITICAL), pip-audit, Dependabot, Security Hub | CI run history, Dependabot PRs | ✅ |
| A.8.9 | Configuration management | (e) | Everything in Terraform; Checkov gates every change; Config tracks drift | Git history, Checkov results | ✅ |
| A.8.15 | Logging | (b) | Multi-region CloudTrail, KMS-encrypted, 400-day retention; Lambda logs 400 days | `evidence_collector` A.8.15 row | ✅ |
| A.8.16 | Monitoring activities | (b), (f) | GuardDuty, Security Hub, Config rules, Datadog security monitors | Monitor definitions in Terraform + alert history | ✅ |
| A.8.20 / A.8.21 | Network security | (e) | Cloudflare proxy (origin hidden), WAF rules, rate limiting; Config `restricted-ssh` | Cloudflare ruleset (Terraform), WAF event log | ✅ |
| A.8.24 | Use of cryptography | (h) | Customer-managed KMS keys with yearly rotation; TLS 1.2+ with Full (strict) at the edge; HSTS; EBS/S3/RDS encryption rules | Config encryption rules; KMS rotation status | ✅ |
| A.8.25 / A.8.28 | Secure development, secure coding | (e) | Ruff with Bandit rules, Semgrep, input validation and auth in the API, non-root container | CI run history | ✅ |
| A.8.32 | Change management | (e) | All infra changes through PR + CI; Datadog alert on IAM changes made outside CI | PR history, monitor history | ✅ |

## How evidence is produced for an audit

1. `make evidence` → `evidence/evidence-<timestamp>.md` (summary) and `.json` (raw API responses).
2. `make access-review` → table for the manager to sign; attach the ticket number.
3. Export Security Hub standard scores and AWS Config compliance for the audit period.
4. `aws cloudtrail validate-logs` for the period to prove logs were not altered.
5. Link the drill postmortems in `drills/` as evidence that incident response is tested.

## Gaps (honest list)

- Organisational controls (policies, risk register, supplier management, training) are not code and are not covered here.
- Single account, single region. A real setup would use AWS Organizations with a delegated security account and organisation-wide CloudTrail, GuardDuty and Config.
- Backups (A.8.13) are not in scope because the demo has no stateful workload.
