# Secure AWS baseline with ISO 27001 evidence automation

[![ci](https://github.com/Arun-Singh-Chauhan-09/roompricegenie-secure-aws-baseline/actions/workflows/ci.yml/badge.svg)](https://github.com/Arun-Singh-Chauhan-09/roompricegenie-secure-aws-baseline/actions/workflows/ci.yml)

> **Personal proof-of-work project** by Arun Singh Chauhan, built while applying
> for the *Cloud Security Engineer* role at RoomPriceGenie. Not affiliated
> with, endorsed by, or based on any internal information from RoomPriceGenie.
> The pricing service is a toy workload.

## The problem this solves

A product SaaS team needs ISO 27001 / NIS2-ready security on AWS **without
slowing engineers down**. That means three things:

1. **Controls are code.** Logging, encryption, threat detection and access
   rules live in Terraform and are reviewed like any other change.
2. **Evidence collects itself.** Audit prep should be `make evidence`, not
   two weeks of screenshots.
3. **Security checks sit in the pipeline**, block only what matters (fixable
   critical issues, leaked secrets) and stay out of the way otherwise.

## Architecture

```mermaid
flowchart LR
  subgraph Edge[Cloudflare]
    WAF[WAF rules + rate limit<br/>TLS 1.2+ strict, HSTS]
  end
  User((Hotel client)) --> WAF --> API[Pricing API<br/>non-root container]

  subgraph AWS[AWS account, eu-central-1]
    CT[CloudTrail<br/>multi-region, validated] --> S3[(Audit bucket<br/>KMS + Object Lock 400d)]
    CFG[AWS Config<br/>17 rules tagged to ISO 27001] --> S3
    GD[GuardDuty] --> EB{{EventBridge}}
    SH[Security Hub<br/>CIS v3 + AWS FSBP] --> EB
    CFG --> EB
    CFG -- public bucket --> SSM[Auto-remediation<br/>Block Public Access]
    EB -- leaked key --> L[Lambda<br/>disable key + tag user]
    EB --> SNS[SNS security alerts<br/>KMS-encrypted]
    L --> SNS
  end

  CT -. forwarded .-> DD[Datadog<br/>security monitors]
  GH[GitHub Actions] -- OIDC, no stored keys --> AWS
```

## What's inside

| Area | Where | Highlights |
|---|---|---|
| Audit logging | `terraform/modules/audit-logging` | Multi-region CloudTrail, log file validation, KMS, Object Lock (logs cannot be altered), TLS-only bucket policy, deny on log deletion |
| Detection | `terraform/modules/detection` | GuardDuty, Security Hub (CIS v3.0 + FSBP), AWS Config with 17 managed rules **tagged with their ISO 27001 control**, automatic fix for public S3 buckets |
| Identity | `terraform/modules/iam-baseline` | Password policy, Access Analyzer (external + unused access), account-wide S3 Block Public Access, EBS encryption by default, GitHub OIDC role limited to this repo with an explicit deny on reading data and secrets |
| Incident response | `terraform/modules/auto-remediation`, `lambda/` | Leaked or misused IAM key → disabled in seconds, user tagged, alert sent (key masked everywhere) |
| Edge | `terraform/modules/cloudflare-edge` | Proxied DNS (origin hidden), Full (strict) TLS, HSTS, WAF custom rules, per-IP rate limiting |
| Monitoring | `terraform/modules/datadog-monitors` | Root usage, console login without MFA, CloudTrail tampering, IAM changes outside CI, S3 made public |
| Evidence | `scripts/evidence_collector.py` | Read-only checks → timestamped Markdown + JSON report grouped by Annex A control |
| Access reviews | `scripts/access_review.py` | Credential report → console users without MFA, stale/unrotated keys, root keys → sign-off table |
| Control map | [`compliance/iso27001-control-map.md`](compliance/iso27001-control-map.md) | Annex A + NIS2 Art. 21 → implementation → evidence, plus an honest gap list |
| Workload | `app/` | FastAPI with API-key auth (constant-time compare, rotation-friendly), strict input validation, security headers, no API docs exposed, non-root image |

## Security in the pipeline

Every push and pull request runs (`.github/workflows/ci.yml`):

| Check | Tool | Blocks merge on |
|---|---|---|
| Lint + Python security rules | Ruff (incl. Bandit `S` rules) | any finding |
| Unit tests | pytest (app, evidence scripts, remediation Lambda) | failure |
| Dependency CVEs | pip-audit | any known vulnerability |
| Terraform | `fmt`, `validate` | failure |
| IaC / Dockerfile / workflow misconfig | Checkov | any finding not explicitly accepted in `.checkov.yaml` |
| Secrets in full Git history | gitleaks | any secret |
| SAST | Semgrep (python, dockerfile, terraform) | any finding |
| Container image | Trivy | **fixable** CRITICAL CVEs |
| Supply chain | Syft | — (SBOM published as artifact) |

Tool binaries are downloaded at pinned versions and **checksum-verified**;
the workflow token is read-only. Accepted Checkov risks are listed with a
reason in `.checkov.yaml`, the same way a risk treatment plan would record them.

## Drills

Break it on purpose, check it is caught, fix it, write it up:

| Drill | Caught by | Response |
|---|---|---|
| [01 Leaked access key](drills/01-leaked-access-key/README.md) | AWS Health / GuardDuty | Lambda disables the key automatically |
| [02 Public S3 bucket](drills/02-public-s3-bucket/README.md) | AWS Config | SSM automation restores Block Public Access |
| [03 Critical CVE in image](drills/03-critical-cve-blocked/README.md) | Trivy + pip-audit in CI | Pull request cannot merge |

## Run it

```bash
make test        # unit tests
make lint        # ruff
make tf-check    # terraform fmt + validate (no AWS credentials needed)
make scan        # checkov, gitleaks, semgrep

# In a sandbox AWS account:
cp terraform/backend.hcl.example terraform/backend.hcl          # fill in
cp terraform/terraform.tfvars.example terraform/terraform.tfvars  # fill in
terraform -chdir=terraform init -backend-config=backend.hcl
terraform -chdir=terraform plan
make evidence    # ISO 27001 evidence report
make access-review
```

Cloudflare and Datadog read their credentials from `CLOUDFLARE_API_TOKEN`,
`DD_API_KEY` and `DD_APP_KEY`. Set `enable_cloudflare = false` or
`enable_datadog = false` to leave either out.

## Status — honest

- ✅ Terraform validates and passes Checkov in CI; all Python is unit-tested.
- ✅ Drill 03 runs for real on every pull request.
- ⏳ **Not yet applied to a live AWS account.** Drills 01 and 02 document the
  expected behaviour and exact commands for a sandbox run.

## Trade-offs and next steps

- **Single account.** In production: AWS Organizations, a delegated security
  account, organisation-wide CloudTrail / GuardDuty / Config, and SCPs
  (deny leaving the EU, deny disabling CloudTrail).
- **Actions pinned by major tag** (GitHub-owned and HashiCorp only), updated by
  Dependabot. Next step: pin to commit SHAs.
- **Lambda code signing** is an accepted risk for now (see `.checkov.yaml`).
- **Compliance platform.** The evidence script shows the logic; a tool such as
  Vanta would consume the same AWS Config and Security Hub data continuously.

## Background

I've worked under regular audits in a regulated finance company (yearly RBI
regulatory audits, ISO 27001-aligned controls), where I collected the AWS and
on-premise evidence. This repo is how I'd automate that work on AWS today.
My MEng thesis looks at the security of LLM-generated Kubernetes manifests.
