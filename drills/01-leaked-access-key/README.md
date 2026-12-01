# Drill 01 — leaked IAM access key

**Scenario.** A developer pushes a long-lived access key for a service user
to a public GitHub repo. Bots scan GitHub for keys within minutes.

## Break (sandbox account only)

```bash
aws iam create-user --user-name drill-leaky-user
aws iam create-access-key --user-name drill-leaky-user   # note the AccessKeyId
```

AWS's own leaked-key event cannot be triggered on demand, so invoke the
function with the same event shape AWS Health sends (`event.json` here):

```bash
sed "s/REPLACE_WITH_KEY_ID/<AccessKeyId>/" event.json > /tmp/drill-event.json
aws lambda invoke --function-name rpg-sec-staging-disable-leaked-key \
  --cli-binary-format raw-in-base64-out \
  --payload file:///tmp/drill-event.json out.json && cat out.json
```

## Detect

- EventBridge rule `*-disable-leaked-key-trigger` matches `AWS_RISK_CREDENTIALS_EXPOSED`
  and GuardDuty `UnauthorizedAccess:IAMUser/*` findings on access keys.
- Datadog monitor *Leaked access key auto-disabled* fires on the resulting `UpdateAccessKey` call.

## Respond (automatic)

1. Lambda resolves the owning IAM user (`GetAccessKeyLastUsed`).
2. Sets the key to **Inactive** — not deleted, so the investigation can see
   what it was and a false positive can be reverted.
3. Tags the user `security-incident=<source> <time>`.
4. Publishes to the security SNS topic. The key is masked (`AKIA...3456`) in
   every message and log line.

Expected time from event to disabled key: seconds (one Lambda invocation).

## Verify

```bash
aws iam list-access-keys --user-name drill-leaky-user   # Status: Inactive
aws iam list-user-tags  --user-name drill-leaky-user    # security-incident tag
```

## Prevent

- No long-lived keys for CI: GitHub Actions uses OIDC (`iam-baseline`).
- `gitleaks` pre-commit hook and CI job block keys before they reach GitHub.
- AWS Config `access-keys-rotated` and `iam-user-unused-credentials` + the
  quarterly `access_review.py` shrink the number of keys that can leak.

## Tested in CI

`lambda/disable_access_key/tests/test_handler.py` covers both event sources,
masking, dry-run, temporary (ASIA) credentials being ignored, and an unknown
key owner.
