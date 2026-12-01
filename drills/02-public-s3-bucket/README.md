# Drill 02 — S3 bucket made public

**Scenario.** Someone removes Block Public Access from a bucket and adds a
public-read policy "just for a quick file share". Guest or pricing data is
now on the internet.

## Break (sandbox account only)

The account-level Block Public Access from `iam-baseline` already prevents
this. To run the drill, temporarily lift it for the sandbox, then:

```bash
B=drill-public-$(date +%s)
aws s3api create-bucket --bucket $B --region eu-central-1 \
  --create-bucket-configuration LocationConstraint=eu-central-1
aws s3api delete-public-access-block --bucket $B
aws s3api put-bucket-policy --bucket $B --policy "{
  \"Version\":\"2012-10-17\",
  \"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",
  \"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::$B/*\"}]}"
```

## Detect

- AWS Config rule `*-s3-bucket-public-read-prohibited` → **NON_COMPLIANT**
  (change-triggered, usually within minutes).
- EventBridge rule `*-config-noncompliant` → SNS security topic.
- Datadog monitor *S3 public access block removed* fires on the CloudTrail event.

## Respond (automatic)

AWS Config remediation runs the SSM document
`AWS-DisableS3BucketPublicReadWrite` with a dedicated role that can only set
Block Public Access (up to 3 attempts, 60 s apart).

## Verify

```bash
aws s3api get-public-access-block --bucket $B     # all four flags true
aws configservice get-compliance-details-by-config-rule \
  --config-rule-name rpg-sec-staging-s3-bucket-public-read-prohibited
```

## Prevent

- Account-level Block Public Access stays on (re-enable it after the drill).
- Checkov blocks public buckets in Terraform before merge.
- File sharing goes through pre-signed URLs, not public buckets.

## Clean up

```bash
aws s3api delete-bucket --bucket $B
# re-enable account-level Block Public Access (terraform apply)
```
