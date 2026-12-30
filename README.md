# AWS security lab

[![security](https://github.com/TalhaMRao/AWS-security-lab/actions/workflows/security.yml/badge.svg)](https://github.com/TalhaMRao/AWS-security-lab/actions)

This is a small AWS setup that I break on purpose and then fix. It's all Terraform. The data is fake and there are no servers, so it costs next to nothing to run.

What's wrong with it at the start:

- an S3 bucket with (fake) customer records that anyone can read
- SSH open to the whole internet
- an IAM user with admin rights attached directly to it
- no CloudTrail trail
- a container image that ships a Log4j version vulnerable to Log4Shell

I scan it, sort the findings, fix the important ones in code and scan again. After the fix there's also an email alert if someone opens a port to the internet.

## Results

The cloud numbers come from running the lab against [moto](https://github.com/getmoto/moto), an AWS emulator. It hasn't been run on a live AWS account. The GitHub pipeline and my separate test runs gave the same numbers.

| Cloud findings | Before | After |
| --- | --- | --- |
| Fix now (P1) | 2 | 0 |
| Fix this week (P2) | 3 | 0 |
| Critical severity | 3 | 0 |
| High severity | 9 | 5 |
| All failed checks | 41 | 49 |

The total goes up because the fix adds a log bucket, a trail and alerting, and those get checked too. What they add is medium and low. Of the five highs left, two are accepted risks and three are in the 30-day queue.

Full reports: [before](evidence/cloud-before.md), [after](evidence/cloud-after.md).

The container images are built and scanned for real by the pipeline:

| Image findings | Before | After |
| --- | --- | --- |
| Fix now (P1) | 2 | 0 |
| Fix this week (P2) | 2 | 0 |
| Fix within 30 days (P3) | 0 | 3 |
| Backlog (P4) | 4 | 9 |

The old image has Log4Shell (CVE-2021-44228) and a follow-up bug (CVE-2021-45046), both on the KEV list. Both are gone after the upgrade.

The fixed image has more findings in total, 12 against 8. Alpine 3.18 is out of support, so newer problems in it may not be listed at all. The three P3s still need work.

Full reports: [before](evidence/image-before.md), [after](evidence/image-after.md).

```mermaid
flowchart LR
  TF[Terraform] --> AWS[AWS account]
  AWS --> P[Prowler]
  D[Container image] --> T[Trivy]
  P --> R[triage.py]
  T --> R
  R --> Rep[Report]
  R --> G[Pipeline pass or fail]
  AWS --> CT[CloudTrail] --> EB[EventBridge] --> SNS[Email]
```

## Deciding what to fix first

Prowler and Trivy report far more than anyone would fix in one go, so `scripts/triage.py` sorts it.

For image vulnerabilities, the first question is whether it's on CISA's Known Exploited Vulnerabilities (KEV) list. If it is and the service faces the internet, it's P1. If it's on the list but internal, P2. An internet-facing CVE with an EPSS score of 10% or higher is also P2. Other highs and criticals are P3, and everything else is P4.

Cloud settings work differently because they don't have CVEs. I set those priorities by hand in [`context.json`](context.json). Public data and open SSH are P1. Admin rights and missing logs are P2. Anything not listed there goes by Prowler's severity.

If I decide not to fix something, it goes in [`exceptions.json`](exceptions.json) with a reason, my name and an expiry date. Once the date passes it shows up as open again. The script also strips AWS account IDs from reports, and it quits if it can't download the KEV list.

## Running it

The pipeline needs no AWS account. It starts the emulator, applies the broken setup, scans, applies the fix and scans again (`scripts/emulator-run.sh`). The image job fails if the fixed image has an open P1.

To try it on real AWS, use CloudShell in a personal account:

```bash
git clone https://github.com/TalhaMRao/AWS-security-lab && cd AWS-security-lab
source scripts/setup-cloudshell.sh
terraform -chdir=infra init
terraform -chdir=infra apply                      # broken version
bash scripts/scan-cloud.sh before
terraform -chdir=infra apply -var fixed=true -var alert_email=you@example.com
# click the confirmation link in the email from AWS
bash scripts/scan-cloud.sh after
terraform -chdir=infra destroy -var fixed=true    # don't leave it running
```

## Why it's built this way

The open security group isn't attached to anything, so the scanner sees a real problem but there's nothing to log in to. The admin user has no password or access keys for the same reason.

CloudShell means no access keys to create, and the pipeline can't touch a real AWS account at all.

The GitHub Actions are pinned to commit hashes. Tags can be moved, which is what happened to `trivy-action` in 2026.

## What it doesn't do

- An emulator isn't AWS. The alert is deployed there but has never sent a real email.
- The image is never run. Treating it as internet-facing is an assumption.
- Prowler only checks S3, IAM, EC2 and CloudTrail, in one region.
- The alert only catches new rules open to `0.0.0.0/0`. IPv6 (`::/0`) and edits to existing rules get past it.
- At a company I'd want an organization-wide trail, remote Terraform state and alerts going into a ticketing or SOAR tool.

## Framework mapping

MITRE ATT&CK: public bucket (T1530), open SSH (T1133), over-privileged account (T1078.004), Log4Shell (T1190).

NIST CSF 2.0: the scans are Identify, the fixes are Protect, the alert is Detect, the [runbook](docs/runbook.md) is Respond, and the exceptions and [summary](docs/executive-summary.md) are Govern.
