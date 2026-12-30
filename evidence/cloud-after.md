> Emulator run (moto), not a real AWS account.

# Triage report

Generated 2026-12-29. 49 findings, 0 to fix this week.

| Priority | Meaning | Open |
| --- | --- | --- |
| P1 | Fix now | 0 |
| P2 | Fix this week | 0 |
| P3 | Fix within 30 days | 3 |
| P4 | Backlog | 44 |

## Fix these first

Nothing urgent left.

## Accepted risks

| Finding | Resource | Reason | Owner | Expires |
| --- | --- | --- | --- | --- |
| ec2_networkacl_allow_ingress_any_port | acl-f2b6c949dfec2ab9f | Default network ACL. Security groups do the filtering here | Talha Rao | 2027-04-30 |
| iam_user_hardware_mfa_enabled | seclab-ops-84a547e2 | This user has no password or keys, so it can't sign in | Talha Rao | 2027-04-30 |
