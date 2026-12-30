> Emulator run (moto), not a real AWS account.

# Triage report

Generated 2026-12-30. 41 findings, 5 to fix this week.

| Priority | Meaning | Open |
| --- | --- | --- |
| P1 | Fix now | 2 |
| P2 | Fix this week | 3 |
| P3 | Fix within 30 days | 5 |
| P4 | Backlog | 29 |

## Fix these first

| Priority | Finding | Resource | Why | Fix |
| --- | --- | --- | --- | --- |
| P1 | ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22 | sg-31191478e0a729d2f | SSH is open to anyone | Apply **least privilege** to SSH: - Disallow `0.0.0.0/0` and `::/0`; allow only trusted IPs or VPN ranges - Prefer **pri |
| P1 | s3_bucket_public_access | seclab-data-3362a79c | Anyone can read the records | Enforce defense in depth: enable **S3 Block Public Access** at org/account and bucket levels (`BlockPublicAcls`, `Ignore |
| P2 | cloudtrail_multi_region_enabled | XXXXXXXXXXXX | Nothing to investigate with | Use a **multi-region CloudTrail trail** or per-region trails so `logging` is active in every region, including unused on |
| P2 | iam_aws_attached_policy_no_administrative_privileges | AdministratorAccess | Allow-everything policy in use | Apply **least privilege**: avoid attaching AWS-managed policies that grant `*:*`. - Use **customer-managed, scoped polic |
| P2 | iam_user_administrator_access_policy | seclab-ops-3362a79c | One stolen login gets everything | Remove direct `AdministratorAccess` from users. - Apply **least privilege** with scoped policies - Use **federation** an |

## Accepted risks

| Finding | Resource | Reason | Owner | Expires |
| --- | --- | --- | --- | --- |
| ec2_networkacl_allow_ingress_any_port | acl-d56bf1bae86b07e11 | Default network ACL. Security groups do the filtering here | Talha Rao | 2027-04-30 |
| iam_user_hardware_mfa_enabled | seclab-ops-3362a79c | This user has no password or keys, so it can't sign in | Talha Rao | 2027-04-30 |
