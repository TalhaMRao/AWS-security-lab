# Risk exception: no hardware MFA on the lab user

- **Finding:** `iam_user_hardware_mfa_enabled` (high)
- **Resource:** the `seclab-ops` IAM user
- **What could go wrong:** if the user were later given a password, a stolen password could let someone read the account's configuration.
- **Why I'm not fixing it:** the user has no password or access keys, so it can't sign in.
- **What limits the risk:** no credentials exist, its rights are read-only after the fix, and CloudTrail records any change to it.
- **Owner:** Talha Rao
- **Approved by:** Talha Rao (it's a lab; at work this would be someone else)
- **Expires:** 30 April 2027
- **Plan before then:** delete the user, or require MFA if it ever needs to sign in.

The same entry is in [`exceptions.json`](../exceptions.json), which is what the report reads.
