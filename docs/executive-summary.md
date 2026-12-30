# Summary for a manager

This covers a lab run against an AWS emulator, with fake data.

**What was exposed:** customer-style records anyone could read, remote login (SSH) open to the internet, a user with full admin rights, no record of account activity, and an application image with Log4Shell.

**What I fixed:** closed the public access and the SSH rule, cut the user down to read-only, turned on logging with tamper checks, added an email alert for newly opened ports, and upgraded the library and base image.

**Urgent findings, before and after:** cloud settings went from 5 to 0, the container image from 4 to 0.

**What's still open:** two accepted risks, reviewed by 30 April 2027. Three high-severity cloud settings and three high or critical image findings are due within 30 days.

**Biggest remaining risk:** public access isn't blocked for the account as a whole, so a new bucket could still be exposed by mistake.

**What I'd ask for:** approval to block public S3 access across the whole account.
