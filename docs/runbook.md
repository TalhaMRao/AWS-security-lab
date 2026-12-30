# Runbook

## Someone opened a port to the internet

Treat it as high if the security group is attached to something, medium if not.

1. Get the group ID and port from the alert email.
2. Find out who did it and from what IP:
   `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=AuthorizeSecurityGroupIngress --max-results 5`
3. Check what's behind the group:
   `aws ec2 describe-network-interfaces --filters Name=group-id,Values=<group-id>`
4. Close it:
   `aws ec2 revoke-security-group-ingress --group-id <group-id> --protocol tcp --port <port> --cidr 0.0.0.0/0`
5. If something was attached, go through its logs for logins while the port was open. If you don't recognize whoever made the change, disable their credentials.
6. Write down what happened, when, why, and how to stop a repeat.

## A library that's being exploited turns up in an image (e.g. Log4Shell)

1. List every image and service that has it, and note which ones face the internet.
2. Do those first. Patch and redeploy, or block access until you can.
3. Search logs for attempts. For Log4Shell that means `${jndi:` and the obfuscated versions of it.
4. If anything looks like it worked, it's an incident. Isolate the host, rotate secrets and rebuild from a clean image.
5. Rescan to make sure it's gone.
