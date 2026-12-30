#!/usr/bin/env bash
# Build the broken setup in moto (an AWS emulator), scan, fix, scan again.
# No AWS account needed. Needs terraform, moto_server and prowler, and
# "127.0.0.1 123456789012.localhost" in /etc/hosts.
set -euo pipefail
cd "$(dirname "$0")/.."

TF=${TF:-terraform}
MOTO=${MOTO:-moto_server}
PROWLER=${PROWLER:-prowler}
out="$PWD/output/emulator"
work=$(mktemp -d)
rm -rf "$out" && mkdir -p "$out"
cp infra/*.tf "$work/"
cp scripts/emulator-provider.tf "$work/emulator_override.tf"

# Skip moto's sample disk images, which would add hundreds of unrelated findings
MOTO_IAM_LOAD_MANAGED_POLICIES=true MOTO_EC2_LOAD_DEFAULT_AMIS=false \
  "$MOTO" -p 5000 >"$work/moto.log" 2>&1 &
moto_pid=$!
trap 'kill $moto_pid 2>/dev/null || true; rm -rf "$work"' EXIT
for _ in $(seq 30); do curl -s -o /dev/null http://localhost:5000 && break; sleep 1; done

scan() {
  AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=ca-central-1 \
  AWS_ENDPOINT_URL=http://localhost:5000 "$PROWLER" aws \
    --services s3 iam ec2 cloudtrail --scan-unused-services --region ca-central-1 \
    --output-formats csv --output-directory "$out" --output-filename "$1" \
    --ignore-exit-code-3 >"$out/$1.log" 2>&1
  python3 scripts/triage.py --prowler "$out/$1.csv" --out "$work/report.md"
  { echo "> Emulator run (moto), not a real AWS account."; echo; cat "$work/report.md"; } >"$out/cloud-$1.md"
}

"$TF" -chdir="$work" init -input=false >/dev/null
"$TF" -chdir="$work" apply -input=false -auto-approve >/dev/null
scan before
"$TF" -chdir="$work" apply -input=false -auto-approve -var fixed=true >/dev/null
scan after
