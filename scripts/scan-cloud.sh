#!/usr/bin/env bash
# Usage: bash scripts/scan-cloud.sh before   (or: after)
# CloudShell's Python is too old for Prowler, so uv grabs 3.12 into /tmp.
set -euo pipefail
name="${1:?give a name, for example: before}"
export UV_CACHE_DIR=/tmp/uv-cache UV_TOOL_DIR=/tmp/uv-tools UV_PYTHON_INSTALL_DIR=/tmp/uv-python
[ -x /tmp/uv/bin/uvx ] || { python3 -m venv /tmp/uv && /tmp/uv/bin/pip install -q uv; }
rm -f "output/$name.csv"   # otherwise Prowler appends to the old file
/tmp/uv/bin/uvx --python 3.12 --from prowler==5.55.0 prowler aws \
  --services s3 iam ec2 cloudtrail --scan-unused-services --region "${AWS_REGION:-ca-central-1}" \
  --output-formats csv --output-directory output --output-filename "$name" --ignore-exit-code-3
python3 scripts/triage.py --prowler "output/$name.csv" --out "evidence/cloud-$name.md"
