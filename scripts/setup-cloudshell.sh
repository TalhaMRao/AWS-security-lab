# Run with:  source scripts/setup-cloudshell.sh   (once per CloudShell session)
# Puts Terraform in /tmp (the CloudShell home folder is only 1 GB) and verifies the checksum.
TF_VERSION=1.17.3
(
  zip="terraform_${TF_VERSION}_linux_amd64.zip"
  base="https://releases.hashicorp.com/terraform/${TF_VERSION}"
  mkdir -p /tmp/bin /tmp/tfdata && cd /tmp &&
  curl -sSfLO "${base}/${zip}" &&
  curl -sSfL "${base}/terraform_${TF_VERSION}_SHA256SUMS" | grep " ${zip}$" | sha256sum -c - &&
  unzip -oq "${zip}" terraform -d /tmp/bin
) && export PATH="/tmp/bin:$PATH" TF_DATA_DIR=/tmp/tfdata && terraform version
