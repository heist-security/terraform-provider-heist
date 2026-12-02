#!/usr/bin/env bash
# Installs make and the Terraform CLI that `make check` runs, for Factory's agent
# sandbox. Keep the version in step with .github/workflows/ci.yml.
set -euo pipefail

version=1.17.2
base="https://releases.hashicorp.com/terraform/${version}"
zip="terraform_${version}_linux_amd64.zip"

apt-get update
apt-get install -y --no-install-recommends make unzip

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
curl -fsSLO "${base}/${zip}"
curl -fsSLO "${base}/terraform_${version}_SHA256SUMS"
grep " ${zip}\$" "terraform_${version}_SHA256SUMS" | sha256sum -c -
unzip -o "$zip" terraform -d /usr/local/bin
terraform version
