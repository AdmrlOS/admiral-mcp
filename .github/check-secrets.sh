#!/bin/sh
# Scans the whole history of HEAD for secrets with gitleaks and fails on a finding that .github/secrets-baseline.txt does
# not list. Prints commit:file:rule:line only, never the value. Set GITLEAKS to use an installed gitleaks.
# The same file is in every Admiral repo that has CI.
set -eu
cd "$(dirname "$0")/.."
VERSION=8.30.1
SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  echo 'check-secrets.sh needs the full history (fetch-depth: 0)' >&2
  exit 1
fi
if [ -z "${GITLEAKS:-}" ]; then
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/gitleaks.tgz" \
    "https://github.com/gitleaks/gitleaks/releases/download/v$VERSION/gitleaks_${VERSION}_linux_x64.tar.gz"
  echo "$SHA256  $work/gitleaks.tgz" | sha256sum -c - >/dev/null
  tar -xzf "$work/gitleaks.tgz" -C "$work" gitleaks
  GITLEAKS=$work/gitleaks
fi
# --no-textconv: a git-crypt file is scanned as the ciphertext it is, without git-crypt installed.
"$GITLEAKS" git --no-banner --no-color --redact --exit-code 0 --log-opts='--no-textconv HEAD' \
  -f json -r "$work/report.json" . 2> "$work/log" || { cat "$work/log" >&2; exit 1; }
# gitleaks exits 0 and reports nothing found when git fails half way through.
if grep -q ' ERR ' "$work/log" || ! grep -q 'commits scanned' "$work/log"; then
  cat "$work/log" >&2
  echo 'gitleaks did not scan the whole history' >&2
  exit 1
fi
jq -r '.[].Fingerprint' "$work/report.json" | sort -u > "$work/findings"
sh .github/check-new.sh .github/secrets-baseline.txt < "$work/findings"
