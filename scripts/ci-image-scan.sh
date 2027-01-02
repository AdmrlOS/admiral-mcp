#!/usr/bin/env bash
# Scans an image archive (docker save format) with Grype, before the image is pushed. A critical vulnerability that has a
# fix fails the run. An exception goes in .grype.yaml, which Grype reads by itself, with a reason.
#
#   scripts/ci-image-scan.sh IMAGE.tar
#
# Set GRYPE to use an installed one.
set -euo pipefail
archive=$1
VERSION=0.122.1
SHA256=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ -z "${GRYPE:-}" ]; then
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$work/grype.tgz" \
    "https://github.com/anchore/grype/releases/download/v$VERSION/grype_${VERSION}_linux_amd64.tar.gz"
  echo "$SHA256  $work/grype.tgz" | sha256sum -c -
  tar -xzf "$work/grype.tgz" -C "$work" grype
  GRYPE=$work/grype
fi
export GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_CACHE_DIR="${GRYPE_DB_CACHE_DIR:-$work/db}"
"$GRYPE" db update -q
"$GRYPE" "docker-archive:$archive" --only-fixed --fail-on critical -q || {
  echo '::error::a critical vulnerability has a fix (or the scan failed); nothing was pushed' >&2
  exit 1
}
