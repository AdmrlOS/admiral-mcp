#!/usr/bin/env bash
# Scans an image archive (docker save format) before it is pushed, or a lock file, with Grype. A critical vulnerability that
# has a fix fails the run, and for a lock file a high one too. An exception goes in .grype.yaml, which Grype reads by itself, with a reason.
#
#   scripts/ci-image-scan.sh IMAGE.tar | uv.lock
#
# Set GRYPE to use an installed one.
set -euo pipefail
case $1 in
  *.tar) source=docker-archive:$1 severity=critical ;;
  *) source=file:$1 severity=high ;;
esac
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
"$GRYPE" "$source" --only-fixed --fail-on "$severity" -q || {
  echo "::error::a $severity or worse vulnerability has a fix (or the scan failed)" >&2
  exit 1
}
