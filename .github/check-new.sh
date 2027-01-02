#!/bin/sh
# check-new.sh BASELINE: reads findings on stdin, one per line, and fails on each one that BASELINE does not list.
# A baseline holds the findings accepted on the date at its top, one line per finding; "#" starts a comment. Remove a
# line when its finding is fixed. Never add one to get past this check without a reason a reviewer can verify.
# The same file is in every Admiral repo that has CI.
set -eu
LC_ALL=C
export LC_ALL
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sort > "$work/found"
sed 's/[[:space:]]*#.*//; /^[[:space:]]*$/d' "$1" | sort > "$work/known"
comm -23 "$work/found" "$work/known" > "$work/new"
if [ -s "$work/new" ]; then
  echo "New findings, not in $1. Fix them:" >&2
  cat "$work/new" >&2
  exit 1
fi
echo "$1: $(wc -l < "$work/found" | tr -d ' ') findings, none new"
