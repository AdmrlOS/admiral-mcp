#!/bin/sh
# Fails when CI or an image build runs something that can change without a commit here:
#   - an action that is not pinned to a commit SHA with its version in a comment
#   - an image (FROM, build image ARG, Dockerfile syntax line) without a digest
#   - a tool installed at @latest, or an installer piped from curl or wget into a shell
# The same file is in every Admiral repo that has CI.
set -eu
cd "$(dirname "$0")/.."

# scan PATTERN PATHSPEC...: matching lines of tracked and new files, without comments.
scan() {
  pattern=$1
  shift
  git ls-files -z -co --exclude-standard -- "$@" ':!.github/check-pins.sh' ':!vendor' ':!buildroot' |
    xargs -0 grep -sHnE -- "$pattern" /dev/null | grep -vE '^[^:]+:[0-9]+:[[:space:]]*#' || true
}

actions=$(scan '^[[:space:]]*(-[[:space:]]+)?["'\'']?uses["'\'']?[[:space:]]*:' .github |
  grep -vE 'uses: +(\./[^ ]+|[^ @]+@[0-9a-f]{40} # v[0-9][^ ]*)$' || true)

images=$(git ls-files -z -co --exclude-standard -- '*Dockerfile*' ':!vendor' ':!buildroot' | xargs -0 sh -c '
  for f; do [ ! -f "$f" ] || awk '\''
    toupper($1) == "FROM" {
      i = 2
      while ($i ~ /^--/) i++
      if (!($i in stage) && $i != "scratch" && $i !~ /^\$/ && $i !~ /@sha256:[0-9a-f]+$/) print FILENAME ":" FNR ":" $0
      if (toupper($(i + 1)) == "AS") stage[$(i + 2)] = 1
    }
    /^ARG [A-Z_]*(BASE|IMAGE|BUILDER)[A-Z_]*=[^ ]*[:\/]/ && !/@sha256:/ { print FILENAME ":" FNR ":" $0 }
    tolower($0) ~ /^# *syntax *=/ && !/@sha256:/ { print FILENAME ":" FNR ":" $0 }
  '\'' "$f"; done' sh)

tools=$(scan '@latest|(curl|wget)[^|]*\|[[:space:]]*(sudo +)?(ba)?sh([[:space:]]|$)' \
  .github scripts ci '*Makefile' '*Dockerfile*')

bad=0
report() {
  [ -n "$2" ] || return 0
  printf '%s\n%s\n\n' "$1" "$2" >&2
  bad=1
}
report 'Pin each action to its commit SHA, with the version after it: uses: owner/name@<40 hex> # v1.2.3' "$actions"
report 'Pin each image by digest: name:tag@sha256:<64 hex>' "$images"
report 'Install a fixed version, and check the sha256 of a downloaded file before it runs:' "$tools"
[ "$bad" = 0 ] || exit 1
echo 'pins: every action, image and tool is pinned'
