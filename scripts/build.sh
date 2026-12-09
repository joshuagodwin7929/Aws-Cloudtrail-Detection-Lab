#!/usr/bin/env bash
# Compile every Sigma rule in rules/sigma/ to an Elastic Lucene query in
# rules/elastic/, using my lab field mapping in pipelines/sigma/flaws_elk.yml.
#
#   scripts/build.sh          write the compiled .lucene files
#   scripts/build.sh --check  fail if any committed .lucene differs from a fresh build
set -euo pipefail

cd "$(dirname "$0")/.."
mode="${1:-write}"
status=0

for rule in rules/sigma/*.yml; do
  name="$(basename "$rule" .yml)"
  compiled="$(sigma convert -t lucene -p pipelines/sigma/flaws_elk.yml \
    "$rule" 2>/dev/null | grep -v '^Parsing Sigma rules')"
  out="rules/elastic/$name.lucene"

  if [[ "$mode" == "--check" ]]; then
    if [[ ! -f "$out" ]] || [[ "$compiled" != "$(cat "$out")" ]]; then
      echo "DRIFT  $name: $out does not match the compiled Sigma rule"
      echo "       expected: $compiled"
      status=1
    else
      echo "ok     $name"
    fi
  else
    printf '%s\n' "$compiled" > "$out"
    echo "wrote  $out"
  fi
done

if [[ "$status" -ne 0 ]]; then
  echo
  echo "Run scripts/build.sh and commit the result."
fi
exit "$status"
