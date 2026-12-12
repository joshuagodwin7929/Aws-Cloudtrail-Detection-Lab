#!/usr/bin/env bash
# Replay a real CloudTrail event with the current time, to test a live alert rule.
#   scripts/replay.sh <test-name> '<Elasticsearch query that finds the source event>'
#   scripts/replay.sh cleanup
set -euo pipefail
ES="https://localhost:9200"
INDEX="flaws-cloudtrail"

if [[ "${1:-}" == "cleanup" ]]; then
  curl -k -s --netrc -X POST -H 'Content-Type: application/json' \
    "$ES/$INDEX/_delete_by_query?refresh=true" \
    -d '{"query":{"term":{"labels.replay":true}}}' | jq '{deleted}'
  exit 0
fi

name="$1"; query="$2"
src=$(curl -k -s --netrc -H 'Content-Type: application/json' "$ES/$INDEX/_search" -d "{
  \"size\": 1,
  \"query\": { \"bool\": { \"must\": [ $query ],
    \"must_not\": [ { \"term\": { \"labels.replay\": true } } ] } }
}" | jq -c '.hits.hits[0]._source')
if [[ "$src" == "null" ]]; then echo "No source event found for $name"; exit 1; fi

now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
doc=$(jq -c --arg now "$now" --arg name "$name" \
  '.eventTime = $now | .eventID = "replay-" + $name + "-" + .eventID | .labels = {replay: true, test: $name}' <<< "$src")

echo "$doc" | jq '{test: .labels.test, eventTime, eventName, awsRegion, arn: .userIdentity.arn, sessionDurationSeconds}'
curl -k -s --netrc -X POST -H 'Content-Type: application/json' \
  "$ES/$INDEX/_doc?pipeline=cloudtrail-enrich&refresh=true" --data-binary "$doc" | jq -r '.result'
