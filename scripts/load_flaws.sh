#!/usr/bin/env bash
# Download the flaws.cloud CloudTrail dataset and load one file into Elasticsearch.
#
#   scripts/load_flaws.sh            load file 00 (100,000 events)
#   scripts/load_flaws.sh 05         load file 05
#
# Needs: curl, jq, and Elasticsearch credentials in ~/.netrc
#   machine localhost login elastic password <password>
# Create the index template and ingest pipeline first (pipelines/elasticsearch/).
set -euo pipefail

ES="https://localhost:9200"
INDEX="flaws-cloudtrail"
FILE_NUM="${1:-00}"
WORK="${WORK:-$HOME/cloudtrail-lab}"

mkdir -p "$WORK" && cd "$WORK"

if [[ ! -d flaws_cloudtrail_logs ]]; then
  curl -L https://summitroute.com/downloads/flaws_cloudtrail_logs.tar -o flaws_cloudtrail_logs.tar
  tar -xf flaws_cloudtrail_logs.tar
  rm flaws_cloudtrail_logs.tar
fi

src="flaws_cloudtrail_logs/flaws_cloudtrail${FILE_NUM}.json.gz"
expected=$(zcat "$src" | jq '.Records | length')
echo "source events: $expected"

# Bulk format: one action line, then the event, for every record
zcat "$src" | jq -c '.Records[] | {"index":{}}, .' > "bulk${FILE_NUM}.ndjson"
rm -f part_*
split -l 10000 -d "bulk${FILE_NUM}.ndjson" part_

# Load once. Run through the enrich pipeline so sessionDurationSeconds exists.
for f in part_*; do
  echo -n "$f failed: "
  curl -k -s --netrc -H 'Content-Type: application/x-ndjson' \
    -X POST "$ES/$INDEX/_bulk?pipeline=cloudtrail-enrich" --data-binary @"$f" \
    | jq '[.items[].index.error | select(.)] | length'
done

curl -k -s --netrc -X POST "$ES/$INDEX/_refresh" > /dev/null
echo "index count: $(curl -k -s --netrc "$ES/$INDEX/_count" | jq '.count')"
echo "Check the index count against the source count before hunting."
