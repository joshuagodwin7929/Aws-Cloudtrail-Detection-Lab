# Kibana Alert Rule

Rule 3 is deployed as a live Kibana alert on my Elastic Stack 8.12. Rules 1 and 2 are tested queries but not yet deployed as alerts.

## AWS STS Session Token Requested With Extended Duration

| Setting | Value |
|---|---|
| Rule type | Elasticsearch query |
| Tags | `aws`, `cloudtrail`, `T1550.001` |
| Query type | KQL or Lucene |
| Data view | `flaws-cloudtrail` (time field `eventTime`) |
| Condition | `count()` over all documents IS ABOVE 0 |
| Time window | Last 5 minutes |
| Check every | 1 minute |
| Exclude matches from previous runs | On |
| Action | Server Log, for each alert, on status changes |

Query (KQL, same logic as [`../rules/elastic/aws_sts_long_session_token.lucene`](../rules/elastic/aws_sts_long_session_token.lucene)):

```
eventSource:"sts.amazonaws.com" and eventName:"GetSessionToken" and sessionDurationSeconds > 43200
```

Server Log message:

```
ALERT: Long-lived STS session (>12h) requested. Rule: {{rule.name}}
```

"Exclude matches from previous runs" stops the same event raising a new alert every minute while it's inside the window.

## Requirements

- The `sessionDurationSeconds` field must exist as a number. The `cloudtrail-enrich` ingest pipeline creates it. Without it the rule never matches.
- Kibana alerting needs `XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY` set. I set it in my `docker-compose.yml` when I built the AD lab rules.

## Replay test

The dataset is from 2018, so the rule only fires on a replayed event:

```bash
# 1. Pull the real attacker event
curl -k -s --netrc -H 'Content-Type: application/json' \
  "https://localhost:9200/flaws-cloudtrail/_search" -d '{
  "size": 1,
  "query": { "term": { "eventID.keyword": "8df0091f-47aa-4c97-822a-7aa1a0020559" } }
}' | jq '.hits.hits[0]._source' > replay_event.json

# 2. Give it the current time and a replay tag
jq --arg now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  '.eventTime = $now | .eventID = "replay-" + .eventID | .labels = {replay: true}' \
  replay_event.json > replay_now.json

# 3. Index it through the enrich pipeline
curl -k -s --netrc -X POST -H 'Content-Type: application/json' \
  "https://localhost:9200/flaws-cloudtrail/_doc?pipeline=cloudtrail-enrich&refresh=true" \
  --data-binary @replay_now.json

# 4. After 1 to 2 minutes, check the alert
docker compose logs kibana --since 2h | grep -i "extended duration"

# 5. Clean up
curl -k -s --netrc -X POST -H 'Content-Type: application/json' \
  "https://localhost:9200/flaws-cloudtrail/_delete_by_query?refresh=true" -d '{
  "query": { "term": { "labels.replay": true } }
}'
```

I keep the Elasticsearch credentials in `~/.netrc` (mode 600) on the lab VM, which is why the commands use `--netrc`. In production I'd use an API key with limited rights instead.
