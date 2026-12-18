# Kibana Alert Rules

All five rules are deployed as live Kibana alerts on my Elastic Stack 8.12, next to my four AD lab rules. Each one was tested with a replayed event that should alert and one that should not.

## Shared settings

| Setting | Value |
|---|---|
| Rule type | Elasticsearch query |
| Query type | KQL or Lucene, with the query bar language set to **Lucene** |
| Data view | `flaws-cloudtrail` (time field `eventTime`) |
| Condition | `count()` over all documents IS ABOVE 0 |
| Time window | Last 5 minutes |
| Check every | 1 minute |
| Exclude matches from previous runs | On |
| Action | Server Log, for each alert, on status changes |

"Exclude matches from previous runs" stops the same event raising a new alert every minute while it's inside the window.

## The rules

Each query is pasted as is from [`../rules/elastic/`](../rules/elastic/), the files `scripts/build.sh` compiles from the Sigma rules.

| Kibana rule name | Query file | Server Log message |
|---|---|---|
| AWS EC2 Instance Launch in Unapproved Region | [`aws_ec2_runinstances_unapproved_region.lucene`](../rules/elastic/aws_ec2_runinstances_unapproved_region.lucene) | `ALERT: EC2 launch in unapproved region. Rule: {{rule.name}}` |
| AWS IAM Credential Report Generated or Retrieved | [`aws_iam_credential_report_generated.lucene`](../rules/elastic/aws_iam_credential_report_generated.lucene) | `ALERT: IAM credential report generated or retrieved. Rule: {{rule.name}}` |
| AWS STS Session Token Requested With Extended Duration | [`aws_sts_long_session_token.lucene`](../rules/elastic/aws_sts_long_session_token.lucene) | `ALERT: Long-lived STS session (>12h) requested. Rule: {{rule.name}}` |
| AWS EC2 Very Large Instance Type Launched | [`aws_ec2_runinstances_large_instance_type.lucene`](../rules/elastic/aws_ec2_runinstances_large_instance_type.lucene) | `ALERT: Very large EC2 instance requested. Rule: {{rule.name}}` |
| AWS EBS Snapshot Made Public or Shared With Another Account | [`aws_ec2_snapshot_shared.lucene`](../rules/elastic/aws_ec2_snapshot_shared.lucene) | `ALERT: EBS snapshot made public or shared. Rule: {{rule.name}}` |

Before saving each rule, I set the window to 4000 days and pressed Test query. The counts matched my predictions: 2,884, 1,855, 4, 3,025 and 18. Then I set the window back to 5 minutes.

**Set the real window before the first save.** I once saved Rule 4 with the 4000-day test window still set. Its first run found every 2018 launch and raised an alert on old data.

## Watch the query language

"KQL or Lucene" is the name of the rule type. It doesn't mean the query bar accepts both. The language is a separate setting under the filter icon next to the query bar, and Kibana remembers the last one you used.

I typed the credential report rule in KQL while the bar was still in Lucene mode from my Discover work. In Lucene, lowercase `and`, `or` and `not` aren't operators, just words to search for. Test query returned 25,028 documents instead of 1,855. Nothing warned me. I only caught it because I knew the number to expect.

The fix was to use the compiled `.lucene` file for every rule and set the language to Lucene on purpose.

## Requirements

- The `sessionDurationSeconds` field must exist as a number. The `cloudtrail-enrich` ingest pipeline creates it. Without it the session token rule never matches.
- Kibana alerting needs `XPACK_ENCRYPTEDSAVEDOBJECTS_ENCRYPTIONKEY` set. I set it in my `docker-compose.yml` when I built the AD lab rules.

## Replay testing

The dataset is from 2018, so a rule that looks at the last 5 minutes never sees it. [`../scripts/replay.sh`](../scripts/replay.sh) copies a real event, gives it the current time, and tags it with `labels.replay: true` and the test name:

```bash
# Index a copy of the event the query finds
scripts/replay.sh <test-name> '<Elasticsearch query>'

# Example: the real attacker GetSessionToken event
scripts/replay.sh r3-positive '{"term":{"eventID.keyword":"8df0091f-47aa-4c97-822a-7aa1a0020559"}}'

# After 1 to 2 minutes, check for alerts
cd ~/elk-stack && docker compose logs kibana --since 5m | grep "ALERT:"

# Delete every replayed event
scripts/replay.sh cleanup
```

The script never picks an event that is already a replay, and runs new events through the `cloudtrail-enrich` pipeline like the original load.

Run negative tests first and wait for silence, then the positive tests. If you run them together, a positive alert can hide a negative test that should have stayed quiet.

Make the log search cover the whole time since the event was indexed. A 5-minute search run 6 minutes later can't see an alert that fired in the first minute.

Results: [`detection-results.md`](detection-results.md#live-alerts-all-three-rules) and [Rule 4](detection-results.md#live-alert-rule-4) and [Rule 5](detection-results.md#live-alert-rule-5).

I keep the Elasticsearch credentials in `~/.netrc` (mode 600) on the lab VM, which is why the commands use `--netrc`. In production I'd use an API key with limited rights instead.
