# Changelog

## [v0.1.0] - 2026-12-09
### Added
- Investigation of flaws.cloud CloudTrail file 00 (100,000 events): an
  April 2018 cryptomining attempt, the leaked `backup` access key behind it,
  and its scope (18,884 calls, 423 IPs, 748 user agents, 7 months).
- Three Sigma rules, each tested against a predicted hit count:
  EC2 launch in an unapproved region (T1535, T1496), IAM credential report
  generated or retrieved (T1087.004), and STS session token with extended
  duration (T1550.001).
- Lab Sigma pipeline mapping identity fields to `.keyword` and the session
  duration to a numeric field.
- Elasticsearch index template and `cloudtrail-enrich` ingest pipeline.
- Compiled Lucene queries, `scripts/build.sh`, and CI that runs
  `sigma check` and a drift check on every push.
- Live Kibana alert for the session token rule, validated with a replayed
  attacker event (alert about 95 seconds after ingestion).
- Evidence screenshots for every stage, from lab prep to the live alert.
