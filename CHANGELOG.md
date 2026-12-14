# Changelog

## [v0.3.0] - 2026-12-14
### Added
- Rule 4, EC2 very large instance type (8xlarge and up, T1496), tested
  against a predicted 3,025 hits. It covers 392 of the 480 attacker launch
  attempts inside the approved regions that Rule 1 can't see.
- Rule 4 live Kibana alert with negative and positive replay tests, both
  passed. Rule 1 stayed silent for both.
- Investigation finding: failed attempts in October 2017 and February 2018
  to launch a machine from a disk snapshot.
- Evidence screenshots in `validation/evidence/11-rule-4-large-instance/`.

### Fixed
- Rule 1 blind spot count: 480 attacker attempts, not 482. The 482 included
  the owner's 2 launches.

## [v0.2.0] - 2026-12-11
### Added
- Rules 1 and 2 deployed as live Kibana alerts. All three alerts now run the
  compiled Lucene queries from `rules/elastic/`.
- `scripts/replay.sh` to replay a real event with the current time, and to
  delete all replayed events.
- Negative and positive replay tests for all three alerts: 6 of 6 passed.
- `user/Level6` access key `AKIA3Z2XBVUDFQ9TU4MD` in the investigation report.
- Evidence screenshots in `validation/evidence/10-all-rules-live/`.

### Fixed
- Alert query language. A KQL query typed into a Lucene query bar matched
  25,028 events instead of 1,855.
- Rule 3 alert rebuilt in Lucene and tested both ways. The first version was
  only tested with an event that should alert.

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
