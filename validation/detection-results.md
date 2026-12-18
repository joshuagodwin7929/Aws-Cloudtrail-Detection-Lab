# Detection Validation Results

Each rule was tested the same way: predict the hit count from the hunt, run the compiled query in Kibana Discover (Lucene mode, time range 2017 to 2021), and compare. All times are UTC.

## Summary

| Rule | Predicted | Actual | What the hits were |
|---|---|---|---|
| EC2 launch in unapproved region | about 2,884 | 2,884 | Attacker launch attempts outside us-east-1 and us-west-2 |
| IAM credential report | about 1,855 after tuning | 1,855 | `user/backup` and `user/Level6` |
| STS session with extended duration | 4 | 4 | All four from the leaked `backup` key |
| EC2 very large instance type | 3,025 | 3,025 | Attacker launches of 8xlarge and up, 392 of them inside the approved regions |
| EBS snapshot made public or shared | at least 15, then at least 17 | 18 | 3 public shares by the owner, 15 failed attempts by the leaked key |

## Rule 1: EC2 launch in an unapproved region

[`aws_ec2_runinstances_unapproved_region.yml`](../rules/sigma/aws_ec2_runinstances_unapproved_region.yml) | T1535, T1496 | High

The approved regions are us-east-1 and us-west-2, the two regions the account used legitimately in the data. In a real job the cloud team would give me this list.

**Tag fix.** My first `sigma check` flagged `attack.defense-evasion` as an invalid tag. MITRE renamed TA0005 to Stealth, so I changed it to `attack.stealth`.

![sigma check tag issue](evidence/06-rule-1-unapproved-region/01-sigma-check-defense-evasion-tag-issue.png)
![sigma check clean](evidence/06-rule-1-unapproved-region/02-sigma-check-clean-with-stealth-tag.png)

**Test.** In the hunt, us-east-1 (7.8%) and us-west-2 (6.5%) were about 14% of the 3,366 `RunInstances` events, so I expected about 2,884 hits. My first run failed with a parse error because the search bar was still in KQL mode, and KQL doesn't understand the `\-` escapes Lucene uses. In Lucene mode: 2,884.

![KQL parse error](evidence/06-rule-1-unapproved-region/03-kql-mode-parse-error.png)
![2,884 hits](evidence/06-rule-1-unapproved-region/04-lucene-2884-hits.png)

The two owner launches from February 2017 are gone from the histogram, because both were in us-west-2.

**I kept failed attempts on purpose.** Every attacker `RunInstances` call in this data failed. A rule that dropped events with an `errorCode` would have stayed silent through the whole campaign.

**Blind spot.** 3,366 minus 2,884 leaves 482 launches inside the approved regions. 2 of them are the owner's, so 480 are attacker attempts this rule can't see. My first write-up said 482 attacker attempts. I only caught the mistake while building Rule 4. Rule 4 covers most of this blind spot.

## Rule 2: IAM credential report generated or retrieved

[`aws_iam_credential_report_generated.yml`](../rules/sigma/aws_iam_credential_report_generated.yml) | T1087.004 | Medium

**My first draft was broken.** I built it from Rule 1 and copied the region filter across. IAM is a global service and CloudTrail records it in us-east-1, so excluding us-east-1 would have removed every IAM event. `sigma check` would have passed it and it would never have alerted. I also only matched `GenerateCredentialReport`. `GetCredentialReport` is the call that actually downloads the report, so I added it.

![first draft](evidence/07-rule-2-credential-report/01-first-draft-copied-region-filter.png)
![corrected rule](evidence/07-rule-2-credential-report/02-corrected-rule-check-and-convert.png)

**First test: 1,859 hits,** 96.5% Generate and 3.5% Get.

![1,859 hits](evidence/07-rule-2-credential-report/03-1859-hits-all-us-east-1.png)
![Generate vs Get](evidence/07-rule-2-credential-report/04-generate-vs-get-split.png)

| Identity | Share | Verdict |
|---|---|---|
| `user/backup` | 94.8% | The leaked key |
| `user/Level6` | 4.9% | A second compromised user, a new finding |
| `assumed-role/Cloudsploit/cloudsploit_scan` | 0.2% | A security scanner. Legitimate |

![identities](evidence/07-rule-2-credential-report/05-identities-backup-level6-cloudsploit.png)

**Tuning out the scanner.** I filtered the CloudSploit role by its exact ARN. I kept the filter narrow on purpose: anyone who can assume an allow-listed role is invisible to the rule.

0.2% of 1,859 is about 4 events, so I expected about 1,855. I got 0.

![tuned filter](evidence/07-rule-2-credential-report/06-tuned-filter-convert.png)
![0 hits](evidence/07-rule-2-credential-report/07-text-field-filter-0-hits.png)

`userIdentity.arn` is a `text` field. Elasticsearch splits text into words, so the ARN became `arn`, `aws`, `sts` and so on, and `NOT (...)` excluded every event containing any of them. Against the `.keyword` field the result was 1,855, exactly 4 fewer.

![1,855 hits](evidence/07-rule-2-credential-report/08-keyword-field-1855-hits.png)

| Version | Hits |
|---|---|
| Before tuning | 1,859 |
| Tuned, `text` field | 0 (broken) |
| Tuned, `.keyword` field | 1,855 |

I didn't edit the rule to say `.keyword`. The rule keeps the CloudTrail field name, and my Sigma pipeline maps it, so every conversion gets it right.

![pipeline mapping](evidence/07-rule-2-credential-report/09-sigma-pipeline-keyword-mapping.png)

## Rule 3: STS session token with extended duration

[`aws_sts_long_session_token.yml`](../rules/sigma/aws_sts_long_session_token.yml) | T1550.001 | Medium

**Baseline first.** Before writing the rule I checked what normal looks like across all 89 `GetSessionToken` events:

| Duration requested | Count |
|---|---|
| 43200 (12 hours) | 39 |
| Not set (defaults to 12 hours) | 34 |
| 14400 (4 hours) | 11 |
| **129600 (36 hours, the maximum)** | **4** |
| 900 (15 minutes) | 1 |

| Identity | Count |
|---|---|
| root | 35 |
| user/backup | 33 |
| user/Level6 | 17 |
| assumed-role/SummitRouteAudit/audit | 2 |
| user/piper | 1 |
| assumed-role/flaws/i-aa2d3b42e5c6e801a | 1 |

![baseline](evidence/08-rule-3-long-session/01-getsessiontoken-baseline-durations.png)

82% of sessions are 12 hours or less. 36-hour sessions are rare, which makes them worth an alert.

**The text comparison problem.** `requestParameters` is `flattened`, so `durationSeconds` is stored as text. Elasticsearch refused an open-ended range on it. With both bounds, "greater than 43200" returned exactly one event: the 15-minute session. As text, `"900"` starts with 9, which sorts after 4. `"129600"` starts with 1, which sorts before it. The rule would have alerted on the safest session and missed every attacker one.

![range needs both bounds](evidence/08-rule-3-long-session/02-flattened-range-needs-both-bounds.png)
![text range matches 900](evidence/08-rule-3-long-session/03-text-range-matches-900-misses-129600.png)

**Fix.** I added a numeric `sessionDurationSeconds` field to the index, created the `cloudtrail-enrich` ingest pipeline to fill it, and ran it over the 89 existing events. The same comparison on the number returned 4 hits, all 129600.

![mapping](evidence/08-rule-3-long-session/04-numeric-field-mapping-added.png)
![ingest pipeline](evidence/08-rule-3-long-session/05-ingest-pipeline-created.png)
![update by query](evidence/08-rule-3-long-session/06-update-by-query-89-events.png)
![4 hits](evidence/08-rule-3-long-session/07-numeric-range-4-hits.png)

The rule uses the CloudTrail field `requestParameters.durationSeconds|gt: 43200`, and my Sigma pipeline maps it to `sessionDurationSeconds`.

![pipeline](evidence/08-rule-3-long-session/08-sigma-pipeline-duration-mapping.png)
![rule check and convert](evidence/08-rule-3-long-session/09-rule-check-and-convert.png)

**Test: 4 hits, as predicted.** All four came from `user/backup`.

![4 hits in Kibana](evidence/08-rule-3-long-session/10-kibana-4-hits.png)
![all from backup](evidence/08-rule-3-long-session/11-all-4-from-user-backup.png)
![source IPs](evidence/08-rule-3-long-session/12-two-source-ips.png)

| Time | Source IP | Session key issued |
|---|---|---|
| 9 Apr 2018, 03:42:38 | 206.253.241.255 | ASIAUAFHU71RXMFVTIUL |
| 9 Apr 2018, 12:16:30 | 206.253.241.255 | ASIAAC8W847301T6NWWK |
| 9 Apr 2018, 12:18:04 | 206.253.241.255 | ASIAAB8FM7ZTRAB5YXZT |
| 16 Apr 2018, 06:59:20 | 155.63.17.217 | ASIAGD2JRX0V6RJGWR59 (the cryptomining session) |

4 of 4 malicious. The rule also found a second attacker IP the hunt had missed.

**Following a new session key.** I pivoted on `ASIAUAFHU71RXMFVTIUL` and got 0 hits. To check my query wasn't the problem, I ran the same query on the known key `ASIAGD2JRX0V6RJGWR59` and got 5,399 hits. Then I searched all 20 raw files with `grep`. The key appears once, in file 00, in the response that created it.

![0 hits](evidence/08-rule-3-long-session/13-new-session-key-0-hits.png)
![control 5,399](evidence/08-rule-3-long-session/14-control-key-5399-hits.png)
![grep all files](evidence/08-rule-3-long-session/15-grep-all-20-files.png)

So the session has no logged activity. CloudTrail doesn't log S3 data reads by default, so that doesn't prove it was never used.

## Rule 4: EC2 very large instance type

[`aws_ec2_runinstances_large_instance_type.yml`](../rules/sigma/aws_ec2_runinstances_large_instance_type.yml) | T1496 | Medium

Rule 1 can't see the 480 attacker launch attempts inside us-east-1 and us-west-2. Before choosing a rule, I hunted which instance types were requested, and by whom.

**What was requested.** 3,366 launches, and the top four were some of the largest machines AWS sold: `c5.18xlarge` (827), `m5.24xlarge` (648), `x1.32xlarge` (632) and `x1e.32xlarge` (632), with 72 to 128 vCPUs each. Below them, almost every type from `.large` to `16xlarge` appears 16 to 20 times. That even spread looks like a script trying each type in turn.

![instance types](evidence/11-rule-4-large-instance/01-instance-types-all-launches.png)

**Who requested it.** `user/backup` made 3,364 of the launches. The owner (`root`) made 2, both `t2.micro`. Small types weren't a sign of the owner: the leaked key also launched `t1.micro` and `t2.micro`.

![by identity](evidence/11-rule-4-large-instance/02-launches-by-identity.png)
![root only t2.micro](evidence/11-rule-4-large-instance/03-root-only-two-t2-micro.png)

**Inside the approved regions.** 482 launches: the owner's 2 and 480 from the attacker. The four giants alone were 346 of the 480.

![approved regions](evidence/11-rule-4-large-instance/04-approved-regions-instance-types.png)

The counts on that list added up to 478, not 482. 4 launches had no `instanceType` at all. All 4 were made with the `backup` key in us-west-2, and all 4 failed. Three of them tried to start a machine from a disk snapshot. More on that in the [investigation report](../investigation/investigation-report.md). With no type requested, a size rule can't see them, and doesn't need to.

![four without type](evidence/11-rule-4-large-instance/05-four-launches-without-instance-type.png)

**Choosing the line.** For the 480 attacker attempts inside the approved regions:

| Alert on | Smallest machine | Caught | Missed |
|---|---|---|---|
| `8xlarge` and up | 32 vCPUs | 392 | 88 |
| `4xlarge` and up | 16 vCPUs | 411 | 69 |
| `2xlarge` and up | 8 vCPUs | 435 | 45 |

I chose `8xlarge` and up. Developers launch `2xlarge` and `4xlarge` machines every day, so a lower line would alert on normal work. A 32-vCPU machine is rare enough to deserve a look every time. The 88 it misses are mostly the small machines from the script's sweep, and Rule 1 still catches that same sweep in every other region.

**The field.** `instanceType` is inside the `flattened` `requestParameters` field, which compares values as text and broke Rule 3 at first. So before writing the rule I checked that a wildcard works on it. I predicted 3,025 hits across all regions and got 3,025.

![wildcard test](evidence/11-rule-4-large-instance/06-wildcard-test-3025.png)

**The rule.** `requestParameters.instanceType|endswith` with a list from `.8xlarge` to `.32xlarge`. The dot matters: `.8xlarge` doesn't match `c5.18xlarge`, so `.18xlarge` has its own entry. My terminal drew the pasted rule badly, so I checked the file's line count and checksum as well as running `sigma check`.

![sigma check](evidence/11-rule-4-large-instance/07-sigma-check-passed.png)
![checksum](evidence/11-rule-4-large-instance/08-rule-file-checksum.png)
![build](evidence/11-rule-4-large-instance/09-build-compiled-rule-4.png)

The compiled query matched 3,025, and the build changed none of the other three rules.

![compiled 3,025](evidence/11-rule-4-large-instance/10-compiled-query-3025-two-new-files.png)

**The blind spot.** Limited to us-east-1 and us-west-2, the compiled query matched 392, all from `user/backup`. Nothing from the owner.

![392](evidence/11-rule-4-large-instance/11-approved-regions-392-backup-only.png)

| | Attacker launch attempts |
|---|---|
| Rule 1 (outside the approved regions) | 2,884 |
| Rule 4 adds (8xlarge and up inside them) | 392 |
| **Caught by at least one rule** | **3,276 of 3,364 (97%)** |
| Missed | 88 small machines inside the approved regions |
| Owner launches alerted on | 0 |

## Rule 5: EBS snapshot made public or shared

[`aws_ec2_snapshot_shared.yml`](../rules/sigma/aws_ec2_snapshot_shared.yml) | T1537 | High

This rule came from following up the failed launches in the Rule 4 hunt that tried to attach snapshot `snap-83d15d668fb2941db`.

**312 events mention that snapshot.** I expected 2. The first one is `root` creating it on 28 February 2017, so it was the account's own snapshot.

![312 events](evidence/12-rule-5-snapshot-shared/01-snapshot-312-events-root-created-it.png)

**The owner made it public.** 9 minutes after creating it, `root` called `ModifySnapshotAttribute` and added `createVolumePermission` for `group: all`. Anyone with an AWS account could then make a disk from it in their own account, and this account's CloudTrail would record nothing.

![made public](evidence/12-rule-5-snapshot-shared/02-root-made-snapshot-public.png)

| Identity | Calls | What they did |
|---|---|---|
| `root` | 19, 0 failed | Created, tagged, made public, checked |
| `user/backup` | 289 | 134 calls to look at it, 10 failed. 155 calls to use or copy it, **all 155 failed** |
| `user/Level6` | 4, 0 failed | Checked its sharing settings |

![by identity](evidence/12-rule-5-snapshot-shared/03-snapshot-calls-by-identity.png)

The 155 failures don't mean the data was safe. The snapshot was already public, so nobody needed this account's key to copy it.

**Predicting the rule's hits.** I counted 15 `ModifySnapshotAttribute` calls on this snapshot, so I predicted at least 15 calls that made a snapshot public. I got 8, across four snapshots. `root` made **three** snapshots public, not one.

![8 public](evidence/12-rule-5-snapshot-shared/04-public-attempts-three-snapshots-by-root.png)

The other 10 calls on this snapshot used `userId` instead of `group: all`: attempts to share it with one AWS account, most likely the caller's own. 7 named outside accounts (5 different ones), 1 named this account, 1 named `123`, and 1 was empty. All failed. I've hidden the outside account IDs in the screenshot. They belong to other people and the repo doesn't need them.

![share attempts](evidence/12-rule-5-snapshot-shared/05-share-attempts-account-ids-redacted.png)

So the rule matches both forms: `group: all` (public) or any `userId` (shared with an account). The empty one shares nothing and shouldn't match. Prediction: at least 17. Result: 18, with `root` 3 (all succeeded) and `backup` 15 (all failed). My count of 17 only covered one snapshot.

![18 hits](evidence/12-rule-5-snapshot-shared/06-both-forms-18-hits.png)
![sigma check](evidence/12-rule-5-snapshot-shared/07-sigma-check-and-checksum.png)
![build](evidence/12-rule-5-snapshot-shared/08-build-compiled-18.png)

I kept failed attempts, like Rules 1 and 4. 15 refused attempts to share a snapshot is worth an analyst's time even though none worked.

## First live alert (Rule 3, 8 Dec 2026)

I deployed Rule 3 first, on its own. Settings now: [`kibana-rule.md`](kibana-rule.md).

![rules page before](evidence/09-live-alert/01-rules-page-4-ad-rules.png)
![create rule query](evidence/09-live-alert/02-create-rule-query.png)
![create rule actions](evidence/09-live-alert/03-create-rule-actions.png)
![five rules enabled](evidence/09-live-alert/04-five-rules-enabled.png)

The data is from 2018, so a rule looking at the last 5 minutes never sees it. To prove the alert path end to end, I replayed the real attacker event:

1. Pulled the 16 April 2018 `GetSessionToken` event (eventID `8df0091f-47aa-4c97-822a-7aa1a0020559`)
2. Set `eventTime` to the current time, prefixed the eventID with `replay-`, and added `labels.replay: true`
3. Indexed it through the `cloudtrail-enrich` pipeline

![pull event](evidence/09-live-alert/05-replay-pull-original-event.png)
![copy with current time](evidence/09-live-alert/06-replay-copy-with-current-time.png)
![indexed](evidence/09-live-alert/07-replay-event-indexed.png)

| Time (8 Dec 2026) | What happened |
|---|---|
| 14:59:45 | Replayed event's `eventTime`. Indexed seconds later |
| 15:01:20 | Rule alerted and the Server Log action wrote the alert |
| A few minutes later | Event left the 5-minute window and the alert showed as Recovered |

About 95 seconds from ingestion to alert, which fits a rule that runs every minute.

![alert recovered](evidence/09-live-alert/08-rule-alert-recovered.png)
![server log](evidence/09-live-alert/09-server-log-alert-fired.png)

My first check of the Kibana log found nothing, because I only searched the last 10 minutes and the alert had fired about 30 minutes earlier. Searching the last 2 hours found it.

Afterwards I deleted the replayed event by its `labels.replay` tag. The index went back to exactly 100,000 events.

![cleanup](evidence/09-live-alert/10-replay-event-cleaned-up.png)

## Live alerts: all three rules

On 11 December 2026 I deployed Rules 1 and 2 as live alerts and rebuilt Rule 3, then tested all three with replayed events. Settings: [`kibana-rule.md`](kibana-rule.md).

### The query language mistake

My first try at the credential report alert matched 25,028 documents over 4000 days instead of 1,855. I had typed the query in KQL, but the query bar was still set to Lucene from my Discover work. In Lucene, lowercase `and` and `not` are plain search words, so the query matched far too much.

![25,028 in the rule](evidence/10-all-rules-live/01-kql-query-matched-25028.png)
![25,028 in Discover](evidence/10-all-rules-live/02-discover-25028-hits-lucene-mode.png)

I switched every rule to Lucene and pasted in the compiled queries from `rules/elastic/`, so the alerts run exactly what CI checks. Test query over 4000 days then matched the Discover counts for all three.

![compiled queries](evidence/10-all-rules-live/03-compiled-lucene-queries.png)
![rule 1: 2,884](evidence/10-all-rules-live/04-rule-1-lucene-test-2884.png)
![rule 2: 1,855](evidence/10-all-rules-live/05-rule-2-lucene-test-1855.png)
![rule 3: 4](evidence/10-all-rules-live/06-rule-3-lucene-test-4.png)
![seven rules enabled](evidence/10-all-rules-live/07-seven-rules-enabled.png)

I also rebuilt the Rule 3 alert in Lucene. The original was written in KQL, and I can't tell now which language its query bar was in. It fired on the 8 December replay, but I never gave it an event that should stay quiet, so a query that matched too much would have looked the same. That's why this round has negative tests.

### Replay tests

I wrote [`../scripts/replay.sh`](../scripts/replay.sh) so each test is one command. Before starting, a search of the Kibana log showed no alerts.

![script check](evidence/10-all-rules-live/08-replay-script-syntax-ok.png)
![baseline](evidence/10-all-rules-live/09-baseline-no-alerts.png)

**Negative tests first.** Each one is a real event that looks like an attack but sits just outside the rule. All three were indexed at 17:41:25 UTC.

| Test | Replayed event | Why it should stay quiet |
|---|---|---|
| r1-negative | `RunInstances` in us-west-2 by root | Approved region |
| r2-negative | `GenerateCredentialReport` by the CloudSploit role | Tuned out scanner |
| r3-negative | `GetSessionToken` for 43200 seconds by root | Exactly 12 hours. The rule is greater than 43200 |

After more than 2 minutes, the log had no alerts. All three passed.

![negatives indexed](evidence/10-all-rules-live/10-negative-tests-indexed.png)
![no alerts](evidence/10-all-rules-live/11-negative-tests-no-alerts.png)

**Positive tests next.** Real attacker events, indexed at 17:48:54 to 17:48:55 UTC.

| Test | Replayed event | Alert |
|---|---|---|
| r1-positive | `RunInstances` in ca-central-1 by `user/backup` | 17:49:38 |
| r2-positive | `GenerateCredentialReport` by `user/Level6` | 17:49:38 |
| r3-positive | `GetSessionToken` for 129600 seconds by `user/backup` | 17:49:38 |

All three alerts fired about 43 seconds after the events went in.

![positives indexed](evidence/10-all-rules-live/12-positive-tests-indexed.png)
![three alerts](evidence/10-all-rules-live/13-three-alerts-fired.png)

| Rule | Negative | Positive |
|---|---|---|
| EC2 launch in unapproved region | ✅ No alert | ✅ Alert |
| IAM credential report | ✅ No alert | ✅ Alert |
| STS session with extended duration | ✅ No alert | ✅ Alert |

The r2-positive event also showed the access key behind `user/Level6`: `AKIA3Z2XBVUDFQ9TU4MD`. I've added it to the investigation report.

Cleanup deleted all 6 replayed events, and the index went back to exactly 100,000.

![cleanup](evidence/10-all-rules-live/14-cleanup-deleted-6.png)
![count](evidence/10-all-rules-live/15-count-back-to-100000.png)

## Live alert: Rule 4

Deployed on 14 December 2026 in Lucene mode, with the same settings as the other three. Test query over 4000 days: 3,025.

![test query](evidence/11-rule-4-large-instance/12-kibana-test-query-3025.png)
![Lucene](evidence/11-rule-4-large-instance/13-query-language-lucene.png)
![eight rules](evidence/11-rule-4-large-instance/14-eight-rules-enabled.png)

Both test events were inside an approved region, so Rule 1 should stay silent for both and only Rule 4 decides.

| Test | Replayed event | Indexed | Result |
|---|---|---|---|
| r4-negative | `RunInstances` for `c5.4xlarge` in us-east-1 by `user/backup` | 04:21:56 | ✅ No alert. Just under the line |
| r4-positive | `RunInstances` for `c5.18xlarge` in us-east-1 by `user/backup` | 04:35:01 | ✅ Rule 4 alerted at 04:35:44, 43 seconds later |

Rule 1 stayed silent for both, so the positive was caught by Rule 4 alone.

![negative indexed](evidence/11-rule-4-large-instance/15-negative-test-indexed.png)
![negative silent](evidence/11-rule-4-large-instance/16-negative-test-no-alerts.png)
![positive indexed](evidence/11-rule-4-large-instance/17-positive-test-indexed.png)
![alerts](evidence/11-rule-4-large-instance/18-setup-alert-and-positive-alert.png)
![rule 1 silent and cleanup](evidence/11-rule-4-large-instance/19-rule-1-silent-and-cleanup.png)

**Two timing mistakes.** I checked the negative test with a 5-minute log search when the event was already 6 minutes old. An alert would have been outside the search, so the silence proved nothing. A 20-minute search covering the whole period was clean. And I checked the positive test in the same minute I indexed it, before the rule had run. Searching again later found the alert.

**An alert at 04:08:31 that no test caused.** It came 13 minutes before the negative test. I had saved the rule once with the 4000-day test window still set, so its first run found the 2018 launches and alerted. After I set the window to 5 minutes it stayed quiet apart from the positive test. Now I set the real window before the first save.

Cleanup deleted the 2 test events, and the index went back to 100,000.

## Live alert: Rule 5

Deployed on 15 December 2026 in Lucene mode, with the same settings as the others. Test query over 4000 days: 18. This time I set the 5-minute window before the first save, and the log showed no alert on the 2018 data afterwards.

![test query](evidence/12-rule-5-snapshot-shared/09-kibana-test-query-18.png)
![nine rules](evidence/12-rule-5-snapshot-shared/10-nine-rules-enabled.png)
![baseline](evidence/12-rule-5-snapshot-shared/11-baseline-no-alert-after-save.png)

| Test | Replayed event | Result |
|---|---|---|
| r5-negative | `ModifySnapshotAttribute` on the same snapshot by `user/backup`, with an empty `add` that shares nothing. Indexed 12:42:30 | ✅ No alert |
| r5-positive | `root` making `snap-83d15d668fb2941db` public | ✅ Alerted at 12:46:46 |

![negative](evidence/12-rule-5-snapshot-shared/12-negative-test-no-alert.png)
![positive](evidence/12-rule-5-snapshot-shared/13-positive-alert-fired.png)

The log search after the positive covered 12:38 onwards, which includes the negative event, and showed only the one Rule 5 alert. I didn't save the positive event's exact `eventTime`, so I can't give the delay to the second. It was indexed after 12:44.

The index is back to 100,000 events.

![count](evidence/12-rule-5-snapshot-shared/14-count-back-to-100000.png)

