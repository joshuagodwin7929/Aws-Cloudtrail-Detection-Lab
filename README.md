# Aws-Cloudtrail-Detection-Lab

![Validate Sigma rules](https://github.com/joshuagodwin7929/Aws-Cloudtrail-Detection-Lab/actions/workflows/validate-rules.yml/badge.svg)

By OKUNNUWA JOSHUA GODWIN | [LinkedIn](https://www.linkedin.com/in/okunnuwa-joshua-godwin)

I loaded real AWS CloudTrail logs from an attacked account into my Elastic SIEM, hunted through them to reconstruct what happened, then turned what I found into five Sigma detections. I tested each rule against the data with a predicted hit count, then deployed all five as live Kibana alerts and tested each with a replayed attacker event and a replayed event that should stay quiet.

The logs are the public [flaws.cloud CloudTrail dataset](https://summitroute.com/downloads/flaws_cloudtrail_logs.tar) from Summit Route: 1.9 million events from a deliberately vulnerable AWS account that people attacked for over three years. flaws.cloud is a hacking challenge, so its credentials were meant to be found. The pattern it leaves is the same as a real key leaked on public GitHub: many unrelated people abusing one key.

If you only read one file, read the investigation: [`investigation/investigation-report.md`](investigation/investigation-report.md).

## Results

| What | Result |
|---|---|
| Events loaded | 100,000 (file 00 of 20) |
| Root cause | A long-term IAM access key exposed for at least 7 months and never rotated |
| Scope of the leaked key | 18,884 API calls from 423 distinct IPs and 748 distinct client tools |
| Cryptomining attempt | 3,366 `RunInstances` calls, almost all in April 2018. 0 attacker instances launched |
| Detections | 5 Sigma rules, each tested against a predicted hit count |
| Live alerts | All 5 rules live. 10 of 10 replay tests passed: 5 alerts on the events they target, 0 on lookalike events |
| Cryptomining coverage | Rules 1 and 4 together catch 3,276 of 3,364 attacker launch attempts (97%), with 0 owner launches |
| Data exposure | The owner made 3 disk snapshots public. The leaked key tried 15 times to make snapshots public or share them with other accounts, and failed every time |

| Rule | ATT&CK | Hits on the data | Validation |
|---|---|---|---|
| [`aws_ec2_runinstances_unapproved_region.yml`](rules/sigma/aws_ec2_runinstances_unapproved_region.yml) | [T1535](https://attack.mitre.org/techniques/T1535/), [T1496](https://attack.mitre.org/techniques/T1496/) | 2,884 | ✅ Matched prediction, owner launches excluded. ✅ Live replay tests passed |
| [`aws_iam_credential_report_generated.yml`](rules/sigma/aws_iam_credential_report_generated.yml) | [T1087.004](https://attack.mitre.org/techniques/T1087/004/) | 1,855 | ✅ Found two compromised users, scanner tuned out. ✅ Live replay tests passed |
| [`aws_sts_long_session_token.yml`](rules/sigma/aws_sts_long_session_token.yml) | [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | 4 | ✅ 4 of 4 malicious. ✅ Live replay tests passed |
| [`aws_ec2_runinstances_large_instance_type.yml`](rules/sigma/aws_ec2_runinstances_large_instance_type.yml) | [T1496](https://attack.mitre.org/techniques/T1496/) | 3,025 | ✅ Matched prediction. Covers 392 of Rule 1's 480 missed attempts. ✅ Live replay tests passed |
| [`aws_ec2_snapshot_shared.yml`](rules/sigma/aws_ec2_snapshot_shared.yml) | [T1537](https://attack.mitre.org/techniques/T1537/) | 18 | ✅ 3 public shares by the owner, 15 failed share attempts by the leaked key. ✅ Live replay tests passed |

Per-rule detail and evidence: [`validation/detection-results.md`](validation/detection-results.md).

## What I got wrong first, and how I found it

Every one of these passed `sigma check`. Only comparing real results against a number I predicted first exposed them.

1. **Elasticsearch guessed a field type and rejected events.** It saw an early `apiVersion` value like `2006-03-01`, decided the field was a date, then rejected later values like `2016_11_25`. I turned off `date_detection` and mapped the field myself.
2. **I loaded the data twice.** The count came back as 199,902 instead of 100,000. I only caught it because I compared the count against the source file. I deleted the index and loaded once.
3. **I copied a region filter into a rule where it made no sense.** My first draft of the credential report rule excluded us-east-1. IAM is a global service and CloudTrail records it in us-east-1, so the rule would never have fired.
4. **My filter matched everything instead of 4 events.** I filtered out a scanner role by its ARN on a `text` field. Elasticsearch splits text fields into words, so `NOT (arn ...)` excluded every event that contained "arn" or "aws". Expected about 1,855 hits, got 0. The fix was the `.keyword` field, mapped in my Sigma pipeline.
5. **"Greater than 12 hours" caught the safest session and missed the attacker.** The session duration sits inside a `flattened` field, so its values compare as text. As text, `"900"` is greater than `"43200"` and `"129600"` is smaller. I added an ingest pipeline that copies the value into a real number field.
6. **MITRE renamed a tactic.** `sigma check` flagged `attack.defense-evasion` as invalid. TA0005 is now Stealth, so the tag is `attack.stealth`.
7. **I nearly concluded the alert never fired.** My first log search covered the last 10 minutes, and the alert had fired 30 minutes earlier. Widening the window found it.
8. **My alert query ran in the wrong language.** In the Kibana rule, "KQL or Lucene" is the rule type, and the query bar keeps whichever language you used last. Mine was on Lucene, so my KQL `and` and `not` were treated as search words. The credential report alert matched 25,028 events instead of 1,855, with no warning. Now every alert runs the compiled `.lucene` query in Lucene mode.
9. **My first live alert only proved half of what it needed to.** It fired on an attacker event, but I never showed it stays quiet on a normal one. I rebuilt it and tested every rule both ways.
10. **I miscounted the blind spot.** I wrote that 482 attacker launch attempts were inside the approved regions. 2 of the 482 were the owner's, so it was 480. I found it while hunting for Rule 4, when the numbers didn't add up.
11. **I saved an alert with its test window.** I saved Rule 4 once with the 4000-day window I use for Test query. Its first run alerted on the 2018 data. Now I set the 5-minute window before the first save.
12. **I only predicted one way of sharing a snapshot.** I expected at least 15 events that made a snapshot public and got 8. The other attempts shared it with specific AWS accounts instead, which uses a different field. The rule now catches both.

The main thing I took from this: a rule that passes validation can still be completely broken. Predict the number, run it, compare.

## What I can't tell you yet

- **What one of the attacker's session keys did.** A second attacker IP minted a 36-hour session key that has no logged activity anywhere in the 1.9 million events. CloudTrail doesn't record S3 data reads (`GetObject`) by default, so I can't rule out that it was used to download data.
- **Anything outside file 00.** I loaded 100,000 of 1.9 million events. "First seen" in this repo means first seen in the data I loaded.
- **Who copied the public snapshots.** Copying a public snapshot happens in the copier's own AWS account, so this account's CloudTrail never sees it. The logs show the snapshots were public, not who took them.
- **How these rules behave on a real account.** This is one account with no normal business traffic to compare against.

## What I built

### Lab

Elastic Stack 8.12 on Docker Compose, on my `siem-lab` Ubuntu 22.04 VM. It's the same SIEM that runs my four Active Directory alert rules, so it now watches both my AD lab and this cloud data.

Getting the data in took some fixing first. The VM's disk was 91% full, which is past the point where Elasticsearch stops placing new data. VMware wouldn't expand the disk because the VM had a snapshot, so I added a second 40 GB disk and joined it to the root volume with LVM (`pvcreate`, `vgextend`, `lvextend -r`), taking `/` from 18 GB to 58 GB without losing anything. The dataset download then failed on DNS, because the VM uses my domain controller as its only DNS server and the DC was off. Details: [`validation/lab-setup-notes.md`](validation/lab-setup-notes.md).

### Ingestion

CloudTrail files hold events in a `Records` array. I converted them to bulk format with `jq`, split them into 20 chunks of 5,000 events, and loaded them through the `_bulk` API. The index template in [`pipelines/elasticsearch/`](pipelines/elasticsearch/) maps the fields that matter as `keyword`, turns off date guessing, and stores `requestParameters` and `responseElements` as `flattened`, because their structure is different for every AWS API. The commands are in [`scripts/load_flaws.sh`](scripts/load_flaws.sh).

### Detections

The Sigma rules use real CloudTrail field names, so they're portable. My pipeline in [`pipelines/sigma/flaws_elk.yml`](pipelines/sigma/flaws_elk.yml) maps them to my Elastic index: identity fields to `.keyword`, and the session duration to the numeric field my ingest pipeline creates.

```
Sigma rule  +  lab pipeline  ->  sigma convert  ->  predict hits  ->  run in Kibana  ->  compare
```

### Live alerts

All five rules run in Kibana every minute over a 5-minute window. Because the dataset is from 2018, a live rule would never see it. So [`scripts/replay.sh`](scripts/replay.sh) copies a real event, gives it the current time and a `labels.replay` tag, and indexes it again.

I tested each rule twice. First a negative test: a real event that looks like the attack but sits just outside the rule, like a launch in an approved region or a session of exactly 12 hours. None of the five alerted. Then a positive test with the real event each rule targets. All five alerted, four of them about 43 seconds later. Afterwards I deleted every test event. Rule settings: [`validation/kibana-rule.md`](validation/kibana-rule.md).

## Repo layout

```
investigation/
  investigation-report.md        The hunt: what happened, scope, root cause
rules/sigma/                     Sigma rules (the source of truth)
rules/elastic/                   Compiled Lucene queries, built by scripts/build.sh
pipelines/sigma/                 Field mapping for my Elastic index
pipelines/elasticsearch/         Index template and ingest pipeline
scripts/build.sh                 Compiles the rules, or checks them for drift
scripts/load_flaws.sh            Downloads and loads the dataset
scripts/replay.sh                Replays an event with the current time to test an alert
validation/
  detection-results.md           Per-rule results and evidence
  kibana-rule.md                 The live Kibana alert rules
  lab-setup-notes.md             Disk, DNS and ingestion problems I fixed
  evidence/                      Screenshots, one folder per stage
.github/workflows/               CI that validates every rule on each push
CHANGELOG.md                     Version history
```

## How to reproduce

### Prerequisites

- Elastic Stack 8.x with Kibana alerting enabled
- At least 5 GB of free disk on the Elasticsearch host
- `jq`, `curl`, and `sigma-cli` with the Elasticsearch backend

### Steps

1. **Create the index template and ingest pipeline** from [`pipelines/elasticsearch/`](pipelines/elasticsearch/).
2. **Load the data** with [`scripts/load_flaws.sh`](scripts/load_flaws.sh). Check the count is exactly 100,000 before going further.
3. **Build the queries:**
   ```bash
   pip install sigma-cli pySigma-backend-elasticsearch
   scripts/build.sh          # write the compiled files
   scripts/build.sh --check  # check for drift, as CI does
   ```
4. **Run each query in Discover in Lucene mode** with the time range set to 2017 to 2021. Compare against the hit counts above.
5. **To test the live alerts,** create the rules in [`validation/kibana-rule.md`](validation/kibana-rule.md), set the query language to Lucene, and replay events with `scripts/replay.sh` as described there.

## Next steps

1. Load the other 19 files and re-run all five rules.
2. Repeat this with my own AWS account: CloudTrail, GuardDuty, Athena and EventBridge, with Stratus Red Team generating the attacks.

## Credits

The flaws.cloud dataset is by Scott Piper (Summit Route). Sigma and pySigma are by the Sigma project. Everything else in this repo is my own work on my own lab.
