# Investigation Report: flaws.cloud CloudTrail

All times are UTC, which is what CloudTrail records and what my Kibana displays.

## Scope

| | |
|---|---|
| Data | flaws.cloud CloudTrail, file 00 of 20 |
| Events examined | 100,000 |
| Time span of file 00 | February 2017 to 17 April 2018 |
| AWS account | 811596193553 |
| Tools | Elastic Stack 8.12 (Discover, aggregations), `jq` and `grep` on the raw files |

Some IPs in the dataset are anonymised. The very first event, a root user `ListBuckets` from the S3 console, comes from `255.253.125.115`, which isn't a routable internet address ([evidence](../validation/evidence/02-raw-logs/01-jq-100000-records-first-event.png)). Any IP here would need checking before it went into a threat-intel lookup.

## Summary

A long-term access key for the IAM user `backup` was exposed and abused by hundreds of different actors between September 2017 and April 2018. One of them turned it into a 36-hour session key and tried to launch large EC2 instances across many regions, most likely for cryptomining. It failed: least privilege and account limits stopped every launch.

The cryptomining attempt was a symptom. The root cause was a long-term key that was exposed for at least 7 months and never rotated.

## 1. The cryptomining attempt

The histogram for `eventName : "RunInstances"` showed a large spike in April 2018.

| Finding | Value | Evidence |
|---|---|---|
| `RunInstances` events | 3,366 | [01](../validation/evidence/04-hunt-cryptomining/01-runinstances-source-ips.png) |
| From 155.63.17.217 | 82.9% | same |
| From 145.121.184.112 | 15.8% | same |
| Regions used | More than 10. The top 10 make up 70%, the rest is "Other" | [02](../validation/evidence/04-hunt-cryptomining/02-runinstances-regions.png) |
| Instance type requested | c5.18xlarge (72 vCPUs) | `errorMessage` |

A c5.18xlarge is one of the largest, most expensive instance types. Asking for several of them across every region, with someone else's keys, fits cryptomining (Resource Hijacking, T1496). Spraying regions also gets around per-region limits, and companies often don't watch regions they don't use (T1535).

**Did any launch succeed?** Success in CloudTrail means there is no `errorCode` field.

```
eventName : "RunInstances" and not errorCode : *
```

2 hits, both on 12 February 2017 in us-west-2, one instance each, about two hours apart. That is the same day as the root user's first activity in the data, more than a year before the attack. They look like the owner building the lab, not the attacker. ([03](../validation/evidence/04-hunt-cryptomining/03-runinstances-2-successful-owner-launches.png))

**Why the attack failed** ([04](../validation/evidence/04-hunt-cryptomining/04-runinstances-error-codes.png)):

| errorCode | Share | What stopped it |
|---|---|---|
| Client.InstanceLimitExceeded | 43.1% | Account instance limits |
| Client.UnauthorizedOperation | 33.1% | IAM least privilege |
| Client.Unsupported | 14.8% | Instance type not offered there |
| Server.InsufficientInstanceCapacity | 8.3% | AWS had no capacity |
| Invalid parameter errors | under 1% | Bugs in the attacker's script |

Least privilege is the real security control here. Account limits are a cost control. If this account had higher limits, almost half of these attempts might have worked.

## 2. Pivoting from the IP to the key

`sourceIPAddress : "155.63.17.217"` returned 5,444 events, all in April 2018.

| Field | Top values | Evidence |
|---|---|---|
| `userIdentity.accessKeyId` | `ASIAGD2JRX0V6RJGWR59` 99.2%, `AKIA01U43UX3RBRDXF4Q` 0.8% | [01](../validation/evidence/05-pivot-leaked-key/01-attacker-ip-access-keys.png) |
| `userIdentity.arn` | `user/backup` 100% | [02](../validation/evidence/05-pivot-leaked-key/02-attacker-ip-user-backup.png) |
| `eventName` | RunInstances 50.3%, DescribeInstances 36.2%, CreateDefaultVpc 11.9%, GetCallerIdentity 1.6% | [03](../validation/evidence/05-pivot-leaked-key/03-attacker-ip-event-names.png) |

`CreateDefaultVpc` is the script building a network in each new region so it can launch instances there.

Keys starting `AKIA` are long-term keys. Keys starting `ASIA` are temporary. The IP used the long-term key once, then the temporary key for everything else. The rare events show how ([04](../validation/evidence/05-pivot-leaked-key/04-getsessiontoken-then-key-tampering.png), [05](../validation/evidence/05-pivot-leaked-key/05-getsessiontoken-36-hour-session.png)):

| Time | Event | Key | Result |
|---|---|---|---|
| 16 Apr 2018, 06:59:20 | `GetSessionToken`, `durationSeconds: 129600` | AKIA01U43UX3RBRDXF4Q | Success. Issued `ASIAGD2JRX0V6RJGWR59`, expiring 17 Apr 18:59:20 |
| 06:59:21 | `DeleteAccessKey` | | AccessDenied |
| 06:59:21 | `ListAccessKeys` | | AccessDenied |
| 07:00:24 | `ListBuckets` | ASIAGD2JRX0V6RJGWR59 | Success |
| 17 Apr 2018, from 09:40 | `RunInstances`, thousands | ASIAGD2JRX0V6RJGWR59 | Mostly failed |

129,600 seconds is 36 hours, the maximum. The whole cryptomining attempt happened inside that window. If the owner had deleted the long-term key on 16 April, this session would have kept working until the evening of 17 April. Deleting a leaked key isn't enough: you also have to revoke the sessions already issued from it (T1550.001).

Three calls in one second, a Boto3 user agent and region spraying all point to an automated tool, not a person.

The key tampering was blocked: `backup` wasn't allowed to manage IAM keys. CloudTrail didn't record which key it tried to delete.

## 3. Scoping the leaked key

`userIdentity.accessKeyId : "AKIA01U43UX3RBRDXF4Q"` returned 18,884 events, over three times what 155.63.17.217 did.

Kibana's field panels showed 56 IPs and 93 user agents, but they say "Calculated from 5,000 sample records" ([08](../validation/evidence/05-pivot-leaked-key/08-field-stats-sample-56-ips.png), [09](../validation/evidence/05-pivot-leaked-key/09-field-stats-sample-93-agents.png)). For real numbers I ran an aggregation over all 18,884 events ([10](../validation/evidence/05-pivot-leaked-key/10-exact-scope-aggregation.png)):

| Metric | Sample (UI) | Exact (aggregation) |
|---|---|---|
| Distinct source IPs | 56 | **423** |
| Distinct user agents | 93 | **748** |
| First seen | | **2017-09-18 05:48:05** |
| Last seen | | **2018-04-17 09:40:51** |

The sample undercounted by about 8 times.

748 user agents covered Kali, macOS, Arch Linux, CentOS and Windows (WSL), with many Boto3 and AWS CLI versions ([06](../validation/evidence/05-pivot-leaked-key/06-leaked-key-user-agents.png)). That is many different people on many different machines, not one attacker.

What they did with it ([07](../validation/evidence/05-pivot-leaked-key/07-leaked-key-event-names.png), sampled):

| eventName | Share | Meaning |
|---|---|---|
| DescribeSpotPriceHistory | 35.7% | Checking cheap instance prices |
| GenerateCredentialReport | 32.2% | Listing every IAM user and their key and MFA status |
| DescribeSnapshots | 8.6% | Looking for disk snapshots with data in them |
| ListBuckets, GetBucketAcl | 3.2% | Looking for S3 data |
| DescribeDB* | about 3% | Looking for databases |

**Scoping statement:**

> Leaked access key AKIA01U43UX3RBRDXF4Q (IAM user `backup`) was used 18,884 times from 423 distinct IPs with 748 distinct client tools between 18 September 2017 and 17 April 2018. It was never rotated or revoked in that time. Scope is limited to the 100,000 of 1.9 million events I loaded.

## 4. What the detection rules found that the hunt didn't

Writing and testing the rules turned up things I hadn't been looking for. Details in [`../validation/detection-results.md`](../validation/detection-results.md).

- **A second compromised user.** The credential report rule fired for `user/Level6` as well as `user/backup`. The credential report event I replayed to test the live alert was made with Level6's access key `AKIA3Z2XBVUDFQ9TU4MD`.
- **A second attacker IP.** The long-session rule found three more 36-hour sessions on 9 April 2018, a week before the cryptomining, all requested with the `backup` key from 206.253.241.255. That IP never came up while I was following 155.63.17.217.
- **Public disk snapshots.** While building Rule 4, I found failed `RunInstances` calls that tried to attach snapshot `snap-83d15d668fb2941db` as a disk. Following it up showed the snapshot was the account's own: `root` created it on 28 February 2017 and made it public 9 minutes later. `root` made two more snapshots public as well. With the `backup` key, people made 289 calls about that one snapshot. All 155 attempts to use or copy it inside the account failed, and so did 15 attempts across the account's snapshots to make them public or share them with other AWS accounts. None of that mattered: a public snapshot can be copied from any AWS account, and the copy never shows up in this account's logs. Rule 5 detects it. Details in [`../validation/detection-results.md`](../validation/detection-results.md#rule-5-ebs-snapshot-made-public-or-shared).
- **A session key with no logged activity.** `ASIAUAFHU71RXMFVTIUL`, one of those three, has no activity in file 00. I searched all 20 raw files with `grep`: it appears once, in the response that created it.

## 5. Visibility gaps

- **S3 data events aren't logged.** CloudTrail records management events by default, not data events like `GetObject`. "No logged activity" for `ASIAUAFHU71RXMFVTIUL` isn't the same as "never used". It may have been used to read S3 data.
- **Partial data.** 1 of 20 files.
- **Anonymised IPs.** Some IPs in the dataset can't be enriched.
- **Copies of public snapshots.** Making a disk from a public snapshot happens in the copier's account. This account's CloudTrail shows the snapshot was public, not who copied it.

## 6. Response, if this were my account

1. Deactivate and delete `AKIA01U43UX3RBRDXF4Q` (`backup`) and `AKIA3Z2XBVUDFQ9TU4MD` (`Level6`), and check `Level6` for any other keys.
2. Revoke all active sessions for both users, for example with a deny policy on tokens issued before a set time. Deleting the key alone leaves the 36-hour sessions working.
3. Treat every `ASIA` key in the `GetSessionToken` responses as compromised.
4. Turn on S3 data event logging, then check what can still be checked.
5. Disable regions the account doesn't use.
6. Replace long-term keys with roles where possible, and rotate the rest.
7. Make the three public snapshots private, check for any other public snapshots or images, and assume whatever was on them has been copied.
