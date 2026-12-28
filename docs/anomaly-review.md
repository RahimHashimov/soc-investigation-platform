# Behavioral candidate review: traffic-volume outlier

The highest-scoring held-out candidate (ENTITY-00009) was reviewed at the
traffic aggregation level using a second bounded Splunk search. The source
was absent from the model's training partition. This is a new-asset review,
not an incident classification.

| Scope | Value |
|---|---|
| Event hour | 2026-12-21 12:00–13:00 UTC |
| Source telemetry | FortiGate traffic, selected terminal/denied actions |
| Model score | 0.749046 |
| Calibrated threshold | 0.664225 |
| Statistical comparator | Also flagged |
| Fitting observations for entity | 0 |
| Pivot grouped rows | 245 |
| Disposition | Unreviewed; independent evidence required |

## Reconciliation: observed vs. ML feature row

| Feature | Original observation | Second search | Difference |
|---|---:|---:|---:|
| Total selected records | 1,367 | 1,367 | 0 |
| Distinct destinations | 187 | 187 | 0 |
| Distinct destination ports | 4 | 4 | 0 |
| Denied/blocked records | 86 | 86 | 0 |
| Reported sent bytes | 45,903,494 | 45,903,494 | 0 |
| Reported received bytes | 1,919,090,234 | 1,919,090,234 | 0 |

All six features reconciled. The 245 grouped rows have no missing fields or
duplicate group keys. These are two queries against the same underlying
telemetry, **not two independent security sources**. The private source
CSV's SHA-256, feature differences, per-port/action/role totals and
destination concentration are recorded in the
[sanitized audit](../evidence/behavior/candidate-pivot-audit.json).

| Destination port | Records | Sent bytes | Received bytes |
|---|---:|---:|---:|
| 80 | 137 | 18,122,509 | 846,777,772 |
| 443 | 1,144 | 27,780,985 | 1,072,312,462 |
| 137 | 81 | 0 | 0 |
| 138 | 5 | 0 | 0 |

The 1,281 WAN-role records are on ports 80/443 and account for all reported
byte counters; the 86 deny records have undefined destination role,
ports 137/138 and zero reported bytes. Port numbers suggest web and
NetBIOS-associated activity, respectively, but do not prove application
protocol, intent or content. The largest destination accounts for 25.15%
of received bytes; the top five account for 90.81%. UTM action is unknown
for 1,361 of the 1,367 records; six report allow. Unknown is not equivalent
to allow, and traffic lifecycle actions such as close or reset are not
IPS verdicts. The volume is predominantly received, and the reported
counters are not deduplicated session or payload byte measurements.

**Assessment:** High-volume web-port traffic from a previously unobserved
entity warrants contextual review. The evidence neither confirms compromise
nor establishes benign business activity. It also does not establish data
exfiltration. Asset inventory/role, application or proxy activity, and
independent endpoint or authentication telemetry are needed for a disposition.
No incident or benign label is assigned, and no new accuracy metric is
computed from this single candidate. A representative independently reviewed
sample of flagged and non-flagged holdout rows would be required for meaningful
precision and recall assessment.

## Session-level context and counter accounting

The next investigation step compared broader application-context statistics
against the exact terminal/denied-action feature population. The five largest
received-byte destinations were identical in both exports, but the broader
query included additional lifecycle records for one destination.

| Accounting scope | Records | Reported received bytes |
|---|---:|---:|
| Five destinations, original feature scope | 89 | 1,742,659,988 |
| Five destinations, broader application query | 93 | 2,058,458,391 |
| Differing destination, original terminal records | 5 | 316,258,201 |
| Differing destination, additional `accept` records | 4 | 315,798,403 |
| Differing destination, broader sum | 9 | 632,056,604 |

Each of the four additional `accept` records shares a session identifier
with a subsequent `client-rst` record in the scoped source/destination query.
The earlier counters and durations do not exceed the later observations.
This supports interpreting the earlier records as cumulative snapshots, not
separate transfers. The selected terminal population reproduces the original
feature value exactly. Device/VDOM and endpoint identifiers were not included
in this lifecycle projection; session identity is therefore scoped to the
operator's bounded query, not established globally. This finding does not
establish that every other session in the ML dataset is deduplicated.

All five application-context rows report unknown application and FQDN,
and an unscanned application category. HTTP/HTTPS is a service label, not
process attribution. A separate SSL inspection pivot found six informational
records (FortiGate log ID 1700062307). All six matched a terminal traffic
record using device, VDOM, session ID, source, destination and port; the SSL
observations fell within the matched session lifetimes (6–9 seconds before
termination). Their traffic outcome was client reset with UTM allow.

The observed hostname matched a published [Trend Micro Apex One Smart
Feedback service endpoint](https://docs.trendmicro.com/en-us/documentation/article/apex-central-as-a-service-online-help-apex-one-as-a-servic)
for all six SSL records. This is a plausible service explanation, **not**
an independently verified endpoint process, certificate or benign verdict.
The six sessions account for only 348,989 reported sent bytes and 19,068
reported received bytes (about 0.001% of the candidate's received-byte total).
They do not explain the high-volume outlier. Independent application, DNS,
proxy or endpoint evidence remains necessary for attribution and disposition.

The [session context audit](../evidence/behavior/session-context-audit.json)
records aggregate findings and hashes of five private source projections. Its
validator refuses inconsistent counters, ambiguous associations, timestamp
scope violations, and mismatched source projections. Reproduce in a private
workspace with the same bounded exports:

```bash
python -m tools.audit_session_context --pivot private-logs/pivot.csv --application private-logs/application.csv --lifecycle private-logs/lifecycle.csv --ssl private-logs/ssl.csv --paired private-logs/paired.csv --review private/anomaly-review.json --out data/session-context-audit.json
```

The application projection covers only the five destinations ranked by the
original pivot; the lifecycle projection covers the single differing
destination and includes `_time`, `sid`, `act`, `role`, `duration`,
`received`. The paired projection includes device and VDOM, flow endpoints,
port, event source, action, UTM action, counters and duration. All are limited
to the same candidate hour. The actual private CSVs are not distributed.

## Cross-source endpoint correlation

The subsequent [XDR context investigation](xdr-context.md) adds exact OAT-to-Workbench UUID associations and historical alert-state reconciliation. It does not establish process-to-firewall-flow causality or a final incident disposition.

## Reproducible private investigation

The model preserves all 27 Isolation Forest flags in its anonymous review
queue: 17 new assets, four limited-history assets (1–23 fit observations),
six established assets (at least 24 fit observations). This policy routes all
flags, not just high-scoring ones, without suppressing new or limited-history
entities. It is not a detection-accuracy improvement claim.

Generate the scoped **private** SPL pivot for a selected ranked candidate
using the same source files in the original order:

```bash
python -m tools.prepare_candidate_review --csv private-logs/batch-01.csv private-logs/batch-02.csv private-logs/batch-03.csv private-logs/batch-04.csv --report evidence/behavior/holdout-evaluation.json --rank 1 --out private/anomaly-review.json
```

The generator verifies the original source manifest and the unique entity-hour
row, validates the IP, fixes the one-hour query window, and creates a local
review file. It refuses to overwrite an existing review. The file includes
the original entity identifier and must never be published. Run its SPL only
against an authorized SIEM, export grouped statistics, then reconcile:

```bash
python -m tools.audit_candidate_pivot --csv private-logs/pivot.csv --review private/anomaly-review.json --out data/candidate-pivot-audit.json
```

The audit emits counts, differences and aggregate distributions, not
destination identities. Missing counters, duplicate grouping keys and
invalid values are rejected rather than silently interpreted.
