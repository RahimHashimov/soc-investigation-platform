# Behavioral anomaly detection methodology

The analytics module implements an Isolation Forest experiment against a deterministic robust-deviation comparator. Both operate on entity-hour firewall traffic features rather than vendor alert severity, signatures or risk scores.

| Feature | Meaning |
|---|---|
| total_events | Count of selected terminal or denied traffic records in the hour |
| distinct_destinations | Destination diversity |
| distinct_ports | Port diversity |
| denied_events | Denied policy or blocked UTM records |
| sent_bytes | Sum of reported terminal/denied-record sent counters |
| received_bytes | Sum of reported terminal/denied-record received counters |

The [replay feature extraction](../detection-rules/fortigate-hourly-behavior-replay.spl) matches the operator-executed query used for the four historical exports: raw-field extraction, LAN/DMZ source roles, selected terminal/denied actions, one-hour bins. It does not enforce the `subtype=forward` constraint or mandatory field completeness at the raw-event level; the aggregate CSV contract is checked separately. The [stricter variant](../detection-rules/fortigate-hourly-behavior.spl) adds those controls but has not been validated against the same source window. Terminal duplicate records can still bias aggregates; check uniqueness and accounting semantics on the source before analysis. No zero-filled silent periods are inferred. Baseline readiness requires approximately seven days, at least 72 observed hourly bins, 200 rows and adequate chronological partition sizes.

```bash
python -m pip install -r requirements-ml.txt
python -m tools.audit_behavior --csv private-logs/hourly-baseline.csv --out data/behavior-audit.json
python -m tools.evaluate_behavior --csv private-logs/batch-01.csv private-logs/batch-02.csv private-logs/batch-03.csv private-logs/batch-04.csv --out data/behavior.json
```

The input contract is `_time,entity,total_events,distinct_destinations,distinct_ports,denied_events,sent_bytes,received_bytes` with optional independently reviewed binary `label` (0 benign, 1 incident). Keep the original export private. Only case-local aliases are emitted in the ranked output; raw entity labels are not included.

## Chronological validation

- Training: first 60% of distinct hours; calibration: next 20%; test: final 20%. Identical hours cannot straddle partitions.
- When independent labels exist, train and calibrate only on benign-labeled records. Otherwise the historical data may contain attacks and cannot establish a trusted benign baseline.
- Isolation Forest uses log-transformed nonnegative traffic features, fixed seed and 200 trees. The comparator evaluates robust median-deviation distance fitted on training rows. Both thresholds are calibrated using the same quantile (99th percentile by default) on the held-out calibration partition and fixed for the test partition.
- Report held-out alert fractions, alert volume per observed entity-day and ranked anomalies. Precision, recall and average precision are calculated only if independent binary labels include both classes in the held-out test partition. An unsupervised anomaly ranking is not a classification of attacks. Threshold ties can produce no flags; this is reported honestly.
- For a stronger deployment study, obtain multiple weeks, independent incident labels, capture continuity and drift checks; compare feature cohorts by asset role and separate campaigns across splits when grouping labels is available.

## Evaluation status

The implementation is exercised through controlled functional fixtures, including chronological splits, invalid data rejection and metric gating, and has now been fitted and evaluated on a separate multi-day operator-exported firewall dataset. The 190-record incident case is not part of this training data. No independent ground-truth labels were provided; accuracy, precision, recall and attack detection performance remain unmeasured.

### Observed firewall feature export — December 23–24, 2026

The [sanitized baseline audit](../evidence/behavior/baseline-audit.json) was generated from a separate operator-exported CSV using the audit CLI above. The original source SHA-256 is retained for private reproducibility and entity IPs are excluded.

| Observed metric | Result |
|---|---:|
| Entity-hour rows | 425 |
| Unique entities | 23 |
| Distinct observed hour bins | 25 |
| Elapsed time between hour bins | 24 hours |
| Reported traffic event count | 68,333 |
| Reported denied/blocked event count | 31,612 |
| Invalid counts, missing values or duplicate entity/hour keys | 0 |

Sixteen entities were represented in every observed hour; one was represented in a single hour. The export exceeds the minimum row count but fails both duration and observed-hour requirements. No independent labels were provided. The evaluation correctly rejects the input before fitting a model. This audit validates the CSV contract and scope, not the underlying completeness of all firewall logging, deduplication of original session records, or the accuracy of anomaly detection.

### Chronological holdout experiment — December 11–23, 2026 (exclusive end)

![Chronological evaluation and entity novelty](assets/behavioral-evaluation.png)

Four adjacent 72-hour exports were collected in the Splunk UI in CET and converted to UTC by the evaluator. The time windows do not overlap. The original source SHA-256 values, source row counts, date bounds, package versions, fixed seed, thresholds and ranked results are retained in the [executed evaluation report](../evidence/behavior/holdout-evaluation.json). No raw entity identifiers, source CSVs or fitted estimator are published.

| Dataset quality | Observed |
|---|---:|
| Firewall traffic records represented | 965,194 |
| Reported denied/blocked records | 536,625 |
| Entity-hour feature observations | 4,841 |
| Unique entities | 29 |
| Hourly bins / missing hourly bins | 288 / 0 |
| Missing feature values / duplicate entity-hour keys | 0 / 0 |
| Fit / calibration / test observations | 2,840 / 967 / 1,034 |

Both methods were fit on the earliest 172 observed hours, calibrated on the next 58 and tested on the last 58. The temporal holdout includes some repeated entities; it is not an independent-entity dataset. The calibration quantile was fixed at 0.99 for both methods. Neither test partition nor its outcomes determined the thresholds.

| Held-out outcome | Isolation Forest | Robust median-deviation |
|---|---:|---:|
| Threshold | 0.664225 | 2,172.34 |
| Calibration flags (967 rows) | 10 | 10 |
| Test flags (1,034 rows) | 27 | 7 |
| Test alert rate | 2.61% | 0.68% |
| Flagged entities | 7 | 2 |
| Alerts per observed UTC entity-day (75 denominators) | 0.36 | 0.0933 |

Seven rows were flagged by both methods, 20 only by Isolation Forest, none only by the statistical baseline, and 1,007 by neither. The results quantify review workload and agreement, not relative detection accuracy.

**Cold-start observation:** 60 held-out rows came from entities absent from the fitting partition. Isolation Forest flagged 17 of these (28.33%), versus 10 of 974 rows for previously seen entities (1.03%). The higher rate is consistent with novelty or changed traffic populations, not evidence of maliciousness. The entity identifier itself is not a model feature. Asset inventory and role-specific baselines, an explicit handling path for newly observed assets, and analyst-reviewed labels are warranted before automatic escalation.

The highest-ranked held-out observation was also flagged by the statistical comparator. Its source entity had no fitting rows. The strongest contextual shifts relative to the pooled fit median were received bytes, sent bytes and denied event count. A ranking review record includes the anonymous entity reference, event hour, scores, both flag decisions and three signed log2 ratios of (value + 1)/(training median + 1). The reference uses the entity's own fit median when at least 24 observations are available; otherwise it uses the pooled fit median. These are descriptive comparisons, not model feature attribution or causal evidence. Review sanctioned traffic roles, application context, destination identities, authentication and independent endpoint evidence before determining disposition.

Regenerate the chart from the public summary:

```bash
python -m pip install -r requirements-report.txt
python -m tools.render_behavior_report --json evidence/behavior/holdout-evaluation.json --out docs/assets/behavioral-evaluation.png
```

The numerical report is reproducible with the four retained private CSVs and pinned ML dependencies. The public regression suite does not require the private CSVs. The observed traffic counts are selected records, not deduplicated sessions, independent incidents or malicious events.

## Analyst follow-through

The anonymous review queue routes all 27 flagged rows by fitting history (17 new, four limited, six established). The highest-ranked candidate was investigated with a bounded second Splunk traffic query; [six of six features reconcile](anomaly-review.md). This is same-source feature validation, not an independent incident label.
