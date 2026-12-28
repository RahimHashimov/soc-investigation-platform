# Validation and evidence provenance

## Evidence sets

| Dataset | Provenance and role | Published representation |
|---|---|---|
| FortiGate investigation | Three Splunk UTM and traffic exports, 190 records | Normalized records, SHA-256 references to original raw event text, case report and chronology |
| Network regression | Controlled eight-row development dataset using documentation-range source IP addresses | `examples/network_events.csv`, expected output in `tests/expected/` |
| Endpoint regression | Sanitized five-record Windows Security 4688 extract; manually normalized | `examples/endpoint_events.json`, expected output in `tests/expected/` |
| Behavioral evaluation | Four 72-hour Splunk feature exports (4,841 entity-hours) | Sanitized aggregate evaluation, ranks, source hashes and chart; original CSVs private |

The flagship investigation uses exported network telemetry; the smaller inputs are explicitly scoped to functional regression. Endpoint identifiers are replaced and command-line detail is abbreviated; the extract is not suitable for behavioral baseline training or original command-line-length analysis. The source exports contain no independently established host-compromise labels. Public case output does not attribute events to an employer, customer or production incident.

## Regression strategy

| Area | Acceptance behavior |
|---|---|
| FortiGate correlation | Check device/VDOM/session together with source, translated destination/port, policy, protocol and event lifetime. Reject reused or mismatched identities. Preserve unmatched and ambiguous records. |
| Control outcome | Distinguish IPS/UTM enforcement from traffic session lifecycle. Flag contradictory control records. |
| Accounting | Group multiple cumulative traffic snapshots by session; do not sum overlapping snapshots. Exclude unrelated DNS evidence. |
| Endpoint context | Validate event time and PID, preserve parent-link uncertainty and avoid unsupported causal claims. |
| API | Validate schema, authentication, payload limits, duplicate case handling and persistence. |
| REST transport | Verify bounded search, timeouts, certificate policy, failure propagation and response handling with isolated HTTP tests. |
| Determinism | Regenerate campaign JSON, timeline CSV and reference regression outputs; compare with checked-in results. |

**Execution record:** 89 tests passed locally on Python 3.12. The test suite requires no external SIEM connectivity. CI configuration targets Python 3.11 and 3.12; remote execution has not yet been observed.

```bash
python -m pytest -q
python -m tools.replay_cases --out data/replay
python -m tools.fortigate_campaign --normalized evidence/fortigate/normalized.json --out data/fortigate
```

## Integration acceptance criteria

- Verify FortiGate and Windows field extraction and index mapping on the connected SIEM.
- Validate SPL results against a fixed historical interval and independently compare evidence references and count denominators.
- Confirm scheduled detection delivery, duplicate handling, ingestion-lag tolerance and response behavior under upstream failure.
- Review rule thresholds against labeled normal and suspicious behavior; record exceptions and false-positive drivers.
- Corroborate endpoint process lineage with ProcessGuid when available and application impact with independent telemetry.

The current release is validated through offline replay and isolated API/connector tests. Live operation of the upgraded SPL and collection path, operational precision/recall, MTTD and time savings are not established. The FortiGate case narrative and its specific evidence limitations are documented in [the investigation report](fortigate-campaign.md).

## Extended release checks

- NetworkX graph replay: 240 nodes, 550 edges, 56 session associations and two disconnected components.
- Queue: concurrent claims, duplicate submissions, retry delays, stale-lease fencing, capacity limit and worker-to-case-to-metrics workflow.
- Reputation: provider validation, private-address refusal, consent gate, cache expiry, 429 and malformed responses; no external indicator submission.
- Behavioral analytics: chronological partition validation and independent label metric gating on controlled unit fixtures; executed on 4,841 rows from four contiguous exports; 1,034 temporal holdout rows, 27 and 7 flag decisions; independent labels unavailable. The highest-ranked candidate has an actual grouped Splunk pivot with 6/6 feature reconciliation.
- Transport: ephemeral loopback HTTPS test against a simulated protocol endpoint. Certificate verification is enforced; no live SPL execution is implied.
- Raw field extraction: Python regex concordance over all 190 original records (ten fields per record; zero mismatches). Splunk runtime validation pending.
- Operator-executed notable/risk target search returned zero; the initial hourly behavior search also returned zero. A revised raw-extraction variant produced 425 entity-hour rows for 24 hours; readiness checks rejected model fitting. Four later runs of the checked-in replay variant supplied 288 hourly bins and passed readiness. The stricter forward/field completeness variant and live REST collection remain pending.
- Actual local Gunicorn HTTP and independent worker process acceptance: 16 concurrent submissions, 12 unique jobs, four duplicates, 12 retrievable cases, persisted state after restart and one new completed job. Replay backend, not live Splunk.
- Container and monitoring service configuration are provided but image build/runtime could not be exercised here.

See [runtime acceptance](runtime-acceptance.md) and [behavioral candidate review](anomaly-review.md) for the corresponding executed evidence and remaining live checks.
