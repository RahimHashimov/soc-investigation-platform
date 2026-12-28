# XDR correlation: endpoint detections and Workbench case lifecycle

## Scope and evidence

A historical firewall-volume outlier (21 December 2026, 12:00–13:00 UTC)
was investigated through operator-executed Splunk searches for the same
source IP and hour. The OAT search explicitly filtered the nested endpoint
IP list; the Workbench search matched the IP in the indexed event and the
analysis then associated records by exact OAT event UUID. The original
projection's `endpoint_ref` hash was blank in all 22 rows. Although the
prior field inventory reported one distinct endpoint GUID, the projected
hash cannot independently verify it. This is recorded as incomplete identity
validation, not silently imputed.

| Evidence level | Raw rows | Distinct objects | Repeated rows |
|---|---:|---:|---:|
| OAT event–detection pairs | 22 | 16 | 6 |
| OAT event UUIDs | 22 | 3 | — |
| High-severity OAT pairs | 9 | 3 | 6 |
| Workbench alert snapshot versions | 16 | 12 | 4 |
| Workbench alert IDs | 16 | 4 | — |
| Incident references in latest snapshots | 4 alerts | 1 | — |

All three OAT event UUIDs were referenced in the four latest Workbench alert
snapshots. No unmatched references were observed among these snapshots.
Eight earlier Workbench rows had no incident ID; the latest versions of
all four alerts report the same incident ID. The observed case status is
Open, investigation status New, and investigation result No Findings.
These are recorded vendor states, not an analyst's final disposition.

| Endpoint event (UTC) | OAT pairs | Workbench alerts | Model category | Alert score |
|---|---:|---:|---|---:|
| 12:02:55.600 | 12 | 1 | PowerShell download cradle | 57 |
| 12:09:14.695 | 2 | 2 | Possible credential dumping (AMSI and heuristic) | 63 |
| 12:30:02.700 | 2 | 1 | Possible credential dumping (AMSI) | 63 |

All three events reference Windows PowerShell, one executable SHA-256 and
three distinct process IDs. The source reports the Microsoft Windows signer
and a valid signature. The first event includes an Atomic Red Team indicator;
that supports a simulation hypothesis but does not establish authorization or
exclude other activity. The OAT export includes 15 distinct ATT&CK technique
identifiers across 14 filter IDs. The Workbench-created timestamps are
231.305–428.305 seconds after the corresponding OAT events. These are
observed event-to-alert creation intervals, not a measured incident-response
SLA or detection latency benchmark across the estate.

**Assessment:** elevated endpoint alerts contemporaneous with the network
outlier justify investigation. A signed executable can be misused, and the
possible credential-dumping detections do not establish that credentials were
accessed or exfiltrated. The exact UUID links establish associations within the
same XDR platform; they are not independent validation of detection accuracy.
The specific PowerShell process has not been linked to the large firewall
flows by socket/flow evidence. The simulation hypothesis remains unverified.
The anomaly label and ML evaluation are unchanged.

## Reproducible correlation

The module accepts two private, time-bounded Splunk projections, normalizes
repeated multivalue cells and offset-equivalent timestamps, deduplicates OAT
records by `(event UUID, filter ID)`, and compares Workbench snapshots by
`(alert ID, updated timestamp)`. It validates repeated event metadata, rejects
conflicting versions, keeps distinct historical snapshots, sorts updates by
vendor update time, and reports unknown event references rather than joining
by temporal proximity. Scope gaps such as missing endpoint references are
explicit. The public output contains only case-local aliases, recognized
model categories, controlled severity/status values, timestamps, technique
identifiers, counts and source-file digests. Source UUIDs, alert IDs, process
IDs, hashes, hostnames, raw command lines and endpoint GUIDs are not exported.

```bash
python -m tools.audit_xdr_context --oat private-logs/oat.csv --workbench private-logs/workbench.csv --review private/anomaly-review.json --out data/xdr-context-audit.json
python -m unittest discover -s tests -p test_xdr_review.py -v
```

[Measured audit output](../evidence/behavior/xdr-context-audit.json).
Four targeted regression tests exercise repeated snapshots, conflicting
metadata, out-of-window records, malformed values, missing identity,
unmatched references, ordering and public-output privacy. The original CSVs
are not distributed. The module is an offline audit of operator-executed
exports, not a live XDR API integration.
