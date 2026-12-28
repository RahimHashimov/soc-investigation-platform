# Detection engineering

| Rule | Purpose | Required data | Expected triage |
|---|---|---|---|
| network-high-severity-allowed | Prioritize reported high-severity activity not denied by network control | security index, normalized fields | Check whether traffic reached the destination and whether exploitation succeeded |
| windows-privileged-user-writable | Identify elevated execution of a binary under a user-writable path | Windows 4688, normalized process fields | Validate publisher, ancestry, installer/update context and user intent |

Validation status: Python investigation regressions are verified; the campaign/network/endpoint SPL definitions remain pending live acceptance validation; the behavioral replay variant has four operator-executed historical feature exports.

**Scheduling:** run every five minutes, aligned non-overlapping windows; assess ingestion lag and add intentional overlap plus entity/time deduplication if necessary. Splunk's native webhook supplies its first result row; configure per-result triggering and verify delivery for multiple entities against the deployed Splunk version, or use a custom adapter that iterates results. Preserve numeric `_time` in the webhook. Do not schedule historical all-time searches.

**ATT&CK:** user-writable paths plus elevation are suspicious context, not proof of privilege escalation. Do not infer a technique or exploitation from a path alone. Review a process's evidence before assigning ATT&CK.

**Negative controls:** legitimate Edge Update running SYSTEM from Program Files should not match the endpoint rule; blocked high-severity traffic should not match the network rule. Validate both in Splunk. Legitimate installers running from Downloads may match the endpoint rule; review signature, ancestry and change context before suppression.

## FortiGate campaign detection definitions

- `fortigate-distributed-rce.spl`: count repeated RCE signature events and distinct sources per device, VDOM, destination and signature. Offline Python FG-COR-001 yields one candidate with 29 detections across 21 sources. SPL execution is pending live acceptance validation.
- `fortigate-session-review.spl`: initial search for missing or inconsistent IPS/traffic summaries. This is a coarse review query; the Python engine further checks NAT target, port, session lifetime and candidate uniqueness. Do not equate traffic `action=close` with IPS enforcement; inspect `utmaction`.

- `fortigate-hourly-behavior.spl`: explicit raw-field extraction for internal/DMZ terminal or denied traffic, hourly entity features, input for the chronological behavioral evaluation pipeline. Stricter forward-only feature variant; live export validation pending.
- `fortigate-hourly-behavior-replay.spl`: operator-executed variant used for the four 72-hour historical CSV exports; does not enforce the stricter subtype or raw-field completeness filters. See the [measured behavioral evaluation](../docs/behavioral-analytics.md).
