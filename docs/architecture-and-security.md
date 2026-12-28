# System architecture and security decisions

![Investigation architecture](assets/architecture.png)

## Logical design

| Component | Design decision |
|---|---|
| API and case identity | Typed alert and campaign contracts. Alert identity hashes the SID, type, normalized entity and UTC anchor; campaign identity also incorporates the evidence and collection scope. First-write snapshots retain the original investigation result on duplicate submissions. |
| Collection | Fixed SPL templates and index names, validated IP/hostname/PID, explicit event-time windows. Alert searches use a 15-minute lookback and up to five-minute forward context. Campaign searches accept a historical interval of up to 48 hours and a bounded traffic closure margin. |
| FortiGate normalization | Correlation fields persist as consistent case-local aliases. Raw commands, request payloads and private infrastructure identifiers are omitted from the published campaign projection. Original raw row hashes preserve source-reference continuity. |
| Session correlation | Device, VDOM, session, source tuple, translated destination/port, policy and observed lifetime jointly constrain association. Multiple compatible records are flagged rather than forcing a join. |
| Endpoint context | Same-host PID, preceding creation and compatible image establish candidate parent context; PID alone is not unique. ProcessGuid is required for stronger attribution where available. |
| Evidence and reporting | Campaign returns a source projection, associated and unresolved evidence, detection results and chronological records. Alert cases record query scope, evidence, features, priority and coverage gaps. |
| Collection limits | Incoming request cap of 64 KiB, alert result cap of 1,000 plus sentinel, campaign cap of 5,000 per source, connection/read timeouts. Search warnings and truncation remain visible. |
| Persistence | SQLite retains first-write case snapshots; concurrent duplicate requests may execute multiple searches but only one completed snapshot is retained. |

## Security model

- Splunk integration uses HTTPS with certificate validation enabled by default and supports an explicitly configured trusted CA. The isolated loopback integration-test exception is disabled by default and must never be enabled for remote transport.
- Bearer authentication protects campaign submission and stored case retrieval. A separately enabled loopback webhook compatibility mode is local-only, not identity authentication; it must not be used behind a reverse proxy or exposed to a network.
- Least-privilege SIEM credentials, authenticated relay, TLS termination, access controls, retention limits, job quotas and audit logging are required for an operational deployment. The provided development entry point binds to loopback.
- Case storage may contain sensitive evidence in live alert investigations. Database files and raw event exports are excluded from publication. Campaign projections are sanitized, but must still be reviewed according to applicable data-sharing policies.
- The service provides analyst recommendations and does not execute automated blocking, containment or remote commands.

## Operating boundaries

The implementation supports synchronous investigation or a durable single-host queue with separate workers, bounded pending capacity, expiring leases and retry backoff. It uses local SQLite and first-write case retention. It does not provide a global worker deadline, distributed broker or tamper-evident forensic storage. Event retention, late arrival, parser coverage and result caps affect evidence completeness. Endpoint, application and vulnerability telemetry are necessary to verify the impact of detected exploit attempts.

## Extension design

The deterministic feature contract supports future behavioral analytics. A valid model-evaluation pipeline would require representative baseline telemetry, independently reviewed labels, chronological train/test separation before preprocessing, grouped incident splits, comparison against the rule baseline and metrics suited to imbalanced security data (precision, recall, PR-AUC and alerts per endpoint-day). The evaluation pipeline is implemented; representative baseline telemetry and independent labels remain required before publishing operational performance measurements.
