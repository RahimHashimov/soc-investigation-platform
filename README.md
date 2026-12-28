# SOC Investigation Platform

**Security automation, detection engineering and evidence-correlation for Splunk SIEM.**

Independent cybersecurity engineering project by **Rahim Hashimov**. An investigation service that translates SIEM detections into traceable case records by collecting bounded telemetry, correlating entities and sessions, assessing security control outcomes and preserving findings for analyst review.

[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)

`Python 3.11+` · `Flask` · `Splunk REST API` · `FortiGate IPS` · `Trend Micro Vision One` · `Windows Security` · `SQLite` · `NetworkX` · `scikit-learn` · `Prometheus` · `pytest`

## v6.0 release candidate — endpoint evidence and ticket automation

Extends the existing v5.2 investigations, behavioral analytics and durable case infrastructure with a bounded historical Sysmon investigation, process-guid correlation, typed IOC candidates and a local analyst ticket journal. Independent offline review of the imported archive matched the user's Splunk IOC export: **2,497 events, 36 process creations, 5 corroborated parent-child links, 28 distinct candidates and 47 IOC observations**.

[Incident ticket and findings](docs/malware-incident-ticket.md) · [Endpoint integration and troubleshooting](docs/malware-endpoint-integration.md) · [API walkthrough and acceptance](docs/malware-api-walkthrough.md) · [Evidence validation](evidence/malware/archive-audit.json)

The investigation uses historical malware-execution telemetry imported into the lab, not a live infection. Case snapshots are first-write immutable; authenticated analyst notes, status updates and explicitly authorized provider observations are appended separately in SQLite. No live provider reputation result, production incident response, live REST acceptance or external ITSM integration is claimed. Seven offline core tests passed; the HTTP/full-regression tests and live connection remain pending local acceptance.

## Featured investigation | DMZ web-service threat activity

![FortiGate network investigation](docs/assets/fortigate-campaign.png)

Analysis of 190 records exported from Splunk across FortiGate UTM and traffic telemetry. The investigation correlates IPS detections with corresponding traffic summaries, resolves destination NAT, validates session lifetime, reconstructs the event chronology and assesses server-originated network activity.

| Evidence metric | Observed result |
|---|---:|
| IPS detections / distinct sources | 57 / 40 |
| Critical / high severity signatures | 32 / 1 |
| Corroborated dropped IPS + blocked UTM outcomes | 56 |
| IPS-to-traffic association coverage | 98.25% (56/57) |
| ThinkPHP RCE signature detections / sources | 29 / 21 |
| Server-originated traffic records / sessions | 19 / 9 |
| Server-originated WAN rows in export | 0 |
| DNS records excluded from unrelated asset | 58 |

**Key finding:** the traffic lifecycle action and IPS security disposition differ. A recorded connection close is not an allowed threat; 56 associated traffic records report `utmaction=block`. The remaining scanner event is an evidence gap, not an indication of policy bypass. Host compromise is undetermined without application and endpoint corroboration.

[Case report and incident-response handoff](docs/fortigate-campaign.md) · [Investigation findings (JSON)](evidence/fortigate/campaign.json) · [Event timeline (CSV)](evidence/fortigate/timeline.csv) · [Sanitized source projection](evidence/fortigate/normalized.json)

## Evidence graph and extended engineering

The normalized investigation is also represented as a **240-node, 550-edge** evidence graph with 56 validated session associations and two separate components. The DNS records remain disconnected from the DMZ investigation rather than being joined by time alone. [Graph data](evidence/graph/graph.json) · [GraphML](evidence/graph/graph.graphml) · [Graph summary](evidence/graph/graph_summary.json).

| Capability | Implementation / validation |
|---|---|
| Evidence graph | NetworkX, deterministic graph derived from the captured dataset; reviewed supplemental source mappings supported |
| Threat intelligence | Opt-in VirusTotal and AbuseIPDB IP reputation, TTL cache, request/response validation and quota handling; isolated tests, no live provider observation claimed |
| Background processing | Durable single-host job queue; concurrent transactional claims, retry backoff, lease expiry and fenced completion; worker integration tests |
| ML analytics | Isolation Forest vs robust-deviation comparator, temporal training/calibration/test split and label-gated evaluation; executed on 4,841 real entity-hour observations; 1,034 held-out rows, label-based metrics unavailable |
| Operations | Actual local Gunicorn HTTP + separate worker and restart acceptance passed; Docker/Prometheus/Grafana runtime pending |
| Transport validation | Actual loopback TLS and simulated export protocol acceptance/rejection; bounded live Splunk REST acceptance CLI provided, real endpoint pending |

[Extended engineering and operations](docs/engineering-release.md) · [Behavioral evaluation methodology](docs/behavioral-analytics.md) · [Real telemetry readiness audit](evidence/behavior/baseline-audit.json) · [Measured holdout results](evidence/behavior/holdout-evaluation.json)

## Behavioral anomaly detection | historical firewall telemetry

![Holdout anomaly evaluation](docs/assets/behavioral-evaluation.png)

Four Splunk feature exports represented **965,194 selected firewall records, 4,841 entity-hours and 29 network entities** across 12 days. The two chronological models were calibrated without held-out data; Isolation Forest flagged 27 of 1,034 test rows, compared with seven for median deviation. Seventeen of the Isolation Forest flags concerned previously unseen entities, motivating explicit cold-start handling and asset-role baselining. These are anomaly candidates, not independently labeled incident detections. A subsequent one-hour Splunk traffic pivot reconciled **all six features** of the highest-ranked candidate, with 245 grouped rows and no duplicate keys. A subsequent session-context audit reconciled four earlier cumulative counter snapshots and six SSL/traffic associations. The SSL-associated traffic contributed only about 0.001% of the candidate’s received bytes. No malicious/benign disposition has been assigned.

[Experiment design and measured outcomes](docs/behavioral-analytics.md) · [Candidate review and 6/6 feature reconciliation](docs/anomaly-review.md) · [Session context audit](evidence/behavior/session-context-audit.json) · [Executed runtime acceptance and live REST procedure](docs/runtime-acceptance.md)

## XDR context | endpoint-to-Workbench evidence correlation

A subsequent bounded Splunk investigation correlated **22 OAT records and 16 Workbench records**. Exact event UUID matching reduced the OAT export to three underlying events and 16 event–detection pairs; four unique Workbench alerts (12 distinct snapshot versions) reference all three events and share one incident ID in their latest snapshots. The observed endpoint detections include PowerShell download and possible credential-dumping indicators, including an Atomic Red Team indicator. The original hashed endpoint identifier was missing; IP-scoped OAT selection and exact event-to-alert associations are documented separately from incomplete endpoint-GUID validation. Neither the network-to-process causal link, successful credential dumping, nor authorization of simulation activity has been established.

[Case correlation and validation](docs/xdr-context.md) · [Measured XDR audit](evidence/behavior/xdr-context-audit.json)

## Architecture

![Security investigation service architecture](docs/assets/architecture.png)

| Engineering capability | Implementation |
|---|---|
| Evidence acquisition | Fixed SPL templates, explicit event-time boundaries, result limits and TLS-aware Splunk REST connector |
| Normalization | FortiGate key/value parser, consistent case-local identifiers, source-row references and hashes |
| Correlation | Device, VDOM, session, source tuple, firewall policy, translated destination/port and lifetime validation |
| Detection engineering | Versioned SPL definitions and deterministic, evidence-linked campaign detections |
| Traffic analysis | Deduplicated session accounting, control outcome comparison, outbound scope and evidence gaps |
| Endpoint context | Windows 4688 process ancestry, integrity context and conservative PID-based association |
| Case management | Authenticated API, first-write case snapshots, duplicate handling, SQLite persistence |
| Reliability | Validation, failure-path coverage, deterministic replay and CI regression workflow |

[Architecture and security decisions](docs/architecture-and-security.md) · [Detection specifications](detection-rules/README.md) · [Integration reference](docs/fortigate-integration.md)

## Validation and reproducibility

89 automated tests passed on Python 3.12 for the prior release. The session-context extension passed two additional unittest methods (including 11 invalid-input subcases) and reproduced the measured accounting and SSL results from the private exports. The XDR extension passed four additional unittest methods (including 13 invalid-input subcases) and reproduced its measured output byte-for-byte from private exports. The full regression suite has not been rerun after these extensions. The suite covers actual export replay, DNAT-aware session matching, ambiguous and reused identifiers, conflicting IPS/traffic actions, API authorization, TLS handling, input validation, persistence and upstream search failures. Checked-in campaign results and chronological evidence reproduce deterministically. Small controlled network and endpoint samples are retained under the test suite as regression references, not featured incident case studies.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m tools.fortigate_campaign --normalized evidence/fortigate/normalized.json --out data/fortigate
python -m tools.replay_cases --out data/replay
python -m tools.investigation_graph --normalized evidence/fortigate/normalized.json --out data/graph
```

The GitHub Actions definition specifies tests on Python 3.11 and 3.12 with evidence comparison; remote CI execution is pending. The campaign dataset is based on exported telemetry; the operator-executed behavioral feature replay has real CSV evidence; live execution of the upgraded REST integration and other SPL rules remains an acceptance-validation item. Association coverage is a data-quality metric, not a measure of attack prevention, detection accuracy or model performance.

[Validation methodology and provenance](docs/validation.md)

## API contract

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Service liveness |
| POST | `/alert` | Network or endpoint investigation from SIEM alert payload |
| POST | `/campaigns` | Time-bounded FortiGate investigation via Splunk REST |
| GET | `/cases/{case_id}` | Retrieve a persisted investigation snapshot |
| GET | `/cases/{case_id}/graph` | Retrieve graph for collected campaign evidence |
| POST | `/jobs` | Queue an authenticated investigation request |
| GET | `/jobs/{job_id}` | Retrieve job state and completed case reference |
| POST | `/enrichment` | Opt-in public IP, eligible domain or SHA-256 reputation enrichment |
| POST | `/malware/cases` | Collect a fixed, bounded historical archive case |
| GET | `/malware/cases/{case_id}/ticket` | Read current local ticket and notes |
| POST | `/malware/cases/{case_id}/ticket/entries` | Append authenticated analyst notes and optional status/severity |
| POST | `/malware/cases/{case_id}/enrichment` | Record opt-in lookup of one case candidate |
| GET | `/malware/cases/{case_id}/enrichment` | Read separately persisted enrichment observations |
| GET | `/metrics` | Authenticated queue and API telemetry |

New cases return HTTP 201; duplicate case snapshots return HTTP 200. Validation, authentication, payload-size and upstream-search failures return explicit errors rather than incomplete evidence presented as successful analysis. Bearer authentication is required for campaign submission and case retrieval. The service defaults to read-only SIEM integration and does not execute containment actions.

## Repository structure

```text
app.py                   API routes and authorization
investigation.py         Network and endpoint investigation logic
splunk_client.py         HTTPS REST search connector
soc/fortigate/           Normalization, session correlation, detection and collection
soc/analytics/           Evidence graph and behavioral evaluation
soc/intelligence/        Approved provider enrichment and TTL cache
soc/jobs.py, worker.py   Durable queue and background investigation execution
soc/                     Query planning, alert contracts, replay and storage
detection-rules/         Detection specifications and SPL
splunk/                  Reference telemetry collector configuration
evidence/fortigate/      Sanitized records, reproducible findings and chronology
evidence/graph/          Derived graph and graph provenance summary
evidence/behavior/       Anomaly results and sanitized candidate reconciliation
evidence/operations/     Actual local runtime acceptance result
monitoring/              Prometheus scrape and Grafana provisioning
Dockerfile, compose.yaml Container and single-host runtime definitions
examples/                API examples and regression inputs
docs/                    Case report, architecture, integration and validation
tests/                   Regression tests and expected output snapshots
tools/                   Evidence replay and report generation
.github/workflows/       CI validation
```

## Operational boundary

The release is an independent portfolio implementation, not a claim of production deployment. Public evidence retains correlation attributes, timestamps, vendor signature text and provenance references; original raw exports and infrastructure identifiers remain private. Production deployment requires authenticated transport, least-privilege SIEM access, job quotas, access-controlled storage and live acceptance validation. Deterministic detection and behavioral anomaly scoring are separate; externally sourced reputation, labeled ML results and production deployment are pending acceptance.


## License and attribution

Maintained by **Rahim Hashimov**. Original project software is licensed under the GNU General Public License, version 3 only (GPL-3.0-only), to the extent the applicable copyright is held by the maintainer. See [LICENSE](LICENSE) for the complete terms and [NOTICE](NOTICE.md) for the distinction between software, portfolio evidence, and third-party materials.

The GPL allows reuse, modification and commercial use subject to its conditions. Distribution of covered modified versions must comply with its copyleft and notice requirements. The software license does not grant rights over independently held third-party evidence.
