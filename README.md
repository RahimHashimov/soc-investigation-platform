# SOC Investigation Platform

[![CI](https://github.com/RahimHashimov/soc-investigation-platform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/RahimHashimov/soc-investigation-platform/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0--only-blue)](LICENSE)

I'm developing this project to automate parts of the SOC investigation process using Python, Flask and Splunk. My goal is to reduce repetitive work during alert triage while keeping the evidence available for an analyst to review before making a decision.

I started with network and endpoint alert investigations and gradually added FortiGate session correlation, behavioral analysis, threat intelligence, evidence graphs and local ticket management. Alongside the automation, I document the investigations themselves, including the SPL queries, findings and limitations of the available logs.

**Technologies:** Python 3.11+, Flask, Splunk REST API, FortiGate IPS, Trend Micro Vision One, Windows Security, Sysmon, SQLite, NetworkX, scikit-learn, Prometheus and pytest.

## What the platform does

- Collects relevant SIEM events using predefined SPL queries and time windows.
- Correlates firewall sessions, network connections and endpoint activity.
- Extracts IOC candidates and supports optional VirusTotal and AbuseIPDB lookups.
- Generates investigation reports, timelines, evidence graphs and local incident tickets.
- Stores case evidence separately from analyst notes and enrichment results.
- Runs background investigations through a persistent job queue.
- Uses behavioral analytics to identify activity that deserves further investigation.

## FortiGate investigation: suspicious activity against a DMZ web service

```mermaid
flowchart TD
    A["190 normalized FortiGate records"] --> B["57 IPS detections"]
    A --> C["56 inbound traffic records"]
    A --> D["19 server-originated records"]
    A --> E["58 unrelated DNS records"]
    B --> F["Match sessions and validate DNAT, policy and timing"]
    C --> F
    F --> G["56 corroborated blocks (98.25% matched)"]
    F --> H["1 unmatched IPS event"]
    D --> I["9 sessions; no WAN rows observed"]
    E --> J["Excluded from campaign context"]
    G --> K["Host compromise not established"]
    H --> K
    I --> K
```

For this investigation, I worked with 190 FortiGate UTM and traffic records exported from Splunk. I wanted to determine whether the IPS detections were associated with blocked sessions and whether there was any relevant outbound activity from the targeted server.

I correlated the records using session IDs, firewall policies, source addresses, translated destinations and session lifetimes. I also separated unrelated DNS activity from the investigation.

| Finding | Result |
|---|---:|
| IPS detections / unique sources | 57 / 40 |
| Critical / high severity signatures | 32 / 1 |
| Corroborated blocked outcomes | 56 |
| IPS-to-traffic association coverage | 98.25% (56/57) |
| ThinkPHP RCE signature detections / sources | 29 / 21 |
| Server-originated traffic records / sessions | 19 / 9 |
| Server-originated WAN records in the export | 0 |
| Unrelated DNS records excluded | 58 |

One important finding was that the firewall traffic action and the IPS action need to be interpreted separately. A session recorded as closed does not necessarily mean that the attack was allowed. In 56 associated traffic records, `utmaction=block` corroborated the IPS drop. One detection could not be matched to a traffic record. I would need application and endpoint evidence before determining whether the host was compromised.

[Full investigation and incident-response handoff](docs/fortigate-campaign.md) | [JSON report](evidence/fortigate/campaign.json) | [CSV timeline](evidence/fortigate/timeline.csv) | [Normalized evidence](evidence/fortigate/normalized.json)

### Evidence graph

I used NetworkX to represent the relationships between the events, sessions and other entities. The resulting graph contains 240 nodes, 550 edges and 56 validated session associations. It has two separate components because unrelated DNS activity was not connected to the DMZ investigation based on timing alone. The graph shows observed relationships, not a proven attack chain.

[Graph data](evidence/graph/graph.json) | [GraphML](evidence/graph/graph.graphml) | [Graph summary](evidence/graph/graph_summary.json)

## Endpoint investigation and ticket management (v6.0 RC)

In the latest release candidate, I added an investigation workflow for historical Sysmon malware-execution telemetry imported into my lab. The workflow correlates process GUIDs, examines parent-child relationships, extracts IOC candidates and generates a local incident ticket.

The archive review matched the Splunk IOC export:

| Evidence | Count |
|---|---:|
| Events | 2,497 |
| Process creations | 36 |
| Corroborated parent-child links | 5 |
| Distinct IOC candidates | 28 |
| IOC observations | 47 |

The original case snapshot is kept unchanged. Analyst notes, severity and status updates, and authorized reputation lookups are stored separately in SQLite. This allows me to review how a case develops without overwriting the original findings.

[Incident ticket](docs/malware-incident-ticket.md) | [Endpoint integration](docs/malware-endpoint-integration.md) | [API walkthrough](docs/malware-api-walkthrough.md) | [Archive validation](evidence/malware/archive-audit.json)

## Behavioral anomaly detection

I wanted to explore how behavioral analytics could complement rule-based detections. I compared Isolation Forest with a median-deviation baseline using four Splunk feature exports covering 965,194 selected firewall records, 4,841 entity-hours and 29 network entities over 12 days.

I split the data chronologically into training, calibration and test sets to avoid using future observations during model calibration. On the 1,034 held-out rows, Isolation Forest flagged 27 candidates and median deviation flagged seven. Seventeen Isolation Forest flags involved previously unseen entities, which highlighted the need for cold-start handling and asset-specific baselines.

| Method | Flagged rows | Share of 1,034 test rows |
|---|---:|---:|
| Isolation Forest | 27 | 2.61% |
| Median deviation | 7 | 0.68% |

Of the 27 Isolation Forest flags, 17 involved previously unseen entities and 10 involved previously seen entities.

I then investigated the highest-ranked candidate in Splunk. A one-hour traffic pivot reproduced all six features using 245 grouped rows with no duplicate keys. A separate session audit reconciled four cumulative counter snapshots and six SSL/traffic associations. SSL-associated traffic accounted for approximately 0.001% of the candidate's received bytes.

These are anomaly candidates, not confirmed incidents. The dataset does not have the labels needed to measure detection accuracy or assign a malicious/benign verdict.

[Methodology](docs/behavioral-analytics.md) | [Candidate investigation](docs/anomaly-review.md) | [Session audit](evidence/behavior/session-context-audit.json) | [Baseline audit](evidence/behavior/baseline-audit.json) | [Holdout results](evidence/behavior/holdout-evaluation.json)

## Trend Micro Vision One / XDR investigation

I also investigated 22 Observed Attack Techniques (OAT) records and 16 Workbench records in Splunk. Matching event UUIDs identified three underlying events, 16 event–detection pairs and four unique Workbench alerts with 12 distinct snapshot versions. The latest snapshots share one incident ID.

The detections included PowerShell download activity, possible credential dumping and an Atomic Red Team indicator. The original hashed endpoint identifier was missing, so I used IP-scoped OAT selection and exact event-to-alert associations, keeping the endpoint identity limitation documented. The available evidence does not establish successful credential dumping, authorization of simulation activity or a causal link to the network investigation.

[XDR investigation](docs/xdr-context.md) | [Correlation audit](evidence/behavior/xdr-context-audit.json)

## Architecture

```mermaid
flowchart TD
    A["Analyst / SIEM alert"] --> B["Flask API"]
    B -->|Direct investigation| C["Investigation engine"]
    B -->|Background job| D["SQLite job queue / worker"]
    D --> C
    C --> E["Splunk REST client"]
    E <-->|Bounded SPL over HTTPS| F["Splunk SIEM"]
    C --> G["Case snapshots in SQLite"]
    C --> H["NetworkX evidence graph"]
    B -->|Opt-in lookup| I["IOC reputation client"]
    I <--> J["VirusTotal / AbuseIPDB"]
    I --> K["Enrichment journal"]
    B --> L["Analyst ticket journal"]
    G --> M["Case reports"]
    H --> N["Graph JSON / GraphML"]
```

The Flask API receives an alert or investigation request. The Splunk connector retrieves events within the requested scope, and the investigation modules normalize and correlate them before generating a case report. The API and worker use SQLite for case storage and background jobs.

| Component | Implementation |
|---|---|
| SIEM integration | Splunk REST API, fixed SPL templates, TLS, time and result limits |
| Network investigation | FortiGate normalization, DNAT-aware session matching, traffic accounting and control outcomes |
| Endpoint investigation | Windows 4688 process ancestry, Sysmon GUID correlation and IOC extraction |
| Detection engineering | Versioned SPL rules and evidence-linked campaign detections |
| Threat intelligence | Opt-in VirusTotal and AbuseIPDB lookups, TTL cache, response validation and quota handling |
| Background jobs | Transactional claims, retry backoff, lease expiry and fenced completion |
| Case management | Authenticated API, duplicate handling, immutable initial snapshots and separate analyst journal |
| Monitoring | Prometheus metrics, Grafana provisioning and Docker configuration |

[Architecture and security decisions](docs/architecture-and-security.md) | [Detection rules](detection-rules/README.md) | [FortiGate integration](docs/fortigate-integration.md) | [Engineering notes](docs/engineering-release.md)

## Running the tests and reproducing the investigations

Use Python 3.11 or 3.12. I use a virtual environment for local development.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

My latest local run on Python 3.12 completed with **104 passed tests and 24 passed subtests**, with no failures or skips. OpenSSL needs to be available on PATH for the HTTPS integration test.

GitHub Actions runs the regression suite on Python 3.11 and 3.12 and compares the generated reports against the committed reference files. See the [workflow runs](https://github.com/RahimHashimov/soc-investigation-platform/actions) for the current CI status.

To reproduce the investigation outputs locally:

```bash
python -m tools.replay_cases --out data/replay
python -m tools.fortigate_campaign --normalized evidence/fortigate/normalized.json --out data/fortigate
python -m tools.investigation_graph --normalized evidence/fortigate/normalized.json --out data/graph
```

All six reference JSON and CSV artifacts matched the generated files byte for byte in my latest local validation. During CI troubleshooting, I fixed SQLite connection cleanup on Windows and standardized JSON and CSV line endings so the outputs are consistent across Windows and Linux.

The tests cover API authorization, input validation, session correlation, reused identifiers, conflicting firewall actions, persistence, TLS and upstream search failures. Local Gunicorn HTTP, worker and restart checks have also been completed.

[Validation methodology](docs/validation.md) | [Runtime acceptance](docs/runtime-acceptance.md)

## API endpoints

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

New cases return HTTP 201 and duplicate cases return HTTP 200. The API handles authentication, invalid input, payload limits and Splunk search errors. Campaign submission and case retrieval require a bearer token. The Splunk integration is read-only and does not perform containment actions.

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

## Current limitations and next steps

This is an independent portfolio project rather than a production deployment. The investigations use exported telemetry and historical lab data. The repository is intended to contain sanitized evidence, with original raw exports and infrastructure identifiers kept private.

I still need to complete live acceptance of the upgraded Splunk REST integration, live reputation-provider validation and Docker/Prometheus/Grafana runtime checks. The local ticket journal is not connected to an external ITSM system. The service does not automatically block indicators or isolate endpoints.

## License and attribution

Maintained by **Rahim Hashimov**. Original project software is licensed under the GNU General Public License, version 3 only (GPL-3.0-only), to the extent the applicable copyright is held by the maintainer. See [LICENSE](LICENSE) for the complete terms and [NOTICE](NOTICE.md) for the distinction between software, portfolio evidence, and third-party materials.

The GPL allows reuse, modification and commercial use subject to its conditions. Distribution of covered modified versions must comply with its copyleft and notice requirements. The software license does not grant rights over independently held third-party evidence.
