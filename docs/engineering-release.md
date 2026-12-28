# Extended investigation and operational architecture

## Evidence graph

The graph converts the 190-record FortiGate projection into a directed multigraph using NetworkX. Nodes represent case-local network assets, observed event records and DNS aliases. Edges represent recorded sources, destinations, translated destinations, DNS names and validated session associations. Every evidence edge retains its source reference. The graph does not infer a causal attack chain from chronological proximity.

| Graph metric | Reproduced result |
|---|---:|
| Nodes | 240 |
| Evidence edges | 550 |
| Weakly connected components | 2 |
| Nodes in investigated asset component | 175 |
| Validated session associations | 56 |
| Additional reviewed context records | 0 |

The 58 DNS records belong to the separate component and are not linked to the investigated asset. This provides a concrete negative correlation control. The graph can append application, endpoint, DNS, authentication, notable and risk context using an explicit analyst-verified target-asset alias and bounded event time. No such supplemental records are present in the published case. A separate SIEM notable/risk search returned zero matching records for the target during the investigated window; this is a source-specific coverage limitation, not evidence that no incident occurred.

Published graph: [JSON](../evidence/graph/graph.json), [GraphML](../evidence/graph/graph.graphml), [summary](../evidence/graph/graph_summary.json).

```bash
python -m tools.investigation_graph --normalized evidence/fortigate/normalized.json --out data/graph
```

Optional supplemental JSON is an array of the following reviewed mappings. This is a contract example only, not a finding:

```json
[
  {"evidence_ref":"application:0001","source_type":"application","time":"2026-12-23T20:29:26Z","entity":"DMZ-WEB-01","event_type":"http_response","mapping_verified":true}
]
```

Use `--supplemental` for private context inputs. The tool rejects missing or unverified identity mappings, unknown types, out-of-window timestamps and duplicate references. Mapping verification is an analyst assertion; it is not cryptographic attribution. `GET /cases/{case_id}/graph` returns the graph for a persistently collected campaign.

## Threat intelligence

`POST /enrichment` and `tools/enrich_indicator.py` implement single-IP reputation enrichment through allowlisted VirusTotal and AbuseIPDB endpoints. Both require `SOC_TI_EXTERNAL=true` **and** affirmative authorization for disclosure on each request. IPv4/IPv6 input is validated; private, loopback, reserved and multicast IPs are refused. Credentials are environment-only; no redirects are followed. Provider responses are reduced to relevant metrics, cache entries have a TTL and rate-limited or malformed responses are represented explicitly. The response is a current provider observation, not an incident-time verdict or proof of compromise.

**Disclosure boundary:** VirusTotal states that queried indicators may be scanned and made accessible to its community. Never query indicators that are confidential, personal or not approved for disclosure. Keep provider keys and cached results in private storage. No live provider requests or reputation values are claimed for the published case. External response parsing, disabled mode, caching, network-error behavior and rate handling are tested with isolated doubles.

Example CLI (replace with an explicitly approved public indicator; no query occurs without both gates):

```bash
python -m tools.enrich_indicator APPROVED_PUBLIC_IP --provider abuseipdb --authorize-disclosure
```

API body: `indicator`, `provider` (`virustotal` or `abuseipdb`), `authorize_disclosure` (boolean). A provider key is not part of the body. See [VirusTotal IP report API](https://docs.virustotal.com/reference/ip-info) and [AbuseIPDB APIv2](https://docs.abuseipdb.com/api/v2).

## Background investigation processing

`POST /jobs` accepts a typed alert or campaign payload and returns an asynchronous job identifier and `Location` header. The SQLite job queue uses transactional claims, bounded pending capacity, retry backoff, expiring leases and fenced completion tokens. Request identity deduplicates equivalent submissions. On unsuccessful upstream acquisition the worker retries up to the configured attempt limit; permanent validation failures are terminal. Jobs contain private request details and are not returned by the status endpoint. Case snapshots remain first-write; a stalled worker may repeat read-only collection after lease expiry (at-least-once execution, not exactly-once).

```json
{"kind":"alert","payload":{"sid":"integration-example-001","search_name":"Network review","result":{"investigation_type":"network","_time":"2026-12-15T14:22:05Z","src_ip":"203.0.113.25"}}}
```

`GET /jobs/{job_id}` exposes state, attempt count and eventual case reference. The separate `python -m soc.worker` process collects and persists evidence. Concurrent claim, queue capacity, retry and stale-lease fencing are regression-tested. SQLite coordinates workers on a single shared filesystem; cross-host/high-throughput deployment would require an appropriate durable broker, network database, execution deadlines and per-tenant authorization. Do not mount the SQLite volume across unrelated hosts.

## Deployment and service monitoring

![Operational architecture](assets/operations.png)

The Dockerfile defines a non-root Python runtime and Gunicorn service. `compose.yaml` defines API, queue worker, Prometheus and Grafana with persistent volumes and loopback-published ports. Prometheus reads an authenticated metrics endpoint; a provisioned Grafana dashboard tracks the persisted queue states, HTTP request rate, error rate and request latency. The API request metrics are per-process; the configured server uses one multi-threaded process. Queue state is read from the shared database. The separate scraper credential permits metrics access but not investigation or case retrieval.

Provision `.env` from the configuration reference and private files `private/metrics-token` and `private/grafana-password` with unique values accessible only to their respective container services. Supply a Splunk endpoint reachable from the API/worker containers and a trusted CA; loopback test mode is incompatible with container-to-host transport. Keep the mounted secret files and the data volume private. Reference command: `docker compose up --build`; use `docker compose up --scale worker=2` for additional single-host workers. Container configuration is authored, not executed in the available environment; actual image build, secret-file permissions, persistent-volume ownership, Splunk reachability and scrape/dashboards require deployment acceptance tests.

The [executed local runtime acceptance](runtime-acceptance.md) confirms the Gunicorn/worker HTTP and persistence path using controlled replay fixtures (not the container stack). An optional CA mount overlay is supplied for live TLS integration.

### Validation scope

The local test suite exercises actual HTTPS transport to an ephemeral simulated Splunk protocol endpoint with a generated certificate, including verified CA and rejected untrusted certificate, plus queue/API/evidence replay integration. These tests are not execution of SPL on the real SIEM. Live REST-based SPL collection remains pending; a separate operator-executed behavioral feature replay and offline holdout evaluation are documented in [behavioral analytics](behavioral-analytics.md). Explicit FortiGate raw-field extraction was compared against 190 original records for ten fields each (1,900 checks; zero mismatches). This tests regex semantics in Python, not Splunk's execution engine.
