# Runtime and live integration acceptance

## Executed: local Linux service runtime

The acceptance harness started a real Gunicorn WSGI server on an ephemeral
loopback port, a separate Python worker process, authenticated HTTP clients and
a temporary SQLite case/job database. It used the controlled **ReplayBackend**
fixtures; no remote SIEM was contacted.

The [execution record](../evidence/operations/runtime-acceptance.json) is from
the actual run, and the following checks passed:

| Check | Result |
|---|---|
| Gunicorn HTTP readiness | Pass |
| Unauthorized requests and malformed payload rejection | Pass |
| 16 concurrent submissions / unique jobs / duplicates | 16 / 12 / 4 |
| Separate worker processing and case retrieval | 12 / 12 |
| Metrics authentication and queued/completed gauges | Pass |
| API/worker stop and restart, case/job persistence, deduplication | Pass |
| New job after restart | 1 / 1 |

No throughput or latency benchmark, production deployment, container
execution, external service monitoring or live SIEM parity is implied.
Run the same process-level test on Linux/WSL2:

```bash
python -m pip install -r requirements.txt
python -m tools.runtime_acceptance --out data/runtime-acceptance.json
```

## Pending: actual Splunk REST endpoint acceptance

The API probe uses TLS verification, a fixed `makeresults` marker query, and a
bounded one-hour `tstats` count over the FortiGate sourcetype. It does not retrieve
raw events, alter alerts, submit arbitrary SPL, disable TLS or publish
credentials/hostnames. A successful marker establishes the connector
authentication/protocol path; a positive indexed count establishes access to
the selected telemetry window. A zero count, HTTP error, TLS error or warning
is not reported as acceptance. A separate historical campaign parity test is
still necessary for live evidence collection.

Use an authorized read-only account, a management API origin (typically HTTPS
8089 for Splunk Enterprise), and a server name matching its trusted
certificate. Obtain the correct CA PEM from the infrastructure owner if needed.
Do not expose the port to the internet or weaken certificate verification.
Set the required values in an ignored local `.env` file from `.env.example`.
The probe is intentionally stricter than the isolated local self-signed
development mode.

```bash
python -m tools.splunk_acceptance --earliest 2026-12-21T12:00:00Z --latest 2026-12-21T13:00:00Z --out data/splunk-acceptance.json
```

The tool prints a sanitized JSON result. Until a real result is returned, this
is an implemented acceptance procedure, not an observed successful REST test.
See Splunk's [search/v2/jobs/export reference](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.6/search-endpoints/search-endpoint-descriptions)
for the streaming endpoint contract.

## Container deployment

The base Compose configuration provides the API, worker, Prometheus and
Grafana. An optional [TLS CA overlay](../compose.tls.yaml) mounts a trusted CA
certificate read-only into both Splunk clients and explicitly disables insecure
mode. Place only the approved CA certificate (not a private key) in
`private/splunk-ca.pem`, and use the CA overlay only for deployments that need it:

```bash
docker compose -f compose.yaml -f compose.tls.yaml config --quiet
docker compose -f compose.yaml -f compose.tls.yaml up --build
```

The container configuration is authored, not executed in the available
environment. Docker image build, private mount permissions, server
certificate matching, actual REST access, Prometheus scrape and Grafana runtime
must be tested on an authorized deployment host.
