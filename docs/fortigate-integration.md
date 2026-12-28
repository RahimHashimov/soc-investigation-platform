# FortiGate collection and API integration

The authenticated Flask endpoint `POST /campaigns` calls Splunk REST export with three fixed searches. It validates a target IP and a historical time range of at most 48 hours; search scope is fixed to `index=fortinet`. The collector explicitly extracts required FortiGate fields from `_raw` before filtering, avoiding a dependency on automatic KV extraction. Each source has a 5,000-row cap. Inbound summaries are searched up to 15 minutes after the requested detection interval; warnings are retained if the margin has not elapsed or a result cap is reached.

```json
{
  "target": "192.0.2.10",
  "earliest": "2026-12-23T20:29:00Z",
  "latest": "2026-12-24T20:15:00Z"
}
```

The request target must be an authorized asset; the example uses a documentation-range IP. Supply credentials in the private `.env` configuration and authenticate with `Authorization: Bearer <token>`. The live collector requires `SOC_BACKEND=splunk`; offline replay uses the CLI. This route does not accept user-supplied SPL or arbitrary index names. It persists only sanitized evidence and the case scope; the target IP is used locally for query and case identity, not returned in the evidence projection. The original CSVs remain private. All actions are read-only; no automated blocking or remote command execution.

## Configuration contract

The reference configuration is [`.env.example`](../.env.example). Keep deployment-specific values outside version control.

| Setting | Purpose |
|---|---|
| `SPLUNK_URL` | HTTPS management API origin |
| `SPLUNK_USERNAME`, `SPLUNK_PASSWORD` | Least-privilege search identity |
| `SPLUNK_CA_BUNDLE` | Optional trusted CA bundle |
| `SOC_API_TOKEN` | Bearer credential for authenticated API requests |
| `SOC_BACKEND` | `splunk` for collection, `replay` for isolated baseline validation |
| `SOC_DB` | Private case database path |

Start the local integration entry point with `python app.py` after installing runtime dependencies and configuring the private environment. `POST /campaigns` accepts the JSON contract above; `GET /cases/{case_id}` retrieves a completed snapshot. For the alert contract, see the [network](../examples/network_alert.json) and [endpoint](../examples/endpoint_alert.json) examples. Reference Windows event inputs are available under [`splunk/TA-soc-telemetry/local/inputs.conf`](../splunk/TA-soc-telemetry/local/inputs.conf).

| Collection | Intended scope |
|---|---|
| UTM | `subtype=ips` for the target |
| Inbound | traffic where destination or DNAT translated destination matches target |
| Server-originated | traffic where source matches target |

The offline case includes 58 DNS rows from the broader initial UTM export; the live target-specific query intentionally excludes those. Therefore the offline and live source denominators may differ even in the same interval. Early closure, session reuse, NAT variants and field extraction differences can alter coverage; do not treat a zero-result search as proof that no activity occurred. Inspect field coverage and verify the source time range.

## Acceptance checks

- Check FortiGate field extraction for `devid`, `vd`, `sessionid`, `dstip`, `tranip`, `srcip`, `subtype`, `policyid` and `_raw`.
- Run each candidate SPL query against the historical evidence window and compare to exported source counts.
- Validate live REST response fields, timeout behavior, cap warnings and original CSV provenance.
- Compare actual campaign output to the offline result; investigate discrepancies rather than assuming exact parity.
- Configure access control, TLS and retention before any wider deployment. The local Flask development server is not production hosting.

The REST campaign endpoint is tested with a mocked backend and real-data offline replay. Live integration acceptance validation remains pending.
