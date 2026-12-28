# Case FG-2026-12-24: distributed RCE signatures targeting a DMZ web service

**Investigation outcome:** observed remote-code-execution signatures and corroborated network IPS enforcement. Host compromise is undetermined. This is a network-layer investigation, not a confirmed intrusion or malware infection.

![Network evidence and control outcomes](assets/fortigate-campaign.png)

## Evidence acquisition and publication boundary

Three Splunk search exports (`fortigate_utm` and `fortigate_traffic`) form the 190-record evidence set. The evidence scope is limited to these exports and their observed timestamp boundaries; aggregate index inventory counts are not used as investigation denominators.

| Export | Rows | Earliest–latest displayed local time (CET) | Scope |
|---|---:|---|---|
| UTM | 115 | Dec 23 21:29:26–Dec 24 21:14:44 | 57 IPS, 58 DNS |
| Associated traffic | 56 | Dec 23 21:31:34–Dec 24 21:16:26 | IPS session follow-up |
| Server-originated traffic | 19 | Dec 23 21:30:31–Dec 24 16:46:49 | traffic from investigated DMZ asset |

Evidence is published as a **sanitized structured projection** under `evidence/fortigate/normalized.json`. IPs, domains, device identity, virtual domain, policy and session identifiers are replaced with consistent case-local aliases. Raw request/payload text, MAC addresses, serials, UUIDs, hostnames, policy names and URL destinations are not published. Selected request characteristics are boolean flags, not executable payloads. SHA-256 values refer to original raw event text as decoded from CSV, and are not hashes of the sanitized projection. These hashes are provenance aids; original exports are needed for independent validation. Vendor signatures, recorded actions, event times and event counts are preserved from the exports. Refer to the case evidence IDs (e.g. `utm:0001`) to trace each finding to the normalized record and original export row. All report times are UTC.

## Analyst findings

| Signature as logged by IPS | Events | Sources | Blocks with traffic corroboration |
|---|---:|---:|---:|
| ThinkPHP.Controller.Parameter.Remote.Code.Execution | 29 | 21 | 29 |
| Censys.io.Scanner | 14 | 7 | 13 |
| ZGrab.Scanner | 10 | 9 | 10 |
| DZS.GPON.Remote.Code.Execution | 2 | 2 | 2 |
| React.Server.Components.react-flight.Remote.Code.Execution | 1 | 1 | 1 |
| MS.NET.Framework.CVE-2026-142748.Remote.Code.Execution | 1 | 1 | 1 |

The vendor signature text is retained as observed; the existence of particular CVEs, application versions, target vulnerability, or exploit success is not independently established. Scanner signatures are separated from RCE signatures. Distinct sources per signature are not additive because the same address may appear in multiple groups.

### Hypothesis 1 — distributed exploitation attempts

29 ThinkPHP detections from 21 distinct sources target one DMZ service, across approximately 22 hours. Multiple request records contain download-tool references; these represent observed request content rather than verified command execution. A behavior threshold of at least five RCE signature events across at least three sources identifies this pattern. The ATT&CK T1190 mapping describes the attempted exploitation of a public-facing service; it does not assert successful initial access. A single day cannot determine an operational false-positive rate or establish actor attribution.

### Hypothesis 2 — security control enforcement

57 IPS rows record `dropped`; 56 match traffic records using device, VDOM, session, source IP, source port, protocol, policy, translated destination/port and recorded session lifetime. All 56 matched traffic rows have `utmaction=block`. Connection lifecycle `action=close` (55) or `action=client-rst` (1) is distinct from UTM security enforcement. DNAT explains why traffic records reference a VIP alias but the IPS rows reference the DMZ server alias. This prevents a false correlation gap caused by comparing unnormalized destination IPs.

- **Association coverage:** 56/57 = 98.25% of observed IPS rows. This is not a detection-accuracy or attack prevention rate.
- End-of-session traffic summaries trail their IPS detections by 14–148 seconds (median 131.5). The join validates lifetime, avoiding a naive same-second match.
- One low-severity scanner detection at the end of the UTM export lacks a compatible traffic record. Treat it as an unresolved evidence gap, not an allowed attack or a confirmed ingestion failure. Search a later window and verify source retention.
- The 56 uniquely associated traffic records report 25,178 bytes sent and 3,528 received; these counters cannot prove a command executed or an HTTP response succeeded.

### Hypothesis 3 — post-exploitation network activity

The investigated server originates 19 observed traffic records constituting **nine** unique sessions to one internal destination (`LAN-02`), all HTTPS port 443 under a separate policy. The most recent record for every session is `client-rst`. These records reflect traffic accounting, not necessarily nine successful application transactions. Using the latest cumulative counters rather than summing snapshots yields 36,019 sent and 105,594 received bytes. The counter histories are monotonic and stable for these sessions. No server-originated WAN row was present in the exported evidence. This does not establish that no internet communication occurred, because coverage may be incomplete.

Temporal proximity between some internal HTTPS sessions and the IPS events is insufficient to establish causality. No claim of lateral movement, command-and-control, or data exfiltration is made. The 58 DNS events originate from a different source asset and are excluded from this investigation, not silently joined by time.

## Evidence-backed detection engineering

| Detection ID | Condition | Result on investigation evidence set |
|---|---|---|
| FG-COR-001 | RCE signature: ≥5 events and ≥3 distinct sources per asset/signature | One candidate: ThinkPHP, 29 events / 21 sources |
| FG-COR-002 | Missing or ambiguous compatible traffic record | One evidence gap |
| FG-COR-003 | Matched IPS/traffic control action disagreement | None observed |
| FG-COR-004 | Server-originated WAN session in campaign window | None observed |

Python detection tests verify these outcomes, malformed input, conflicting action, ambiguous matches and reused sessions. The SPL definitions under `detection-rules/` are pending live acceptance validation. The session-review SPL is intentionally coarse triage; the Python engine verifies timing and exact candidate uniqueness. Thresholds are engineering defaults for investigation, not validated production alert thresholds. Scanner detection volume and normal application flows require baseline tuning. 

## Incident response handoff

1. Validate whether the exposed web service actually runs affected software, using its inventory, package/version evidence and vulnerability management records.
2. Obtain application/reverse-proxy access and error logs around the matched IPS timestamps; correlate request IDs, response codes and upstream selection. Use the actual IP mapping only in the authorized environment.
3. Obtain endpoint or server-side process, file and authentication telemetry. Look for an unexpected execution chain, file writes or account changes following requests. Without this evidence, the campaign remains an attempted-exploitation investigation.
4. Review the missing scanner traffic record and confirm the search end boundary. Check policy, IPS profile and logging consistency; preserve original exports with access controls.
5. Escalate as suspected compromise only if independent host/application indicators substantiate impact; coordinate isolation or policy changes with the service owner under the applicable playbook.

## Reproduction

```powershell
python -m tools.fortigate_campaign --normalized evidence/fortigate/normalized.json --out data/fortigate
python -m pytest -q
```

The normalization CLI can also accept three private raw Splunk CSV exports (`--utm`, `--inbound`, `--outbound`, `--target`). Keep those CSVs outside the public repository. The CLI writes a normalized evidence projection, case report and chronology. For live collection, see `fortigate-integration.md`.

## Field references

- [Fortinet FortiOS log message fields](https://docs.fortinet.com/document/fortigate/7.6.0/fortios-log-message-reference/357866/log-message-fields) — network session, NAT, counter and UTM action semantics.
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) — technique scope.
- [MITRE DET0080](https://attack.mitre.org/detectionstrategies/DET0080/) — multi-signal detection strategy and need for application/process/egress evidence.
