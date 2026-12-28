# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Correlate bounded OAT and Workbench exports without exposing source identifiers."""
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import PureWindowsPath
import re

OAT_FIELDS = {'_time', 'sourcetype', 'id', 'endpoint_ref', 'detail.eventTime',
              'detail.uuid', 'detail.eventHashId', 'detail.processName', 'detail.processPid',
              'detail.processFileHashSha256', 'detail.processSigner{}', 'detail.processSignerValid{}',
              'filter.id', 'filter.name', 'filter.level', 'filter.techniques{}'}
WB_FIELDS = {'_time', 'sourcetype', 'id', 'incidentId', 'createdDateTime', 'updatedDateTime',
             'model', 'severity', 'score', 'status', 'investigationStatus', 'investigationResult',
             'matchedRules{}.matchedFilters{}.matchedEvents{}.uuid',
             'matchedRules{}.matchedFilters{}.mitreTechniqueIds{}'}
LEVELS = {'info', 'low', 'medium', 'high', 'critical'}
HEX64 = re.compile(r'[a-fA-F0-9]{64}')
TECHNIQUE = re.compile(r'T[0-9]{4}(?:\.[0-9]{3})?')
KNOWN_MODEL = {
    'Suspect Powershell Download Crade Invocation towards Github': 'powershell_download_cradle',
    'Possible Credential Dumping via COM+ Services DLL - AMSI': 'possible_credential_dumping_amsi',
    '[Heuristic Attribute] Possible OS Credential Dumping': 'possible_credential_dumping_heuristic',
}
ATOMIC = 'Adversary Simulation AtomicRedTeam AMSI Indicators via Invoke-AtomicTest'


def values(text):
    """Deduplicate repeated Splunk multiline multivalued cells, retaining distinct values."""
    if not isinstance(text, str):
        raise ValueError('Malformed CSV cell')
    return tuple(sorted({part.strip() for part in text.splitlines() if part.strip()}))


def scalar(text, *, optional=False, transform=lambda value: value):
    items = {transform(item) for item in values(text)}
    if not items and optional:
        return None
    if len(items) != 1:
        raise ValueError('Missing or ambiguous scalar in XDR export')
    return next(iter(items))


def utc(text):
    stamp = datetime.fromisoformat(text.replace('Z', '+00:00'))
    if stamp.utcoffset() is None:
        raise ValueError('Timezone offset required')
    return stamp.astimezone(timezone.utc)


def ms_timestamp(text):
    if not re.fullmatch(r'[0-9]{13}', text):
        raise ValueError('Expected millisecond event timestamp')
    return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(text))


def hex64(text):
    if not HEX64.fullmatch(text):
        raise ValueError('Invalid SHA-256 reference')
    return text.lower()


def level(text):
    if text.lower() not in LEVELS:
        raise ValueError('Unknown detection severity')
    return text.lower()


def score(text):
    if not re.fullmatch(r'[0-9]{1,3}', text) or int(text) > 100:
        raise ValueError('Invalid Workbench score')
    return int(text)


def techniques(text):
    result = values(text)
    if not all(TECHNIQUE.fullmatch(item) for item in result):
        raise ValueError('Invalid ATT&CK technique identifier')
    return result


def windowed(rows, fields, sources, start, end):
    if not rows or len(rows) > 100_000:
        raise ValueError('Invalid XDR review size')
    for row in rows:
        if not fields.issubset(row) or any(row[k] is None for k in fields):
            raise ValueError('Missing XDR export fields')
        if row['sourcetype'] not in sources:
            raise ValueError('Unexpected XDR sourcetype')
        if not start <= scalar(row['_time'], transform=utc) < end:
            raise ValueError('Search record outside review window')
        yield row


def put_consistent(mapping, key, data, message):
    if key in mapping and mapping[key] != data:
        raise ValueError(message)
    mapping[key] = data


def count_values(items):
    return dict(sorted(Counter(items).items()))


def safe_state(value, accepted):
    return value if value in accepted else 'other'


def audit_xdr(oat, workbench, start, end):
    """Audit one IP-scoped OAT projection and corresponding Workbench export.

    The operator's SPL establishes the OAT IP scope. Workbench references are
    linked by exact event UUID, not temporal proximity or flattened array position.
    Raw identifiers, executable hashes and arbitrary source strings never appear
    in the public report. A matched ID is not a network-flow attribution.
    """
    start, end = utc(start), utc(end)
    if not timedelta(0) < end - start <= timedelta(hours=24):
        raise ValueError('Review window must be positive and at most 24 hours')
    events, detections = {}, {}
    oat_counts, detection_counts = Counter(), Counter()
    endpoint_refs = set()
    missing_endpoint_ref_rows = 0
    oa_sources = {'xdr_oat', 'vision_one:oat'}
    wb_sources = {'xdr_alerts_wb', 'vision_one:workbench'}
    for row in windowed(oat, OAT_FIELDS, oa_sources, start, end):
        uid = scalar(row['detail.uuid'])
        event_time = scalar(row['detail.eventTime'], transform=ms_timestamp)
        if not start <= event_time < end:
            raise ValueError('OAT event outside review window')
        pid = scalar(row['detail.processPid'])
        if not re.fullmatch(r'[0-9]{1,10}', pid):
            raise ValueError('Invalid process ID')
        signer_valid = scalar(row['detail.processSignerValid{}'], optional=True)
        if signer_valid not in {None, 'true', 'false'}:
            raise ValueError('Invalid signature validity')
        endpoint_ref = scalar(row['endpoint_ref'], optional=True, transform=hex64)
        if endpoint_ref is None:
            missing_endpoint_ref_rows += 1
        else:
            endpoint_refs.add(endpoint_ref)
        event = (event_time, scalar(row['detail.eventHashId']), pid, scalar(row['detail.processName']),
                 scalar(row['detail.processFileHashSha256'], transform=hex64),
                 values(row['detail.processSigner{}']), signer_valid)
        put_consistent(events, uid, event, 'Conflicting OAT event identity or process fields')
        key = uid, scalar(row['filter.id'])
        detection = (scalar(row['filter.name']), scalar(row['filter.level'], transform=level),
                     techniques(row['filter.techniques{}']))
        put_consistent(detections, key, detection, 'Conflicting repeated OAT detection')
        oat_counts[uid] += 1
        detection_counts[key] += 1
    if len(endpoint_refs) > 1:
        raise ValueError('Multiple endpoint references in single-asset OAT projection')
    versions = {}
    wb_counts = Counter()
    for row in windowed(workbench, WB_FIELDS, wb_sources, start, end):
        alert = scalar(row['id'])
        created = scalar(row['createdDateTime'], transform=utc)
        updated = scalar(row['updatedDateTime'], transform=utc)
        if updated < created:
            raise ValueError('Workbench update predates creation')
        snapshot = (created, scalar(row['incidentId'], optional=True), scalar(row['model']),
                    scalar(row['severity'], transform=level), scalar(row['score'], transform=score),
                    scalar(row['status']), scalar(row['investigationStatus']),
                    scalar(row['investigationResult']),
                    values(row['matchedRules{}.matchedFilters{}.matchedEvents{}.uuid']),
                    techniques(row['matchedRules{}.matchedFilters{}.mitreTechniqueIds{}']))
        put_consistent(versions, (alert, updated), snapshot, 'Conflicting Workbench snapshot for same version')
        wb_counts[alert] += 1
    histories = defaultdict(list)
    for (alert, updated), snapshot in versions.items():
        histories[alert].append((updated, snapshot))
    for history in histories.values():
        history.sort()
        if len({snapshot[0] for _, snapshot in history}) != 1:
            raise ValueError('Inconsistent Workbench creation timestamps')
    ordered_events = sorted(events, key=lambda uid: (events[uid][0], uid))
    event_refs = {uid: f'EVENT-{n:03}' for n, uid in enumerate(ordered_events, 1)}
    ordered_alerts = sorted(histories, key=lambda alert: (histories[alert][-1][1][0], alert))
    incident_refs = {inc: f'INCIDENT-{n:03}' for n, inc in enumerate(sorted({
        hist[-1][1][1] for hist in histories.values() if hist[-1][1][1]}), 1)}
    event_rows, alert_rows, matched = [], [], set()
    event_detections = defaultdict(list)
    for (uid, _), detection in detections.items():
        event_detections[uid].append(detection)
    unknown_refs = set()
    for uid in ordered_events:
        when, _, _, process, _, signer, valid = events[uid]
        items = event_detections[uid]
        event_rows.append({'event_ref': event_refs[uid], 'event_time_utc': when.isoformat(),
                           'process_family': 'windows_powershell' if PureWindowsPath(process).name.lower() == 'powershell.exe' else 'other',
                           'reported_microsoft_windows_signer': 'Microsoft Windows' in signer,
                           'reported_signature_valid': valid == 'true',
                           'raw_rows': oat_counts[uid], 'unique_event_detection_pairs': len(items),
                           'severity_counts': count_values(value[1] for value in items),
                           'mitre_techniques': sorted({tech for item in items for tech in item[2]}),
                           'atomic_red_team_indicator': any(item[0] == ATOMIC for item in items)})
    for n, alert in enumerate(ordered_alerts, 1):
        history = histories[alert]
        last_update, snap = history[-1]
        created, incident, model, severity, risk_score, status, investigation, result, refs, tech = snap
        known = set(refs) & events.keys()
        unknown_refs.update(set(refs) - events.keys())
        if any(events[uid][0] > created for uid in known):
            raise ValueError('Workbench creation predates referenced OAT event')
        matched.update(known)
        assigned = [time for time, item in history if incident and item[1] == incident]
        alert_rows.append({'alert_ref': f'ALERT-{n:03}', 'created_utc': created.isoformat(),
                           'latest_update_utc': last_update.isoformat(), 'raw_rows': wb_counts[alert],
                           'distinct_snapshot_versions': len(history),
                           'incident_ref': incident_refs.get(incident),
                           'first_observed_assignment_utc': min(assigned).isoformat() if assigned else None,
                           'model_category': KNOWN_MODEL.get(model, 'other'), 'severity': severity, 'score': risk_score,
                           'status': safe_state(status, {'Open', 'Closed'}),
                           'investigation_status': safe_state(investigation, {'New', 'In Progress', 'Closed', 'Resolved'}),
                           'investigation_result': safe_state(result, {'No Findings', 'True Positive', 'False Positive', 'Benign True Positive'}),
                           'matched_event_refs': sorted(event_refs[uid] for uid in known),
                           'unmatched_references': len(set(refs) - events.keys()),
                           'mitre_techniques': list(tech),
                           'event_to_alert_creation_seconds': {event_refs[uid]: (created-events[uid][0]).total_seconds() for uid in sorted(known, key=event_refs.get)}})
    return {'scope': {'start_utc': start.isoformat(), 'end_exclusive_utc': end.isoformat(),
                      'operator_asserted_single_asset_scope': True,
                      'observed_distinct_nonempty_endpoint_refs': len(endpoint_refs),
                      'missing_endpoint_ref_rows': missing_endpoint_ref_rows,
                      'endpoint_guid_validation': 'complete' if endpoint_refs and not missing_endpoint_ref_rows else 'incomplete'},
            'oat': {'raw_rows': len(oat), 'by_sourcetype': count_values(row['sourcetype'] for row in oat),
                    'unique_events': len(events), 'unique_event_detection_pairs': len(detections),
                    'duplicate_event_detection_rows': len(oat)-len(detections),
                    'distinct_filter_ids': len({key[1] for key in detections}),
                    'distinct_process_ids': len({e[2] for e in events.values()}),
                    'distinct_executable_hashes': len({e[4] for e in events.values()}),
                    'unique_technique_count': len({t for item in detections.values() for t in item[2]}),
                    'raw_high_rows': sum(detection_counts[k] for k, v in detections.items() if v[1] == 'high'),
                    'unique_high_pairs': sum(v[1] == 'high' for v in detections.values()), 'events': event_rows},
            'workbench': {'raw_rows': len(workbench), 'by_sourcetype': count_values(row['sourcetype'] for row in workbench),
                          'unique_alerts': len(histories), 'distinct_snapshot_versions': len(versions),
                          'duplicate_version_rows': len(workbench)-len(versions),
                          'latest_distinct_incidents': len(incident_refs),
                          'raw_rows_without_incident_id': sum(not values(r['incidentId']) for r in workbench),
                          'latest_alerts_with_incident': sum(a['incident_ref'] is not None for a in alert_rows),
                          'linked_oat_events': len(matched), 'unlinked_oat_events': len(events.keys()-matched),
                          'matched_alerts': sum(bool(a['matched_event_refs']) for a in alert_rows),
                          'unmatched_distinct_event_references': len(unknown_refs), 'alerts': alert_rows},
            'assessment': {'network_process_causality': 'not_established',
                           'successful_credential_dumping': 'not_established',
                           'simulation_authorization': 'not_established',
                           'disposition': 'analyst_review_required',
                           'limitations': 'Same XDR platform; exact event UUID association is not independent proof of detection validity. Export scope is operator-asserted; no flow/process join or raw command content supplied.'}}
