# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Evidence-backed session association across IPS, DNAT and traffic accounting."""
from collections import Counter, defaultdict
from statistics import median
from soc.models import utc
import hashlib
import json
from .detections import evaluate


def session_key(event):
    return tuple(event.get(k) for k in ('device','vdom','session'))


def seconds(a, b):
    return (utc(b['time']) - utc(a['time'])).total_seconds()


def compatible(ips, traffic):
    if not all(session_key(ips)) or session_key(ips) != session_key(traffic):
        return False
    if any(ips.get(k) is None or ips.get(k) != traffic.get(k) for k in ('src','srcport','proto','policy')):
        return False
    destination = traffic.get('translated_dst') if traffic.get('trandisp') == 'dnat' else traffic.get('dst')
    port = traffic.get('tranport') if traffic.get('trandisp') == 'dnat' else traffic.get('dstport')
    if ips.get('dst') != destination or ips.get('dstport') != port:
        return False
    delay = seconds(ips, traffic)
    duration = traffic.get('duration')
    # Traffic records are end-of-session summaries; allow five seconds of clock tolerance.
    return duration is not None and -5 <= delay <= min(duration+5, 7205)


def campaign_report(dataset, warnings=()):
    target = dataset['target']
    events = dataset['events']
    candidates = [e for e in events if e['type']=='utm' and e['subtype']=='ips' and e['dst']==target]
    traffic = [e for e in events if e['type']=='traffic' and (e['dst']==target or e.get('translated_dst')==target)]
    outbound = [e for e in events if e['type']=='traffic' and e['src']==target]
    by_session = defaultdict(list)
    for e in traffic:
        by_session[session_key(e)].append(e)
    matches, gaps, ambiguous = [], [], []
    for e in sorted(candidates, key=lambda x:(x['time'],x['evidence_id'])):
        possible = [t for t in by_session[session_key(e)] if compatible(e,t)]
        if len(possible)!=1:
            item={'ips_ref':e['evidence_id'],'session':e['session'],'signature':e['signature'],
                  'candidate_refs':[x['evidence_id'] for x in possible], 'time':e['time']}
            (ambiguous if possible else gaps).append(item)
            continue
        t=possible[0]
        matches.append({'ips_ref':e['evidence_id'],'traffic_ref':t['evidence_id'],'session':e['session'],
                        'time':e['time'],'source':e['src'],'signature':e['signature'],'severity':e['severity'],
                        'recorded_destination':t['dst'],'translated_destination':t.get('translated_dst'),
                        'ips_action':e['action'],'traffic_action':t['action'],'utm_action':t['utmaction'],
                        'delay_seconds':seconds(e,t),'sent_bytes':t['sentbyte'],'received_bytes':t['rcvdbyte'],
                        'correlation_basis':'device/vdom/session + src/port/protocol/policy + NAT target/port + lifetime',
                        'control_outcome':'corroborated_block' if e['action']=='dropped' and t['utmaction']=='block' else 'review_control_disagreement'})
    # A traffic summary can support multiple IPS rows; byte accounting uses unique traffic records.
    matched_ids={m['traffic_ref'] for m in matches}
    matched_traffic=[t for t in traffic if t['evidence_id'] in matched_ids]
    outgoing_sessions=defaultdict(list)
    for e in outbound:
        outgoing_sessions[session_key(e)].append(e)
    sessions=[]
    for key, records in sorted(outgoing_sessions.items()):
        records=sorted(records,key=lambda e:(e['time'],e['evidence_id']))
        last=records[-1]
        stable=all(all(e[k]==last[k] for k in ('src','dst','srcport','dstport','proto','policy')) for e in records)
        counters=[(e.get('sentbyte'),e.get('rcvdbyte')) for e in records]
        monotonic=all(a is not None and b is not None for pair in counters for a,b in [pair]) and all(b[0]>=a[0] and b[1]>=a[1] for a,b in zip(counters,counters[1:]))
        sessions.append({'session':last['session'],'destination':last['dst'],'destination_role':last['dst_role'],
                         'service':last['service'],'policy':last['policy'],'destination_port':last['dstport'],
                         'first_record':records[0]['time'],'last_record':last['time'],'record_count':len(records),
                         'last_action':last['action'],'is_terminal':last['action'] in {'close','client-rst','server-rst','timeout'},
                         'counter_integrity':stable and monotonic,'sent_bytes_latest':last['sentbyte'] if stable and monotonic else None,
                         'received_bytes_latest':last['rcvdbyte'] if stable and monotonic else None,
                         'evidence_refs':[e['evidence_id'] for e in records]})
    other_dns=[e for e in events if e['type']=='utm' and e['subtype']=='dns' and e['src']!=target]
    # Timestamp proximity is context, not causal evidence. Only session association claims are made above.
    candidate_ids={e['evidence_id'] for e in candidates}
    traffic_ids={e['evidence_id'] for e in traffic}
    timeline=[{'time':e['time'],'evidence_ref':e['evidence_id'],'type':'ips_detection' if e['evidence_id'] in candidate_ids else 'inbound_traffic' if e['evidence_id'] in traffic_ids else 'server_originated_traffic',
               'session':e['session'],'src':e['src'],'dst':e['dst'],'action':e['action'],'signature':e['signature'],'utm_action':e['utmaction']}
              for e in candidates+traffic+outbound]
    timeline.sort(key=lambda t:(t['time'],t['evidence_ref']))
    group=defaultdict(list)
    for e in candidates:group[e['signature']].append(e)
    signatures=[{'signature':s,'events':len(es),'sources':len({e['src'] for e in es}),
                 'severity_counts':dict(Counter(e['severity'] or 'unknown' for e in es)),
                 'first':min(e['time'] for e in es),'last':max(e['time'] for e in es),
                 'corroborated_blocks':sum(m['signature']==s and m['control_outcome']=='corroborated_block' for m in matches),
                 'download_reference_events':sum(e['payload_hints']['download_utility_reference'] for e in es),
                 'evidence_refs':[e['evidence_id'] for e in es]}
                for s,es in sorted(group.items(),key=lambda x:(-len(x[1]),str(x[0])))]
    wan=[e for e in outbound if e['dst_role']=='wan']
    findings={'ips_events':len(candidates),'unique_sources':len({e['src'] for e in candidates}),
              'severity_counts':dict(Counter(e['severity'] or 'unknown' for e in candidates)),
              'ips_actions':dict(Counter(e['action'] for e in candidates)),
              'matched_ips_events':len(matches),'unmatched_ips_events':len(gaps),'ambiguous_ips_events':len(ambiguous),
              'session_match_rate_pct':round(len(matches)/len(candidates)*100,2) if candidates else None,
              'corroborated_blocks':sum(m['control_outcome']=='corroborated_block' for m in matches),
              'matched_traffic_records':len(matched_traffic),
              'inbound_sent_bytes':sum(e['sentbyte'] or 0 for e in matched_traffic),'inbound_received_bytes':sum(e['rcvdbyte'] or 0 for e in matched_traffic),
              'match_delay_seconds':{'min':min(m['delay_seconds'] for m in matches),'median':median(m['delay_seconds'] for m in matches),'max':max(m['delay_seconds'] for m in matches)} if matches else None,
              'server_originated_rows':len(outbound),'server_originated_sessions':len(sessions),
              'server_originated_wan_rows':len(wan),'server_originated_destinations':sorted({e['dst'] for e in outbound}),
              'unrelated_dns_rows':len(other_dns),'source_rows':len(events),'rejected_rows':len(dataset['rejected_rows'])}
    coverage=list(warnings)
    if gaps:coverage.append('IPS detections without a compatible traffic summary; preserve as unresolved.')
    if ambiguous:coverage.append('Multiple compatible traffic summaries; no forced association.')
    if dataset['rejected_rows']:coverage.append('Some source rows failed normalization; inspect rejected row references.')
    coverage += ['Endpoint, application and vulnerability telemetry were not supplied; exploitation outcome is unverified.',
                 'Absence of WAN traffic in this export does not prove absence of all outbound activity.',
                 'Traffic byte counters are network accounting, not application or command execution evidence.']
    case_id=hashlib.sha256(json.dumps([target,sorted(e['raw_sha256'] for e in events)],separators=(',',':')).encode()).hexdigest()[:24]
    result = {'case_id':case_id,'schema_version':'2.0','target':target,'disposition':'review_required',
            'investigation':'DMZ web-service IPS campaign','findings':findings,'signature_breakdown':signatures,
            'matches':matches,'unmatched':gaps,'ambiguous':ambiguous,'outbound_sessions':sessions,
            'excluded_dns_refs':[e['evidence_id'] for e in other_dns], 'timeline':timeline,
            'coverage_gaps':coverage,'assessment':{'attack_attempts':'observed signatures, not independent exploit validation',
            'control':'evaluate matched IPS/traffic action pairs', 'compromise':'undetermined; endpoint and application evidence required'}}
    result['detections'] = evaluate(result)
    return result
