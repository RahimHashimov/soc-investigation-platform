# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Conservative behavioral detection candidates over a normalized campaign window."""


def evaluate(report):
    alerts=[]
    for group in report['signature_breakdown']:
        signature=group['signature'] or ''
        if 'Remote.Code.Execution' in signature and group['events']>=5 and group['sources']>=3:
            alerts.append({'rule_id':'FG-COR-001','title':'Repeated multi-source RCE signature activity',
                           'severity':'high','signature':signature,'event_count':group['events'],
                           'source_count':group['sources'],'evidence_refs':group['evidence_refs'],
                           'threshold':{'events':5,'sources':3}, 'attack_mapping':'T1190 (attempted, not confirmed exploitation)',
                           'disposition':'review exposed asset and application logs; not proof of compromise'})
    for entry in report['unmatched']+report['ambiguous']:
        alerts.append({'rule_id':'FG-COR-002','title':'IPS-to-traffic evidence gap','severity':'informational',
                       'evidence_refs':[entry['ips_ref']]+entry['candidate_refs'],
                       'disposition':'check search time boundary, telemetry coverage and session identity'})
    for entry in report['matches']:
        if entry['control_outcome']!='corroborated_block':
            alerts.append({'rule_id':'FG-COR-003','title':'IPS/traffic control outcome requires review','severity':'high',
                           'evidence_refs':[entry['ips_ref'],entry['traffic_ref']],
                           'disposition':'review policy and application impact before escalation'})
    for session in report['outbound_sessions']:
        if session['destination_role']=='wan':
            alerts.append({'rule_id':'FG-COR-004','title':'Server-originated WAN session in campaign window','severity':'medium',
                           'evidence_refs':session['evidence_refs'],'disposition':'correlate application/process evidence; timing alone is not causation'})
    return alerts
