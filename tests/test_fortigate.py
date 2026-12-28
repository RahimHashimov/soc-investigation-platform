# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
import pytest
from soc.fortigate.normalize import parse_raw, normalize_batches
from soc.fortigate.correlate import campaign_report, compatible
from soc.fortigate.live import plan_campaign
from soc.search import SearchResult, SearchFailure
from app import create_app
from soc.store import CaseStore

DATA = json.loads(Path('evidence/fortigate/normalized.json').read_text())
CASE = json.loads(Path('evidence/fortigate/campaign.json').read_text())


def test_exact_replay():
    assert campaign_report(DATA)==CASE


def test_observed_event_counts():
    f=CASE['findings']; assert f['source_rows']==190 and f['ips_events']==57 and f['unique_sources']==40
    assert f['severity_counts']=={'critical':32,'high':1,'low':24}
    assert f['matched_ips_events']==f['corroborated_blocks']==56
    assert f['session_match_rate_pct']==98.25 and f['unmatched_ips_events']==1
    assert f['unrelated_dns_rows']==58 and f['rejected_rows']==0


def test_outbound_sessions_not_snapshot_counts():
    assert CASE['findings']['server_originated_rows']==19
    assert CASE['findings']['server_originated_sessions']==9
    assert CASE['findings']['server_originated_wan_rows']==0
    assert sum(x['sent_bytes_latest'] for x in CASE['outbound_sessions'])==36019
    assert sum(x['received_bytes_latest'] for x in CASE['outbound_sessions'])==105594
    assert all(x['is_terminal'] for x in CASE['outbound_sessions'])


def test_source_and_nat_correlation():
    m=CASE['matches'][0]; ev={e['evidence_id']:e for e in DATA['events']}
    assert compatible(ev[m['ips_ref']],ev[m['traffic_ref']])
    for field in ('src','srcport','proto','policy','translated_dst','tranport','device','vdom','session'):
        bad=copy.deepcopy(ev[m['traffic_ref']]); bad[field]='wrong'
        assert not compatible(ev[m['ips_ref']],bad)


def test_time_window_rejects_reused_session():
    m=CASE['matches'][0]; ev={e['evidence_id']:e for e in DATA['events']}
    bad=copy.deepcopy(ev[m['traffic_ref']]);bad['time']='2027-01-01T00:00:00+00:00'
    assert not compatible(ev[m['ips_ref']],bad)


def test_ambiguous_match_never_forces_join():
    data=copy.deepcopy(DATA); ref=CASE['matches'][0]['traffic_ref']; copy_row=copy.deepcopy(next(e for e in data['events'] if e['evidence_id']==ref));copy_row['evidence_id']='duplicate:0001';data['events'].append(copy_row)
    result=campaign_report(data); assert result['findings']['ambiguous_ips_events']==1
    assert result['findings']['corroborated_blocks']==55


def test_conflicting_action_is_not_block():
    data=copy.deepcopy(DATA);ref=CASE['matches'][0]['traffic_ref'];next(e for e in data['events'] if e['evidence_id']==ref)['utmaction']='allow'
    assert campaign_report(data)['findings']['corroborated_blocks']==55


def test_missing_fields_never_silent():
    result=normalize_batches({'utm':[{'_time':'2026-01-01T00:00:00Z','_raw':'bad'}]},'10.0.0.2')
    assert not result['events'] and len(result['rejected_rows'])==1
    assert campaign_report(result)['findings']['session_match_rate_pct'] is None


def payload(): return {'target':'10.0.0.2','earliest':'2026-12-23T00:00:00Z','latest':'2026-12-24T00:00:00Z'}


def test_strict_live_scope():
    _,q,partial=plan_campaign(payload(),datetime(2026,12,25,tzinfo=timezone.utc));assert len(q)==3 and not partial
    assert all('head 5001' in x.spl for x in q)
    assert (q[1].latest-q[0].latest).total_seconds()==900
    for change in ({'target':'10.0.0.2" | search *'},{'latest':'2027-12-01T00:00:00Z'},{'earliest':'2026-01-01T00:00:00Z'}):
        with pytest.raises(ValueError): plan_campaign(payload()|change,datetime(2026,12,25,tzinfo=timezone.utc))


def test_live_api_auth_and_persistence(tmp_path):
    class Backend:
        def search(self, query):
            return SearchResult([],limited=query.name=='inbound')
    app=create_app(Backend(),CaseStore(tmp_path/'db'),token='secret',allow_loopback=False).test_client()
    assert app.post('/campaigns',json=payload()).status_code==401
    headers={'Authorization':'Bearer secret'}
    r=app.post('/campaigns',json=payload(),headers=headers); assert r.status_code==201
    case=r.json['case'];assert any('row limit' in x for x in case['coverage_gaps'])
    assert app.get('/cases/'+case['case_id'],headers=headers).json['case_id']==case['case_id']
    assert app.post('/campaigns',json=payload(),headers=headers).status_code==200


def test_payload_projection_no_raw():
    raw='devid=secret-device vd=root sessionid=99 type=utm subtype=ips srcip=10.0.0.1 dstip=10.0.0.2 proto=6 srcport=50000 dstport=80 action=dropped url="a private command" policyid=99'
    dataset=normalize_batches({'utm':[{'_raw':raw,'_time':'2026-01-01T00:00:00Z'}]},'10.0.0.2')
    s=json.dumps(dataset);assert 'secret-device' not in s and '10.0.0.1' not in s and 'a private command' not in s
    assert len(dataset['events'][0]['raw_sha256'])==64


def test_detection_regression():
    detects=CASE['detections'];assert [d['rule_id'] for d in detects]==['FG-COR-001','FG-COR-002']
    assert detects[0]['event_count']==29 and detects[0]['source_count']==21
    assert len(detects[0]['evidence_refs'])==29
