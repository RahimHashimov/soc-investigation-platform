# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

import json
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import pytest
from app import create_app
from soc.jobs import JobStore,QueueFull
from soc.store import CaseStore
from soc.worker import execute_one
from soc.replay import ReplayBackend
from soc.search import SearchFailure

HEADERS={'Authorization':'Bearer test-token'}
def alert():return json.loads(Path('examples/network_alert.json').read_text())

def test_queue_atomic_claim(tmp_path):
    q=JobStore(tmp_path/'jobs');job,created=q.submit('alert',alert());assert created
    assert not q.submit('alert',alert())[1]
    with ThreadPoolExecutor(max_workers=8) as pool:claims=list(pool.map(lambda _:q.claim(),range(8)))
    assert sum(c is not None for c in claims)==1
    assert q.get(job['id'])['state']=='running'

def test_expired_lease_fencing_and_retry(tmp_path):
    now=[1000];q=JobStore(tmp_path/'jobs',clock=lambda:now[0],lease_seconds=10,max_attempts=3)
    j,_=q.submit('alert',alert());a=q.claim();now[0]+=11;b=q.claim()
    assert b['attempts']==2 and not q.finish(a,case_id='stale')
    assert q.finish(b,retry=True,error='upstream');assert q.claim() is None
    now[0]+=5;c=q.claim();assert c['attempts']==3
    assert q.finish(c,retry=True,error='upstream') and q.get(j['id'])['state']=='failed'

def test_queue_capacity(tmp_path):
    q=JobStore(tmp_path/'jobs',max_pending=1);q.submit('alert',alert())
    p=alert();p['sid']='unique'
    with pytest.raises(QueueFull):q.submit('alert',p)


def test_api_worker_end_to_end(tmp_path):
    q=JobStore(tmp_path/'jobs');store=CaseStore(tmp_path/'cases');back=ReplayBackend()
    app=create_app(back,store,token='test-token',allow_loopback=False,jobs=q).test_client()
    assert app.post('/jobs',json={'kind':'alert','payload':alert()}).status_code==401
    r=app.post('/jobs',json={'kind':'alert','payload':alert()},headers=HEADERS);assert r.status_code==202
    jid=r.json['job']['id'];assert execute_one(q,store,back)
    j=app.get('/jobs/'+jid,headers=HEADERS).json['job'];assert j['state']=='succeeded' and 'payload' not in j
    assert app.get('/cases/'+j['case_id'],headers=HEADERS).status_code==200
    assert app.get('/metrics').status_code==401
    m=app.get('/metrics',headers=HEADERS);assert m.status_code==200 and b'soc_jobs{state="succeeded"} 1.0' in m.data
    assert app.post('/jobs',json={'kind':'alert','payload':alert()},headers=HEADERS).status_code==200
    assert not execute_one(q,store,back)

def test_upstream_failure_pending_retry(tmp_path):
    class Bad:
        def search(self,query):raise SearchFailure('private details')
    q=JobStore(tmp_path/'jobs');s=CaseStore(tmp_path/'cases');j,_=q.submit('alert',alert());assert execute_one(q,s,Bad())
    assert q.get(j['id'])['state']=='queued' and q.get(j['id'])['error']=='upstream search failed'

def test_metrics_scraper_cannot_access_cases(tmp_path,monkeypatch):
    f=tmp_path/'scrape-token';f.write_text('metrics-only')
    monkeypatch.setenv('SOC_METRICS_TOKEN_FILE',str(f))
    app=create_app(ReplayBackend(),CaseStore(tmp_path/'cases'),token='api-only',allow_loopback=False).test_client()
    h={'Authorization':'Bearer metrics-only'}
    assert app.get('/metrics',headers=h).status_code==200
    assert app.get('/cases/missing',headers=h).status_code==401
    assert app.post('/jobs',json={'kind':'alert','payload':alert()},headers=h).status_code==401
