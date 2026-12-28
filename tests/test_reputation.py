# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

import requests
import pytest
from soc.intelligence.reputation import ReputationClient,public_ip

class Response:
    def __init__(self,status,body=None):self.status_code=status;self.body=body
    def json(self):return self.body

class HTTP:
    def __init__(self,r):self.r=r;self.calls=[]
    def get(self,url,**kwargs):self.calls.append((url,kwargs));return self.r

@pytest.mark.parametrize('bad',['127.0.0.1','10.0.0.2','192.0.2.1','224.0.0.1','::1','fe80::1','not-ip'])
def test_reject_nonpublic(bad):
    with pytest.raises(ValueError):public_ip(bad)

def test_explicit_consent_and_cache(tmp_path):
    h=HTTP(Response(200,{'data':{'attributes':{'last_analysis_stats':{'malicious':2,'suspicious':1,'harmless':40,'undetected':10},'last_analysis_date':12345}}}));clock=[1000]
    c=ReputationClient(tmp_path/'cache',{'virustotal':'test-credential'},h,ttl=10,clock=lambda:clock[0])
    assert c.lookup('8.8.8.8','virustotal')['status']=='disabled' and not h.calls
    a=c.lookup('8.8.8.8','virustotal',consent=True,enabled=True)
    assert a['status']=='observed' and a['findings']['malicious']==2 and not a['cached']
    assert h.calls[0][1]['allow_redirects'] is False and h.calls[0][1]['headers']['x-apikey']=='test-credential'
    assert c.lookup('8.8.8.8','virustotal',consent=True,enabled=True)['cached'] and len(h.calls)==1
    clock[0]+=11;assert not c.lookup('8.8.8.8','virustotal',consent=True,enabled=True)['cached'] and len(h.calls)==2

def test_rate_limit_and_invalid_schema(tmp_path):
    h=HTTP(Response(429));c=ReputationClient(tmp_path/'cache',{'abuseipdb':'test'},h)
    assert c.lookup('8.8.8.8','abuseipdb',enabled=True,consent=True)['status']=='rate_limited'
    h.r=Response(200,{'data':{'abuseConfidenceScore':200,'totalReports':10}})
    assert c.lookup('8.8.8.8','abuseipdb',enabled=True,consent=True)['status']=='unavailable'
    h.r=Response(200,{'data':{'abuseConfidenceScore':20,'totalReports':10}})
    assert c.lookup('8.8.8.8','abuseipdb',enabled=True,consent=True)['findings']['abuse_confidence_score']==20
    assert h.calls[-1][1]['headers']['Key']=='test'

def test_provider_transport_failure(tmp_path):
    class Unavailable:
        def get(self,*args,**kwargs):raise requests.Timeout('unexpected private response detail')
    c=ReputationClient(tmp_path/'cache',{'virustotal':'test'},Unavailable())
    result=c.lookup('8.8.8.8','virustotal',consent=True,enabled=True)
    assert result['status']=='unavailable' and 'private response detail' not in str(result)
