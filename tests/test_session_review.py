# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Synthetic regression fixtures; measured evidence uses separate private exports."""
import json
import pandas as pd
import unittest
from soc.analytics.session_review import audit_context


def fixture():
    start='2026-01-01T10:00:00Z'; early='2026-01-01T10:00:10Z'; late='2026-01-01T10:00:16Z'
    destinations=[f'192.0.2.{i}' for i in range(1,8)]
    pivot=pd.DataFrame([{'ml_dst':dest,'ml_port':443,'ml_action':'client-rst','ml_dstrole':'wan',
                        'ml_utm':'allow' if i>=5 else 'unknown','events':1,'sent_bytes':10,'received_bytes':v}
                        for i,(dest,v) in enumerate(zip(destinations,[100,90,80,70,60,3,2]))])
    app=pd.DataFrame([{'dst':d,'port':443,'svc':'HTTPS','app_name':'unknown','app_category':'unscanned','fqdn':'unknown',
                       'events':2 if i==0 else 1,'received_bytes':180 if i==0 else v}
                       for i,(d,v) in enumerate(zip(destinations[:5],[100,90,80,70,60]))])
    lifecycle=pd.DataFrame([{'_time':early,'sid':1,'act':'accept','role':'lan','duration':10,'received':80},
                            {'_time':late,'sid':1,'act':'client-rst','role':'lan','duration':16,'received':100}])
    source='198.51.100.20'
    ssl=pd.DataFrame([{'_time':early,'ssl_logid':1700062307,'ssl_sessionid':i,'ssl_srcip':source,
                       'ssl_dstip':d,'ssl_dstport':443,'ssl_hostname':'osce140-en.fbs25.trendmicro.com','ssl_action':'info'}
                      for i,d in enumerate(destinations[5:],2)])
    paired=pd.DataFrame([dict(_time=time,sourcetype=st,device='private-device',vdom='private-vdom',sid=i,src=source,dst=d,
                              port=443,act=action,utm_act=utm,sent=sent,received=recv,duration=duration)
                         for i,(d,v) in enumerate(zip(destinations[5:],[3,2]),2)
                         for time,st,action,utm,sent,recv,duration in [(early,'fortigate_utm','info',None,None,None,None),
                            (late,'fortigate_traffic','client-rst','allow',10,v,6)]])
    review={'entity_ref':'ENTITY-00001','source_ip':source,'earliest':start,'latest_exclusive':'2026-01-01T11:00:00Z',
            'expected_feature_observation':{'total_events':7,'distinct_destinations':7,'distinct_ports':1,'denied_events':0,
                                            'sent_bytes':70,'received_bytes':405}}
    return dict(pivot=pivot,review=review,application=app,lifecycle=lifecycle,ssl=ssl,paired=paired)


class SessionReviewTests(unittest.TestCase):
    def test_exact_context_and_privacy(self):
        args=fixture(); result=audit_context(**args)
        assert result['accounting']['matched_earlier_snapshots']==1
        assert result['accounting']['target_additional_received_bytes']==80
        assert result['ssl_review']['matched_sessions']==2
        assert result['ssl_review']['traffic_received_bytes']==5
        assert result['disposition']=='unreviewed_independent_evidence_required'
        output=json.dumps(result)
        for private in ('198.51.100.20','192.0.2.1','private-device','private-vdom'):
            assert private not in output


    def test_reject_inconsistent_context(self):
        cases = [
            ('lifecycle','received',0,101),
            ('lifecycle','received',1,99),
            ('lifecycle','sid',0,999),
            ('lifecycle','_time',0,'2026-01-01T10:00:10'),
            ('lifecycle','_time',1,'2026-01-01T11:00:00Z'),
            ('application','received_bytes',0,179),
            ('paired','duration',1,5),
            ('paired','dst',1,'192.0.2.200'),
            ('paired','received',1,4),
            ('ssl','ssl_sessionid',0,99),
            ('ssl','ssl_action',0,'block'),
        ]
        for which, column, row, value in cases:
            with self.subTest(which=which, column=column, row=row, value=value):
                args=fixture(); args[which].loc[row,column]=value
                with self.assertRaises(ValueError):
                    audit_context(**args)
