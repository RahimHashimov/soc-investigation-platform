# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Synthetic regression records, separate from the measured private export."""
import json
import unittest
from soc.analytics.xdr_review import audit_xdr

START = '2026-01-01T10:00:00Z'
END = '2026-01-01T11:00:00Z'


def inputs():
    oat = {'_time':'2026-01-01T10:00:10Z', 'sourcetype':'xdr_oat', 'id':'private-row-1',
           'endpoint_ref':'a'*64, 'detail.eventTime':'1767261610000', 'detail.uuid':'private-event',
           'detail.eventHashId':'private-event-hash', 'detail.processName':r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
           'detail.processPid':'777', 'detail.processFileHashSha256':'b'*64, 'detail.processSigner{}':'Microsoft Windows',
           'detail.processSignerValid{}':'true', 'filter.id':'private-rule', 'filter.name':'private-rule-name',
           'filter.level':'high', 'filter.techniques{}':'T1059.001\nT1059.001'}
    repeated = dict(oat, sourcetype='vision_one:oat', **{'detail.uuid':'private-event\nprivate-event'})
    alert = {'_time':'2026-01-01T10:01:00Z','sourcetype':'vision_one:workbench','id':'private-alert','incidentId':'',
             'createdDateTime':'2026-01-01T10:01:00Z','updatedDateTime':'2026-01-01T10:01:00+00:00',
             'model':'private-model','severity':'high\nhigh','score':'57','status':'Open','investigationStatus':'New',
             'investigationResult':'No Findings','matchedRules{}.matchedFilters{}.matchedEvents{}.uuid':'private-event\nprivate-event',
             'matchedRules{}.matchedFilters{}.mitreTechniqueIds{}':'T1059.001'}
    dup = dict(alert, sourcetype='xdr_alerts_wb', updatedDateTime='2026-01-01T10:01:00Z')
    update = dict(dup, incidentId='private-incident',updatedDateTime='2026-01-01T10:02:00Z',_time='2026-01-01T10:02:02Z')
    return [oat,repeated], [update,dup,alert]


class XdrReviewTests(unittest.TestCase):
    def test_duplicates_updates_and_privacy(self):
        oat, wb = inputs()
        report = audit_xdr(oat, wb, START, END)
        self.assertEqual(report['oat']['unique_events'], 1)
        self.assertEqual(report['oat']['unique_high_pairs'], 1)
        self.assertEqual(report['oat']['raw_high_rows'], 2)
        self.assertEqual(report['workbench']['unique_alerts'], 1)
        self.assertEqual(report['workbench']['distinct_snapshot_versions'], 2)
        self.assertEqual(report['workbench']['duplicate_version_rows'], 1)
        self.assertEqual(report['workbench']['latest_distinct_incidents'], 1)
        self.assertEqual(report['workbench']['alerts'][0]['event_to_alert_creation_seconds'], {'EVENT-001':50})
        self.assertEqual(report['scope']['endpoint_guid_validation'],'complete')
        for secret in ('private-event','private-alert','private-rule','private-model','private-incident','a'*64,'b'*64):
            self.assertNotIn(secret,json.dumps(report))
        self.assertEqual(report,audit_xdr(oat[::-1],wb[::-1],START,END))

    def test_missing_endpoint_hash_is_explicit(self):
        oat, wb = inputs()
        for row in oat:
            row['endpoint_ref']=''
        report=audit_xdr(oat, wb, START, END)
        self.assertEqual(report['scope']['missing_endpoint_ref_rows'],2)
        self.assertEqual(report['scope']['observed_distinct_nonempty_endpoint_refs'],0)
        self.assertEqual(report['scope']['endpoint_guid_validation'],'incomplete')
        self.assertEqual(report['workbench']['linked_oat_events'],1)

    def test_unknown_reference_not_joined_by_time(self):
        oat, wb=inputs()
        for row in wb:
            row['matchedRules{}.matchedFilters{}.matchedEvents{}.uuid']='unrelated-event'
        report=audit_xdr(oat,wb,START,END)
        self.assertEqual(report['workbench']['linked_oat_events'],0)
        self.assertEqual(report['workbench']['unmatched_distinct_event_references'],1)

    def test_inconsistent_rows_rejected(self):
        cases=[('oat',1,'detail.processPid','999'),('oat',1,'filter.level','low'),
               ('oat',1,'endpoint_ref','c'*64),('oat',1,'detail.uuid','a\nb'),
               ('oat',1,'_time','2026-01-01T11:00:00Z'),('oat',1,'detail.eventTime','1767265210000'),
               ('oat',1,'detail.processFileHashSha256','bad'),('oat',1,'filter.techniques{}','bad'),
               ('wb',1,'score','58'),('wb',0,'updatedDateTime','2026-01-01T09:00:00Z'),
               ('wb',0,'_time','2026-01-01T10:02:00'),('wb',0,'createdDateTime','2026-01-01T10:00:00Z'),
               ('wb',0,'severity','high\nlow')]
        for name,index,col,value in cases:
            with self.subTest(name=name,col=col):
                oat, wb=inputs()
                (oat if name=='oat' else wb)[index][col]=value
                with self.assertRaises(ValueError):
                    audit_xdr(oat,wb,START,END)
