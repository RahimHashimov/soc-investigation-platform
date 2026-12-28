# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded Splunk collection for the FortiGate campaign analyzer."""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from soc.models import utc
from soc.search import SearchFailure
from .normalize import normalize_batches
from .correlate import campaign_report
from .spl import extraction
import hashlib
import json


@dataclass(frozen=True)
class CampaignQuery:
    name: str
    spl: str
    earliest: datetime
    latest: datetime
    limit: int = 5000


def plan_campaign(payload, now=None):
    now=now or datetime.now(timezone.utc)
    if not isinstance(payload,dict) or not isinstance(payload.get('target'),str) or '%' in payload['target']:
        raise ValueError('Provide target IP, earliest and latest timestamps')
    target=str(ip_address(payload['target']))
    start,end=utc(payload.get('earliest')),utc(payload.get('latest'))
    if not start<end<=now or end-start>timedelta(hours=48):
        raise ValueError('Campaign window must be historical, positive, and at most 48 hours')
    margin_end=min(end+timedelta(minutes=15),now)
    suffix=' | sort 0 _time | table _time host sourcetype _raw | head 5001'
    specs=[('utm',f'search index=fortinet sourcetype=fortigate_utm\n{extraction("subtype","dstip")}\n| where fg_subtype="ips" AND fg_dstip="{target}"',start,end),
           ('inbound',f'search index=fortinet sourcetype=fortigate_traffic\n{extraction("dstip","tranip")}\n| where fg_dstip="{target}" OR fg_tranip="{target}"',start,margin_end),
           ('outbound',f'search index=fortinet sourcetype=fortigate_traffic\n{extraction("srcip")}\n| where fg_srcip="{target}"',start,end)]
    return target,[CampaignQuery(n,s+suffix,a,b) for n,s,a,b in specs],margin_end<end+timedelta(minutes=15)


def investigate_campaign(payload,backend,now=None):
    target,queries,partial=plan_campaign(payload,now)
    batches={}; warnings=[]
    for query in queries:
        result=backend.search(query)
        batches[query.name]=result.rows
        if not result.rows:warnings.append(f'{query.name}: no matching records returned; validate source coverage.')
        warnings.extend(f'{query.name}: {w}' for w in result.warnings)
        if result.limited:warnings.append(f'{query.name}: row limit reached; evidence incomplete.')
    if partial:warnings.append('Traffic closing margin not fully elapsed.')
    dataset=normalize_batches(batches,target)
    report=campaign_report(dataset,warnings)
    # Store only sanitized results, scope and source projection (not arbitrary SPL/raw).
    report['collection']=[{'name':q.name,'earliest':q.earliest.isoformat(),'latest_exclusive':q.latest.isoformat(),'limit':q.limit,'returned_rows':len(batches[q.name])} for q in queries]
    report['evidence_projection']=dataset
    report['case_id']=hashlib.sha256(json.dumps([report['case_id'],target,report['collection']],sort_keys=True).encode()).hexdigest()[:24]
    return report
