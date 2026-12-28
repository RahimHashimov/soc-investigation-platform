# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Evidence graph with explicit provenance and non-causal contextual joins."""
from collections import Counter
from datetime import timedelta
import re
import networkx as nx
from soc.models import utc

ALIASES = re.compile(r'[A-Z][A-Z0-9-]{1,63}\Z')
REF = re.compile(r'[A-Za-z0-9_.:-]{1,100}\Z')
SOURCES = {'application','endpoint','dns','authentication','notable','risk'}


def _reference(value):
    if not isinstance(value,str) or not REF.fullmatch(value):
        raise ValueError('Invalid evidence reference')
    return value


def build_graph(dataset, report, supplemental=()):
    """Use normalized aliases only. Supplemental entity mappings require analyst review.

    Shared identity/time is contextual evidence, not proof of process or attack causality.
    Raw event text, IP addresses, account names and command lines never enter this graph.
    """
    graph=nx.MultiDiGraph()
    known={e[k] for e in dataset['events'] for k in ('src','dst','translated_dst') if e.get(k)}
    target=dataset['target'];known.add(target)
    in_scope={e['evidence_ref'] for e in report['timeline']}
    evidence_ids={e['evidence_id'] for e in dataset['events']}
    if len(evidence_ids)!=len(dataset['events']):raise ValueError('Duplicate evidence identifiers')
    graph.add_node('asset:'+target, kind='asset', label=target, target=True)
    times=[]
    def asset(alias):
        if not isinstance(alias,str) or not ALIASES.fullmatch(alias):raise ValueError('Expected normalized entity alias')
        node='asset:'+alias
        if node not in graph:graph.add_node(node,kind='asset',label=alias,target=alias==target)
        return node
    for e in dataset['events']:
        eid=_reference(e['evidence_id']);t=utc(e['time']).isoformat();times.append(utc(t));en='event:'+eid
        graph.add_node(en,kind='event',label=eid,time=t,source=e['source'],event_type=e['type']+'/'+e['subtype'],in_scope=eid in in_scope)
        graph.add_edge(asset(e['src']),en,relationship='recorded_source',evidence=eid)
        graph.add_edge(en,asset(e['dst']),relationship='recorded_destination',evidence=eid)
        if e.get('translated_dst'):
            graph.add_edge(en,asset(e['translated_dst']),relationship='recorded_translated_destination',evidence=eid)
        if e.get('dns_name'):
            name=e['dns_name']
            if not ALIASES.fullmatch(name):raise ValueError('Expected normalized DNS alias')
            domain='dns:'+name;graph.add_node(domain,kind='dns_alias',label=name)
            graph.add_edge(en,domain,relationship='recorded_dns_name',evidence=eid)
    for match in report['matches']:
        a,b=match['ips_ref'],match['traffic_ref']
        if a not in evidence_ids or b not in evidence_ids:raise ValueError('Graph association references missing evidence')
        graph.add_edge('event:'+a,'event:'+b,relationship='validated_session_association',
                       basis=match['correlation_basis'],control_outcome=match['control_outcome'],evidence=a+'|'+b)
    supplement_accepted=0; supplement_rejected=[]
    window_start=min(times) if times else None;window_end=max(times) if times else None
    for idx,e in enumerate(supplemental,1):
        try:
            if not isinstance(e,dict):raise ValueError('Expected object')
            ref=_reference(e['evidence_ref']);source=e['source_type'];entity=e['entity'];t=utc(e['time'])
            if not isinstance(source,str) or not re.fullmatch(re.escape(source)+r':\d{1,12}',ref):raise ValueError('Supplemental reference must be source:row')
            if source not in SOURCES or entity not in known or entity!=target:raise ValueError('No reviewed mapping to target asset')
            if e.get('mapping_verified') is not True:raise ValueError('Explicit analyst-verified alias mapping required')
            if not window_start or not window_start-timedelta(minutes=15)<=t<=window_end+timedelta(minutes=15):raise ValueError('Not in case observation window')
            event_type=_reference(e['event_type'])
            node='supplement:'+ref
            if node in graph:raise ValueError('Duplicate supplemental reference')
            graph.add_node(node,kind='supplemental_event',label=ref,source=source,time=t.isoformat(),event_type=event_type,in_scope=True)
            graph.add_edge(asset(entity),node,relationship='analyst_mapped_asset_context',evidence=ref,basis='explicit alias mapping and bounded time; no causal claim')
            supplement_accepted+=1
        except (ValueError,TypeError,KeyError):
            supplement_rejected.append({'row':idx,'reason':'invalid identity, time, type or unverified mapping'})
    components=list(nx.weakly_connected_components(graph));root=next((x for x in components if 'asset:'+target in x),set())
    summary={'nodes':graph.number_of_nodes(),'edges':graph.number_of_edges(),'components':len(components),
             'target_component_nodes':len(root),'event_counts':dict(Counter(v['source'] for _,v in graph.nodes(data=True) if v.get('kind')=='event')),
             'session_associations':sum(e['relationship']=='validated_session_association' for _,_,e in graph.edges(data=True)),
             'supplemental_accepted':supplement_accepted,'supplemental_rejected':supplement_rejected,
             'causal_chain_status':'not inferred; graph encodes observed relationships and verified context only'}
    return graph,summary
