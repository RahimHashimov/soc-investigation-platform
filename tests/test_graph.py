# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

import json
from pathlib import Path
import pytest
from soc.analytics.graph import build_graph
from soc.fortigate.correlate import campaign_report

DATA=json.loads(Path('evidence/fortigate/normalized.json').read_text())
CASE=campaign_report(DATA)

def test_graph_real_export():
    g,s=build_graph(DATA,CASE)
    assert (s['nodes'],s['edges'],s['components'])==(240,550,2)
    assert s['session_associations']==56 and s['supplemental_accepted']==0
    assert sum(1 for _,v in g.nodes(data=True) if v.get('kind')=='event')==190
    # The unrelated DNS component must not be joined merely because it shares a window.
    import networkx as nx
    target=nx.node_connected_component(g.to_undirected(),'asset:'+DATA['target'])
    assert all('event:'+ref not in target for ref in CASE['excluded_dns_refs'])

def test_explicit_context_mapping():
    base={'evidence_ref':'application:0001','source_type':'application','time':CASE['timeline'][0]['time'],'entity':DATA['target'],'event_type':'http_response','mapping_verified':True}
    g,s=build_graph(DATA,CASE,[base,base|{'evidence_ref':'application:0002','mapping_verified':False},base|{'evidence_ref':'application:0003','time':'2025-01-01T00:00:00Z'},base|{'evidence_ref':'application:0004','entity':'LAN-999'}])
    assert s['supplemental_accepted']==1 and len(s['supplemental_rejected'])==3
    assert list(g.get_edge_data('asset:'+DATA['target'],'supplement:application:0001').values())[0]['relationship']=='analyst_mapped_asset_context'

def test_duplicate_evidence_rejected():
    with pytest.raises(ValueError):build_graph(DATA|{'events':DATA['events']+[DATA['events'][0]]},CASE)
