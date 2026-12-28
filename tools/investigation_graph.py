# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Export an evidence graph for the normalized FortiGate case and reviewed context."""
import argparse,json
from pathlib import Path
import networkx as nx
from soc.analytics.graph import build_graph
from soc.fortigate.correlate import campaign_report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--normalized',type=Path,required=True);p.add_argument('--supplemental',type=Path);p.add_argument('--out',type=Path,default=Path('data/graph'));a=p.parse_args()
    d=json.loads(a.normalized.read_text());extra=json.loads(a.supplemental.read_text()) if a.supplemental else []
    g,s=build_graph(d,campaign_report(d),extra);a.out.mkdir(parents=True,exist_ok=True)
    (a.out/'graph.json').write_text(json.dumps(nx.node_link_data(g,edges='edges'),indent=2,sort_keys=True)+'\n', encoding='utf-8', newline='\n')
    (a.out/'graph_summary.json').write_text(json.dumps(s,indent=2,sort_keys=True)+'\n', encoding='utf-8', newline='\n')
    nx.write_graphml(g,a.out/'graph.graphml');print(json.dumps(s,indent=2))

if __name__=='__main__':main()
