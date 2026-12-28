# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Generate private normalized evidence and repeatable case/timeline artifacts."""
import argparse
import csv
import json
from pathlib import Path
from soc.fortigate.normalize import read_csv, normalize_batches
from soc.fortigate.correlate import campaign_report


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True)+'\n', encoding='utf-8', newline='\n')


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--normalized',type=Path)
    p.add_argument('--utm',type=Path)
    p.add_argument('--inbound',type=Path)
    p.add_argument('--outbound',type=Path)
    p.add_argument('--target')
    p.add_argument('--out',type=Path,default=Path('data/fortigate'))
    a=p.parse_args()
    if a.normalized:
        if any((a.utm,a.inbound,a.outbound,a.target)):p.error('Choose normalized input or the three raw exports and target.')
        dataset=json.loads(a.normalized.read_text(encoding='utf-8'))
    elif all((a.utm,a.inbound,a.outbound,a.target)):
        dataset=normalize_batches({n:read_csv(getattr(a,n)) for n in ('utm','inbound','outbound')},a.target)
    else:p.error('Supply --normalized or all of --utm, --inbound, --outbound, --target.')
    a.out.mkdir(parents=True,exist_ok=True)
    report=campaign_report(dataset)
    write_json(a.out/'normalized.json',dataset)
    write_json(a.out/'campaign.json',report)
    header=['time','evidence_ref','type','session','src','dst','action','signature','utm_action']
    with (a.out / 'timeline.csv').open(
        'w', newline='', encoding='utf-8'
    ) as f:
        w = csv.DictWriter(
            f,
            fieldnames=header,
            lineterminator='\n'
        )
        w.writeheader()
        w.writerows(report['timeline'])
    print(json.dumps(report['findings'],indent=2))

if __name__=='__main__':main()
