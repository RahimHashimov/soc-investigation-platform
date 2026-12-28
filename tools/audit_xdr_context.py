# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Produce sanitized OAT/Workbench association evidence from private CSV exports."""
import argparse
import csv
import hashlib
from io import StringIO
import json
from pathlib import Path

from soc.analytics.xdr_review import audit_xdr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('oat', 'workbench', 'review', 'out'):
        parser.add_argument('--'+name, required=True, type=Path)
    args = parser.parse_args()
    inputs = {}
    for name in ('oat', 'workbench'):
        path = getattr(args, name)
        if path.stat().st_size > 32*1024*1024:
            raise ValueError('Export exceeds 32 MiB')
        inputs[name] = path.read_bytes()
    def projection(raw):
        reader = csv.DictReader(StringIO(raw.decode('utf-8-sig'), newline=''))
        if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError('Missing or duplicate CSV headers')
        rows = list(reader)
        if any(None in row or None in row.values() for row in rows):
            raise ValueError('Malformed CSV row')
        return rows
    review = json.loads(args.review.read_text())
    report = audit_xdr(projection(inputs['oat']), projection(inputs['workbench']),
                       review['earliest'], review['latest_exclusive'])
    report['source_sha256'] = {name: hashlib.sha256(raw).hexdigest() for name, raw in inputs.items()}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x') as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write('\n')


if __name__ == '__main__':
    main()
