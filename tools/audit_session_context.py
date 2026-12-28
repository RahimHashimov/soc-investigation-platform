# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Audit private, operator-scoped candidate context exports; emit aggregate evidence only."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path

import pandas as pd
from soc.analytics.session_review import audit_context


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('pivot','application','lifecycle','ssl','paired','review','out'):
        parser.add_argument('--'+name, type=Path, required=True)
    args=parser.parse_args()
    inputs={name:getattr(args,name).read_bytes() for name in ('pivot','application','lifecycle','ssl','paired')}
    report=audit_context(**{name:pd.read_csv(BytesIO(raw)) for name,raw in inputs.items()},
                         review=json.loads(args.review.read_text()))
    report['source_sha256']={name:hashlib.sha256(raw).hexdigest() for name,raw in inputs.items()}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open('x') as out:
        json.dump(report,out,indent=2,sort_keys=True)
        out.write('\n')

if __name__=='__main__':
    main()
