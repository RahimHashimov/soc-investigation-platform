# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Audit an operator-exported grouped candidate pivot; emit a sanitized evidence report."""
import argparse
import hashlib
from io import BytesIO
import json
from pathlib import Path

import pandas as pd

from soc.analytics.pivot import audit_pivot


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv",type=Path,required=True)
    parser.add_argument("--review",type=Path,required=True)
    parser.add_argument("--out",type=Path,default=Path("data/candidate-pivot-audit.json"))
    args=parser.parse_args()
    raw=args.csv.read_bytes()
    report=audit_pivot(pd.read_csv(BytesIO(raw)),json.loads(args.review.read_text()))
    report["source_sha256"]=hashlib.sha256(raw).hexdigest()
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps({k:report[k] for k in ("matching_features","feature_count","status","disposition")},indent=2))
    raise SystemExit(0 if report["status"]=="feature_reconciled" else 1)


if __name__=="__main__":
    main()
