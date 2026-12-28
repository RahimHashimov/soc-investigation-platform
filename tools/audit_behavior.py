# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Audit a private hourly firewall CSV and emit aggregates without entity identifiers."""
import argparse
import hashlib
import json
from pathlib import Path

import pandas as pd

from soc.analytics.behavior import audit_frame


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("data/behavior-audit.json"))
    args = parser.parse_args()
    report = audit_frame(pd.read_csv(args.csv))
    report["source_sha256"] = hashlib.sha256(args.csv.read_bytes()).hexdigest()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
