# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Evaluate private baseline CSV batches without exposing identifiers or saving a fitted model."""
import argparse
import json
from importlib.metadata import version
from pathlib import Path

from soc.analytics.behavior import audit_frame, evaluate_frame
from soc.analytics.inputs import load_hourly_exports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, nargs="+", required=True)
    parser.add_argument("--out", type=Path, default=Path("data/behavior.json"))
    args = parser.parse_args()
    frame, sources = load_hourly_exports(args.csv)
    report = evaluate_frame(frame)
    report["input_audit"] = audit_frame(frame)
    report["source_manifest"] = sources
    report["software_versions"] = {name: version(name) for name in ("numpy", "pandas", "scikit-learn")}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report["observed"], indent=2))


if __name__ == "__main__":
    main()
