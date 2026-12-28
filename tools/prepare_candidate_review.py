# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Produce a private, scoped SPL pivot from the evaluated feature exports."""
import argparse
import json
from pathlib import Path

from soc.analytics.inputs import load_hourly_exports
from soc.analytics.review import prepare_review


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, nargs="+", required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--rank", type=int, default=1)
    parser.add_argument("--out", type=Path, default=Path("private/anomaly-review.json"))
    args = parser.parse_args()
    frame, manifest = load_hourly_exports(args.csv)
    report = json.loads(args.report.read_text())
    review = prepare_review(frame, manifest, report, args.rank)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    # Refuse to overwrite an existing analyst's review.
    with args.out.open("x", encoding="utf-8") as file:
        json.dump(review, file, indent=2)
        file.write("\n")
    print("Private review created; do not commit or publish it.")


if __name__ == "__main__":
    main()
