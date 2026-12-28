# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Run both investigation paths and export reviewable case snapshots."""
import argparse
import json
from pathlib import Path
from datetime import datetime, timezone
from investigation import investigate
from soc.replay import ReplayBackend


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=Path("data/replay"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for name in ("network", "endpoint"):
        payload = json.loads(Path(f"examples/{name}_alert.json").read_text())
        anchor = datetime.fromisoformat(payload["result"]["_time"])
        # Deterministic replay clock: ten minutes after the fixture's anchor.
        from datetime import timedelta
        report = investigate(payload, ReplayBackend(), now=anchor + timedelta(minutes=10))
        file = args.out / f"{name}_case.json"
        file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"{name}: {report['evidence_count']} rows | {report['triage']['priority']} | {file}")


if __name__ == "__main__":
    main()
