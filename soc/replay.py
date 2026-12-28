# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Offline replay of supplied fixtures. Does not execute SPL."""
import csv
import json
from pathlib import Path
from .models import utc
from .search import SearchResult

ROOT = Path(__file__).resolve().parents[1]


class ReplayBackend:
    def __init__(self, root=ROOT / "examples"):
        self.root = Path(root)

    def search(self, query):
        if query.alert.kind == "network":
            with (self.root / "network_events.csv").open(newline="", encoding="utf-8") as file:
                rows = [dict(row, _time=row["timestamp"]) for row in csv.DictReader(file)]
            rows = [row for row in rows if row["src_ip"] == query.alert.entity]
        else:
            rows = json.loads((self.root / "endpoint_events.json").read_text(encoding="utf-8"))
            rows = [row for row in rows if row["host"].lower() == query.alert.host]
        rows = sorted((row for row in rows if query.earliest <= utc(row["_time"]) < query.latest),
                      key=lambda row: utc(row["_time"]))
        return SearchResult(rows[:query.limit], len(rows) > query.limit)
