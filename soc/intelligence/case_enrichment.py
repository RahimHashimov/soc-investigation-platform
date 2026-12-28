# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only
"""Separate append-only journal: the original evidence snapshot is immutable."""
from datetime import datetime, timezone
from contextlib import closing
from pathlib import Path
import json
import sqlite3


class CaseEnrichmentStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS case_enrichment
                (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL,
                candidate_id TEXT NOT NULL, recorded_at TEXT NOT NULL, result TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS case_enrichment_case ON case_enrichment(case_id,id)")

    def append(self, case_id, candidate_id, result):
        when = datetime.now(timezone.utc).isoformat()
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("INSERT INTO case_enrichment(case_id,candidate_id,recorded_at,result) VALUES (?,?,?,?)",
                             (case_id, candidate_id, when, json.dumps(result, sort_keys=True)))
            entry_id = row.lastrowid
        return {"id": entry_id, "case_id": case_id, "candidate_id": candidate_id,
                "recorded_at": when, "result": result}

    def list(self, case_id, after=0, limit=100):
        if type(after) is not int or after < 0 or type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid journal cursor or limit")
        with closing(sqlite3.connect(self.path)) as db, db:
            rows = db.execute("SELECT id,candidate_id,recorded_at,result FROM case_enrichment WHERE case_id=? AND id>? ORDER BY id LIMIT ?",
                              (case_id, after, limit)).fetchall()
        return [{"id": i, "case_id": case_id, "candidate_id": c, "recorded_at": when, "result": json.loads(result)}
                for i, c, when, result in rows]
