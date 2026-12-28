# SPDX-FileCopyrightText: 2026 Rahim Hashimov
# SPDX-License-Identifier: GPL-3.0-only

"""Local SQLite case snapshots; concurrent duplicate saves retain first write."""
from contextlib import closing
from pathlib import Path
import json
import sqlite3


class CaseStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY, report TEXT NOT NULL)")

    def get(self, case_id):
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute("SELECT report FROM cases WHERE id=?", (case_id,)).fetchone()
        return json.loads(row[0]) if row else None

    def save(self, case):
        with closing(sqlite3.connect(self.path)) as db, db:
            cursor = db.execute("INSERT OR IGNORE INTO cases VALUES (?,?)",
                                (case["case_id"], json.dumps(case, sort_keys=True)))
            inserted = cursor.rowcount == 1
        return self.get(case["case_id"]), inserted
