"""Append-only analyst ticket entries, separate from the original evidence snapshot."""
from datetime import datetime, timezone
from contextlib import closing
from pathlib import Path
import json
import sqlite3

STATUSES = {"open_pending_analyst_review", "in_progress", "pending_enrichment", "escalated", "closed"}
SEVERITIES = {"informational", "low", "medium", "high", "critical"}


class TicketJournal:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS ticket_entries
                (id INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT NOT NULL, recorded_at TEXT NOT NULL,
                 entry TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS ticket_case ON ticket_entries(case_id,id)")

    def append(self, case_id, body):
        if not isinstance(body, dict) or not {"note"} <= set(body) <= {"note", "status", "severity"}:
            raise ValueError("Expected note and optional status / severity")
        note = body["note"]
        if not isinstance(note, str) or not 1 <= len(note.strip()) <= 4000:
            raise ValueError("A nonempty analyst note up to 4000 characters is required")
        entry = {"note": note.strip(), "actor": "authenticated_analyst"}
        if "status" in body:
            if not isinstance(body["status"], str) or body["status"] not in STATUSES:
                raise ValueError("Invalid ticket status")
            entry["status"] = body["status"]
        if "severity" in body:
            if not isinstance(body["severity"], str) or body["severity"] not in SEVERITIES:
                raise ValueError("Invalid ticket severity")
            entry["severity"] = body["severity"]
        # A local shared API credential identifies a role, not an individual analyst.
        when = datetime.now(timezone.utc).isoformat()
        with closing(sqlite3.connect(self.path)) as db, db:
            new = db.execute("INSERT INTO ticket_entries(case_id,recorded_at,entry) VALUES (?,?,?)",
                             (case_id, when, json.dumps(entry))).lastrowid
        return {"id": new, "case_id": case_id, "recorded_at": when, **entry}

    def current(self, case, after=0):
        current = dict(case["ticket"])
        if type(after) is not int or after < 0:
            raise ValueError("Invalid ticket cursor")
        with closing(sqlite3.connect(self.path)) as db, db:
            for field, column in (("status", "status"), ("severity", "severity_recommendation")):
                # SQLite JSON is built into supported modern SQLite; fixed paths only.
                row = db.execute("SELECT entry FROM ticket_entries WHERE case_id=? AND json_type(entry,?) IS NOT NULL ORDER BY id DESC LIMIT 1",
                                 (case["case_id"], "$." + field)).fetchone()
                if row:
                    current[column] = json.loads(row[0])[field]
            rows = db.execute("SELECT id,recorded_at,entry FROM ticket_entries WHERE case_id=? AND id>? ORDER BY id LIMIT 100",
                              (case["case_id"], after)).fetchall()
        entries = [{"id": i, "recorded_at": when, **json.loads(entry)} for i, when, entry in rows]
        return {"ticket": current, "entries": entries, "next_cursor": entries[-1]["id"] if entries else after}
