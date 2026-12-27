"""Analysis history in SQLite. The raw email is never stored: it holds personal data."""
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

SCHEMA = """CREATE TABLE IF NOT EXISTS analyses(
    id INTEGER PRIMARY KEY, created_at TEXT, sha256 TEXT, subject TEXT, from_address TEXT,
    score INTEGER, band TEXT, result_json TEXT)"""


class Store:
    def __init__(self, path):
        self.path = str(path)
        self._run(SCHEMA)

    def _run(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.row_factory = sqlite3.Row
            cursor = db.execute(sql, args)
            return [dict(r) for r in cursor], cursor.lastrowid, cursor.rowcount

    def save(self, sha256, result):
        return self._run(
            "INSERT INTO analyses(created_at, sha256, subject, from_address, score, band, result_json) VALUES(?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), sha256, result["subject"], result["from"],
             result["score"], result["band"], json.dumps(result)))[1]

    def history(self):
        return self._run("SELECT id, created_at, subject, from_address, score, band FROM analyses ORDER BY id DESC LIMIT 100")[0]

    def get(self, analysis_id):
        rows = self._run("SELECT * FROM analyses WHERE id=?", (analysis_id,))[0]
        if not rows:
            return None
        return {"id": rows[0]["id"], "created_at": rows[0]["created_at"], "sha256": rows[0]["sha256"],
                **json.loads(rows[0]["result_json"])}

    def delete(self, analysis_id):
        return self._run("DELETE FROM analyses WHERE id=?", (analysis_id,))[2] > 0
