import sqlite3
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "investigations.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    analyst TEXT,
    original_filename TEXT,
    file_size INTEGER,
    evidence_sha256 TEXT,
    risk_score INTEGER,
    severity TEXT,
    risk_summary TEXT
);

CREATE TABLE IF NOT EXISTS email_metadata (
    investigation_id TEXT PRIMARY KEY REFERENCES investigations(id),
    sender TEXT, receiver TEXT, subject TEXT, date TEXT,
    reply_to TEXT, message_id TEXT, sender_domain TEXT, reply_to_domain TEXT
);

CREATE TABLE IF NOT EXISTS urls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    url TEXT, display_text TEXT, source TEXT, host TEXT, indicator_count INTEGER
);

CREATE TABLE IF NOT EXISTS attachments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    filename TEXT, extension TEXT, declared_type TEXT, detected_type TEXT,
    size_bytes INTEGER, sha256 TEXT, highest_severity TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    category TEXT, severity TEXT, indicator TEXT, detail TEXT, item TEXT
);

CREATE TABLE IF NOT EXISTS risk_reasons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    category TEXT, reason TEXT, points INTEGER, counted INTEGER,
    evidence TEXT, note TEXT
);

-- Evidence records and custody events are kept apart from the analysis tables above
CREATE TABLE IF NOT EXISTS evidence_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    evidence_type TEXT, name TEXT, sha256 TEXT, size_bytes INTEGER,
    stored_path TEXT, recorded_at TEXT
);

CREATE TABLE IF NOT EXISTS custody_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL REFERENCES investigations(id),
    timestamp TEXT, event_type TEXT, actor TEXT, description TEXT,
    hash_before TEXT, hash_after TEXT, status TEXT
);
"""


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db():
    """Create the database file and tables if they do not exist yet."""
    with closing(get_connection()) as connection:
        connection.executescript(SCHEMA)


def _event_row(case_id, event):
    return (
        case_id, event["timestamp"], event["event_type"], event["actor"],
        event["description"], event["hash_before"], event["hash_after"], event["status"],
    )


EVENT_SQL = (
    "INSERT INTO custody_events (investigation_id, timestamp, event_type, actor, "
    "description, hash_before, hash_after, status) VALUES (?,?,?,?,?,?,?,?)"
)


def save_case(case):
    """Save a whole investigation in one transaction (all rows, or none)."""
    case_id = case["id"]
    risk = case["risk"]
    email = case["email"]
    header = case["header_result"]

    with closing(get_connection()) as connection:
        with connection:
            connection.execute(
                "INSERT INTO investigations (id, created_at, analyst, original_filename, "
                "file_size, evidence_sha256, risk_score, severity, risk_summary) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (case_id, case["created_at"], case["analyst"], case["original_filename"],
                 case["file_size"], case["evidence_sha256"], risk["score"],
                 risk["severity"], risk["summary"]),
            )
            connection.execute(
                "INSERT INTO email_metadata (investigation_id, sender, receiver, subject, "
                "date, reply_to, message_id, sender_domain, reply_to_domain) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (case_id, email["sender"], email["receiver"], email["subject"],
                 email["date"], email["reply_to"], email["message_id"],
                 header["sender_domain"], header["reply_to_domain"]),
            )
            connection.executemany(
                "INSERT INTO urls (investigation_id, url, display_text, source, host, "
                "indicator_count) VALUES (?,?,?,?,?,?)",
                [(case_id, u["url"], u["display_text"], u["source"], u["host"],
                  len(u["findings"])) for u in case["url_results"]],
            )
            connection.executemany(
                "INSERT INTO attachments (investigation_id, filename, extension, "
                "declared_type, detected_type, size_bytes, sha256, highest_severity) "
                "VALUES (?,?,?,?,?,?,?,?)",
                [(case_id, a["filename"], a["extension"], a["declared_type"],
                  a["detected_type"], a["size"], a["sha256"], a["highest_severity"])
                 for a in case["attachment_results"]],
            )
            connection.executemany(
                "INSERT INTO findings (investigation_id, category, severity, indicator, "
                "detail, item) VALUES (?,?,?,?,?,?)",
                [(case_id, f["category"], f["severity"], f["indicator"], f["detail"],
                  f["item"]) for f in case["findings"]],
            )
            connection.executemany(
                "INSERT INTO risk_reasons (investigation_id, category, reason, points, "
                "counted, evidence, note) VALUES (?,?,?,?,?,?,?)",
                [(case_id, r["category"], r["reason"], r["points"],
                  1 if r["counted"] else 0, " | ".join(r["evidence"]), r["note"])
                 for r in risk["reasons"]],
            )
            connection.executemany(
                "INSERT INTO evidence_records (investigation_id, evidence_type, name, "
                "sha256, size_bytes, stored_path, recorded_at) VALUES (?,?,?,?,?,?,?)",
                [(case_id, e["evidence_type"], e["name"], e["sha256"], e["size_bytes"],
                  e["stored_path"], e["recorded_at"]) for e in case["evidence"]],
            )
            connection.executemany(
                EVENT_SQL, [_event_row(case_id, e) for e in case["events"]]
            )


def add_custody_event(case_id, event):
    """Add one more entry to a saved case's chain-of-custody log."""
    with closing(get_connection()) as connection:
        with connection:
            connection.execute(EVENT_SQL, _event_row(case_id, event))


def list_investigations():
    with closing(get_connection()) as connection:
        rows = connection.execute(
            "SELECT id, created_at, analyst, original_filename, risk_score, severity, "
            "evidence_sha256 FROM investigations ORDER BY created_at DESC, id DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def find_cases_by_hash(sha256):
    with closing(get_connection()) as connection:
        rows = connection.execute(
            "SELECT id FROM investigations WHERE evidence_sha256 = ? ORDER BY created_at",
            (sha256,),
        ).fetchall()
    return [row["id"] for row in rows]


def get_case(case_id):
    """Load everything saved for one case, or None if it does not exist."""
    with closing(get_connection()) as connection:
        investigation = connection.execute(
            "SELECT * FROM investigations WHERE id = ?", (case_id,)
        ).fetchone()
        if investigation is None:
            return None

        email = connection.execute(
            "SELECT * FROM email_metadata WHERE investigation_id = ?", (case_id,)
        ).fetchone()

        def rows(table):
            query = f"SELECT * FROM {table} WHERE investigation_id = ? ORDER BY id"
            return [dict(r) for r in connection.execute(query, (case_id,)).fetchall()]

        return {
            "investigation": dict(investigation),
            "email": dict(email) if email else {},
            "urls": rows("urls"),
            "attachments": rows("attachments"),
            "findings": rows("findings"),
            "reasons": rows("risk_reasons"),
            "evidence": rows("evidence_records"),
            "events": rows("custody_events"),
        }


def get_stats():
    with closing(get_connection()) as connection:
        def count(sql):
            return connection.execute(sql).fetchone()[0]

        return {
            "total_cases": count("SELECT COUNT(*) FROM investigations"),
            "high_risk": count("SELECT COUNT(*) FROM investigations WHERE severity = 'High'"),
            "urls": count("SELECT COUNT(*) FROM urls"),
            "attachments": count("SELECT COUNT(*) FROM attachments"),
        }