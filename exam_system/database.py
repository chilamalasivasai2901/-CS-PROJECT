"""SQLite persistence layer for the Secure Online Examination System."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import bcrypt

DB_PATH = "exam.db"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def get_db():
    """FastAPI dependency: one connection per request, always closed."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('student', 'admin'))
);

CREATE TABLE IF NOT EXISTS exams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    start_time TEXT NOT NULL,          -- ISO-8601 UTC, exam window opens
    end_time TEXT NOT NULL,            -- ISO-8601 UTC, exam window closes
    duration_minutes INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS questions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    exam_id INTEGER NOT NULL REFERENCES exams(id),
    text TEXT NOT NULL,
    option_a TEXT NOT NULL,
    option_b TEXT NOT NULL,
    option_c TEXT NOT NULL,
    option_d TEXT NOT NULL,
    correct_option TEXT NOT NULL CHECK (correct_option IN ('A','B','C','D'))
);

CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    exam_id INTEGER NOT NULL REFERENCES exams(id),
    started_at TEXT NOT NULL,
    deadline TEXT NOT NULL,
    question_order TEXT NOT NULL,      -- JSON list of question ids (shuffled)
    submitted_at TEXT,
    score INTEGER,
    UNIQUE (user_id, exam_id)          -- one attempt per student per exam
);

CREATE TABLE IF NOT EXISTS answers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id INTEGER NOT NULL REFERENCES attempts(id),
    question_id INTEGER NOT NULL REFERENCES questions(id),
    selected_option TEXT NOT NULL CHECK (selected_option IN ('A','B','C','D')),
    UNIQUE (attempt_id, question_id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id INTEGER REFERENCES attempts(id),
    user_id INTEGER REFERENCES users(id),
    event_type TEXT NOT NULL,
    detail TEXT,
    created_at TEXT NOT NULL
);

-- Make the audit log append-only: no edits, no deletes.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
"""

SAMPLE_QUESTIONS = [
    ("Which HTTP status code means 'Unauthorized'?", "200", "401", "404", "500", "B"),
    ("Which algorithm is designed for slow, salted password hashing?", "MD5", "SHA-1", "bcrypt", "Base64", "C"),
    ("What does SQL injection exploit?", "Unvalidated query input", "Weak Wi-Fi", "Large images", "Slow CPUs", "A"),
    ("What does TLS/HTTPS primarily protect?", "Data in transit", "CPU speed", "Disk space", "Screen brightness", "A"),
    ("Which JWT part holds the signature?", "Header", "Payload", "Third part", "Cookie", "C"),
]


def log_event(db, user_id, event_type, detail=None, attempt_id=None):
    db.execute(
        "INSERT INTO audit_logs (attempt_id, user_id, event_type, detail, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (attempt_id, user_id, event_type, detail, utcnow().isoformat()),
    )


def init_db() -> None:
    """Create tables and seed demo data on first run."""
    conn = sqlite3.connect(DB_PATH)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)

    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        def h(pw):
            return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
        conn.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            [("admin", h("Admin@123"), "admin"),
             ("siva", h("Student@123"), "student"),
             ("ravi", h("Student@456"), "student")],
        )
        now = utcnow()
        conn.execute(
            "INSERT INTO exams (title, start_time, end_time, duration_minutes) VALUES (?, ?, ?, ?)",
            ("Cyber Security Basics - Mid Test",
             (now - timedelta(days=1)).isoformat(),
             (now + timedelta(days=365)).isoformat(), 30),
        )
        conn.executemany(
            "INSERT INTO questions (exam_id, text, option_a, option_b, option_c, option_d, correct_option) "
            "VALUES (1, ?, ?, ?, ?, ?, ?)", SAMPLE_QUESTIONS,
        )
    conn.commit()
    conn.close()
