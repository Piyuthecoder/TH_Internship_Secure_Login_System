"""
Database access layer.

Security note: every query in this file uses parameterized placeholders (?),
never raw string interpolation. This is what actually prevents SQL injection -
user input is always passed as bound parameters, so it can never be interpreted
as SQL syntax.
"""
import sqlite3
from contextlib import contextmanager
from datetime import datetime

import config


def get_connection():
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_cursor(commit=False):
    conn = get_connection()
    try:
        cur = conn.cursor()
        yield cur
        if commit:
            conn.commit()
    finally:
        conn.close()


def init_db():
    with db_cursor(commit=True) as cur:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                totp_secret TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username_attempted TEXT NOT NULL,
                ip_address TEXT,
                event_type TEXT NOT NULL,
                success INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)


# ---------- User queries (all parameterized) ----------

def get_user_by_username(username):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE username = ?", (username,))
        return cur.fetchone()


def get_user_by_email(email):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        return cur.fetchone()


def get_user_by_id(user_id):
    with db_cursor() as cur:
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        return cur.fetchone()


def create_user(username, email, password_hash):
    with db_cursor(commit=True) as cur:
        cur.execute(
            "INSERT INTO users (username, email, password_hash, created_at) VALUES (?, ?, ?, ?)",
            (username, email, password_hash, datetime.utcnow().isoformat()),
        )
        return cur.lastrowid


def update_password_hash(user_id, new_hash):
    with db_cursor(commit=True) as cur:
        cur.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id))


def set_totp_secret(user_id, secret):
    with db_cursor(commit=True) as cur:
        cur.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user_id))


def set_totp_enabled(user_id, enabled: bool):
    with db_cursor(commit=True) as cur:
        cur.execute("UPDATE users SET totp_enabled = ? WHERE id = ?", (1 if enabled else 0, user_id))


def record_failed_attempt(user_id, failed_attempts, locked_until):
    with db_cursor(commit=True) as cur:
        cur.execute(
            "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            (failed_attempts, locked_until, user_id),
        )


def reset_failed_attempts(user_id):
    with db_cursor(commit=True) as cur:
        cur.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
            (user_id,),
        )


# ---------- Login / audit event log ----------

def log_event(user_id, username_attempted, ip_address, event_type, success):
    with db_cursor(commit=True) as cur:
        cur.execute(
            """INSERT INTO login_events (user_id, username_attempted, ip_address, event_type, success, timestamp)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (user_id, username_attempted, ip_address, event_type, 1 if success else 0, datetime.utcnow().isoformat()),
        )


def get_recent_events(user_id, limit=15):
    with db_cursor() as cur:
        cur.execute(
            "SELECT * FROM login_events WHERE user_id = ? ORDER BY timestamp DESC LIMIT ?",
            (user_id, limit),
        )
        return cur.fetchall()
