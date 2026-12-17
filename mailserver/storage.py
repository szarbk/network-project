import hashlib
import hmac
import json
import os
import sqlite3
import threading


class Storage:
    def __init__(self, db_path):
        os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
        self.db_path = db_path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self):
        with self.lock:
            cur = self.conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    salt BLOB NOT NULL,
                    pw_hash BLOB NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    msg_id TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    attachments TEXT NOT NULL,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (msg_id, owner)
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS deliveries (
                    msg_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    attachments TEXT NOT NULL
                )
            """)
            self.conn.commit()

    def _hash_password(self, password, salt=None):
        if salt is None:
            salt = os.urandom(16)
        pw_hash = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return salt, pw_hash

    def register_user(self, username, password):
        salt, pw_hash = self._hash_password(password)
        with self.lock:
            try:
                self.conn.execute(
                    "INSERT INTO users (username, salt, pw_hash) VALUES (?, ?, ?)",
                    (username, salt, pw_hash),
                )
                self.conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False

    def verify_user(self, username, password):
        with self.lock:
            row = self.conn.execute(
                "SELECT salt, pw_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
        if not row:
            return False
        _, pw_hash = self._hash_password(password, row["salt"])
        return hmac.compare_digest(pw_hash, row["pw_hash"])

    def user_exists(self, username):
        with self.lock:
            row = self.conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
        return row is not None

    def store_message(self, msg_id, owner, sender, recipient, subject, body, attachments):
        att_json = json.dumps(attachments, sort_keys=True)
        with self.lock:
            existing = self.conn.execute(
                "SELECT sender, recipient, subject, body, attachments FROM deliveries WHERE msg_id = ?",
                (msg_id,),
            ).fetchone()
            if existing:
                if (
                    existing["sender"] == sender
                    and existing["recipient"] == recipient
                    and existing["subject"] == subject
                    and existing["body"] == body
                    and existing["attachments"] == att_json
                ):
                    return "duplicate_ok"
                return "conflict"
            self.conn.execute(
                "INSERT INTO deliveries (msg_id, sender, recipient, subject, body, attachments) VALUES (?, ?, ?, ?, ?, ?)",
                (msg_id, sender, recipient, subject, body, att_json),
            )
            self.conn.execute(
                "INSERT INTO messages (msg_id, owner, sender, recipient, subject, body, attachments, is_read) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                (msg_id, owner, sender, recipient, subject, body, att_json),
            )
            self.conn.commit()
            return "stored"

    def list_messages(self, owner):
        with self.lock:
            rows = self.conn.execute(
                "SELECT msg_id, sender, recipient, subject, is_read FROM messages WHERE owner = ?",
                (owner,),
            ).fetchall()
        return [
            {
                "msg_id": r["msg_id"],
                "from": r["sender"],
                "to": r["recipient"],
                "subject": r["subject"],
                "read": bool(r["is_read"]),
            }
            for r in rows
        ]

    def fetch_message(self, owner, msg_id):
        with self.lock:
            row = self.conn.execute(
                "SELECT msg_id, sender, recipient, subject, body, attachments FROM messages WHERE owner = ? AND msg_id = ?",
                (owner, msg_id),
            ).fetchone()
            if not row:
                return None
            self.conn.execute(
                "UPDATE messages SET is_read = 1 WHERE owner = ? AND msg_id = ?",
                (owner, msg_id),
            )
            self.conn.commit()
        return {
            "msg_id": row["msg_id"],
            "from": row["sender"],
            "to": row["recipient"],
            "subject": row["subject"],
            "body": row["body"],
            "attachments": json.loads(row["attachments"]),
            "read": True,
        }

    def delete_message(self, owner, msg_id):
        with self.lock:
            cur = self.conn.execute(
                "DELETE FROM messages WHERE owner = ? AND msg_id = ?",
                (owner, msg_id),
            )
            self.conn.commit()
            return cur.rowcount > 0
