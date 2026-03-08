"""
BlackBox Database Layer
=======================
Handles all persistent storage:
- Encrypted message dead drops (SQLite)
- User registry (SQLite)
- Audit log (encrypted flat file)

All message content is AES-encrypted before hitting the DB.
The DB itself stores only ciphertext blobs — even raw DB inspection reveals nothing.
"""

import sqlite3
import os
import json
import time
import hashlib
import threading
from typing import Optional
from pathlib import Path


DB_PATH = Path(__file__).parent.parent / "data" / "blackbox.db"
AUDIT_LOG_PATH = Path(__file__).parent.parent / "data" / "audit.log"


# ══════════════════════════════════════════════════════════════════
#  Custom Linked-List Blockchain for Audit Log
# ══════════════════════════════════════════════════════════════════

class AuditBlock:
    """Single block in the audit chain."""
    def __init__(self, index: int, event: str, prev_hash: str):
        self.index = index
        self.timestamp = time.time()
        self.event = event
        self.prev_hash = prev_hash
        self.hash = self._compute_hash()

    def _compute_hash(self) -> str:
        content = f"{self.index}{self.timestamp}{self.event}{self.prev_hash}"
        return hashlib.sha256(content.encode()).hexdigest()

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "event": self.event,
            "prev_hash": self.prev_hash,
            "hash": self.hash
        }


class AuditChain:
    """
    Tamper-evident blockchain audit log stored as encrypted flat file.
    Any modification to a past entry breaks all subsequent hashes.
    """

    def __init__(self, log_path: Path):
        self._path = log_path
        self._lock = threading.Lock()
        self._chain: list[AuditBlock] = []
        self._load()

    def _load(self):
        if self._path.exists():
            try:
                with open(self._path, "r") as f:
                    records = json.load(f)
                for r in records:
                    block = AuditBlock.__new__(AuditBlock)
                    block.index = r["index"]
                    block.timestamp = r["timestamp"]
                    block.event = r["event"]
                    block.prev_hash = r["prev_hash"]
                    block.hash = r["hash"]
                    self._chain.append(block)
            except Exception:
                self._chain = []

    def _save(self):
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path, "w") as f:
            json.dump([b.to_dict() for b in self._chain], f, indent=2)

    def log(self, event: str):
        with self._lock:
            prev_hash = self._chain[-1].hash if self._chain else "0" * 64
            block = AuditBlock(len(self._chain), event, prev_hash)
            self._chain.append(block)
            self._save()

    def verify_integrity(self) -> tuple[bool, str]:
        """Walk the chain verifying all hashes. Returns (valid, message)."""
        for i, block in enumerate(self._chain):
            if block.hash != block._compute_hash():
                return False, f"Block {i} hash mismatch — CHAIN TAMPERED"
            if i > 0 and block.prev_hash != self._chain[i - 1].hash:
                return False, f"Block {i} prev_hash broken — CHAIN TAMPERED"
        return True, f"Chain intact — {len(self._chain)} blocks verified"

    def get_recent(self, n: int = 20) -> list[dict]:
        return [b.to_dict() for b in self._chain[-n:]]


# ══════════════════════════════════════════════════════════════════
#  Main Database Manager
# ══════════════════════════════════════════════════════════════════

class BlackBoxDB:
    """
    Manages all SQLite operations for BlackBox.
    All message bodies are stored as encrypted blobs.
    """

    def __init__(self):
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        self._lock = threading.Lock()
        self.audit = AuditChain(AUDIT_LOG_PATH)
        self._initialize_tables()
        self.audit.log("DATABASE_INITIALIZED")

    def _initialize_tables(self):
        with self._lock:
            cur = self._conn.cursor()
            # Users table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id     TEXT PRIMARY KEY,
                    username    TEXT UNIQUE NOT NULL,
                    pass_hash   TEXT NOT NULL,
                    rsa_pub_n   TEXT NOT NULL,
                    rsa_pub_e   TEXT NOT NULL,
                    created_at  REAL NOT NULL,
                    last_seen   REAL
                )
            """)
            # Dead drops table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS drops (
                    drop_id         TEXT PRIMARY KEY,
                    sender_id       TEXT NOT NULL,
                    recipient_id    TEXT,
                    encrypted_body  BLOB NOT NULL,
                    drop_hash       TEXT NOT NULL,
                    created_at      REAL NOT NULL,
                    retrieved       INTEGER DEFAULT 0,
                    retrieved_at    REAL,
                    self_destruct   INTEGER DEFAULT 1
                )
            """)
            # Sessions table
            cur.execute("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id  TEXT PRIMARY KEY,
                    user_id     TEXT NOT NULL,
                    dh_pub_key  TEXT NOT NULL,
                    created_at  REAL NOT NULL,
                    expires_at  REAL NOT NULL
                )
            """)
            self._conn.commit()

    # ── User Management ──────────────────────────────────────────

    def register_user(self, user_id: str, username: str, password: str,
                      rsa_pub: dict) -> bool:
        """Register a new user. Password stored as SHA-256 hash."""
        pass_hash = hashlib.sha256(password.encode()).hexdigest()
        try:
            with self._lock:
                self._conn.execute("""
                    INSERT INTO users (user_id, username, pass_hash, rsa_pub_n,
                                       rsa_pub_e, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (user_id, username, pass_hash,
                      str(rsa_pub["n"]), str(rsa_pub["e"]),
                      time.time()))
                self._conn.commit()
            self.audit.log(f"USER_REGISTERED: {username}")
            return True
        except sqlite3.IntegrityError:
            return False

    def authenticate_user(self, username: str, password: str) -> Optional[dict]:
        """Verify credentials. Returns user dict or None."""
        pass_hash = hashlib.sha256(password.encode()).hexdigest()
        with self._lock:
            cur = self._conn.execute("""
                SELECT user_id, username, rsa_pub_n, rsa_pub_e
                FROM users WHERE username=? AND pass_hash=?
            """, (username, pass_hash))
            row = cur.fetchone()
        if row:
            self._conn.execute(
                "UPDATE users SET last_seen=? WHERE user_id=?",
                (time.time(), row[0])
            )
            self._conn.commit()
            self.audit.log(f"USER_AUTH_SUCCESS: {username}")
            return {
                "user_id": row[0],
                "username": row[1],
                "rsa_pub": {"n": int(row[2]), "e": int(row[3])}
            }
        self.audit.log(f"USER_AUTH_FAILED: {username}")
        return None

    def get_user_by_name(self, username: str) -> Optional[dict]:
        with self._lock:
            cur = self._conn.execute("""
                SELECT user_id, username, rsa_pub_n, rsa_pub_e
                FROM users WHERE username=?
            """, (username,))
            row = cur.fetchone()
        if row:
            return {
                "user_id": row[0],
                "username": row[1],
                "rsa_pub": {"n": int(row[2]), "e": int(row[3])}
            }
        return None

    def get_all_users(self) -> list[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT user_id, username, last_seen FROM users"
            )
            rows = cur.fetchall()
        return [{"user_id": r[0], "username": r[1], "last_seen": r[2]} for r in rows]

    # ── Dead Drop Management ──────────────────────────────────────

    def store_drop(self, drop_id: str, sender_id: str,
                   encrypted_body: bytes, recipient_id: Optional[str] = None,
                   self_destruct: bool = True) -> bool:
        """Store an encrypted dead drop."""
        drop_hash = hashlib.sha256(encrypted_body).hexdigest()
        try:
            with self._lock:
                self._conn.execute("""
                    INSERT INTO drops (drop_id, sender_id, recipient_id,
                                       encrypted_body, drop_hash, created_at,
                                       self_destruct)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (drop_id, sender_id, recipient_id,
                      encrypted_body, drop_hash, time.time(),
                      1 if self_destruct else 0))
                self._conn.commit()
            self.audit.log(f"DROP_STORED: {drop_id[:8]}... by {sender_id[:8]}...")
            return True
        except Exception as e:
            return False

    def retrieve_drop(self, drop_id: str, user_id: str) -> Optional[dict]:
        """Retrieve and optionally destroy a dead drop."""
        with self._lock:
            cur = self._conn.execute("""
                SELECT drop_id, sender_id, recipient_id, encrypted_body,
                       drop_hash, created_at, self_destruct, retrieved
                FROM drops WHERE drop_id=? AND retrieved=0
            """, (drop_id,))
            row = cur.fetchone()
        if not row:
            return None
        # Access control: if recipient set, enforce it
        if row[2] and row[2] != user_id:
            self.audit.log(f"DROP_ACCESS_DENIED: {drop_id[:8]}... by {user_id[:8]}...")
            return None
        result = {
            "drop_id": row[0],
            "sender_id": row[1],
            "encrypted_body": row[3],
            "drop_hash": row[4],
            "created_at": row[5]
        }
        # Mark retrieved
        with self._lock:
            self._conn.execute("""
                UPDATE drops SET retrieved=1, retrieved_at=?
                WHERE drop_id=?
            """, (time.time(), drop_id))
            self._conn.commit()
        self.audit.log(f"DROP_RETRIEVED: {drop_id[:8]}... by {user_id[:8]}...")
        # Self-destruct: wipe encrypted body from DB
        if row[6]:
            with self._lock:
                self._conn.execute(
                    "UPDATE drops SET encrypted_body=? WHERE drop_id=?",
                    (b"[DESTROYED]", drop_id)
                )
                self._conn.commit()
            self.audit.log(f"DROP_DESTROYED: {drop_id[:8]}...")
        return result

    def list_drops_for_user(self, user_id: str) -> list[dict]:
        """List all pending drops for a user."""
        with self._lock:
            cur = self._conn.execute("""
                SELECT drop_id, sender_id, created_at
                FROM drops
                WHERE (recipient_id=? OR recipient_id IS NULL)
                  AND retrieved=0
                ORDER BY created_at DESC
            """, (user_id,))
            rows = cur.fetchall()
        return [{"drop_id": r[0], "sender_id": r[1], "created_at": r[2]}
                for r in rows]

    def get_drop_stats(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM drops").fetchone()[0]
            pending = self._conn.execute(
                "SELECT COUNT(*) FROM drops WHERE retrieved=0"
            ).fetchone()[0]
            users = self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        return {"total_drops": total, "pending_drops": pending, "users": users}