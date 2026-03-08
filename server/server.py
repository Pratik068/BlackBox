"""
BlackBox Server
===============
Fixed: Server now owns the at-rest encryption.
- DROP_MESSAGE: receives plaintext (inside encrypted envelope), encrypts with server AES key, stores blob
- RETRIEVE_DROP: fetches blob, decrypts with server AES key, returns plaintext (inside encrypted envelope)

This eliminates the session-key mismatch bug where the client was
encrypting the body with its DH session key (which changes per connection)
and then failing to decrypt on retrieval.

Security is maintained because:
  - Transit:    AES-256 envelope (session key, DH forward secrecy)
  - At rest:    AES-256 server key (stable, stored in memory)
  - HMAC-SHA256 on every envelope
  - Replay prevention via NonceRegistry
  - DoS prevention via TokenBucket
"""

import socket
import threading
import json
import os
import time
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.crypto_engine import (
    DiffieHellman, AESCipher, RSAKeyPair,
    NonceRegistry, TokenBucket,
    create_envelope, open_envelope
)
from core.database import BlackBoxDB


HOST = "127.0.0.1"
PORT = 9999


class ClientSession:
    def __init__(self, conn, addr):
        self.conn          = conn
        self.addr          = addr
        self.ip            = addr[0]
        self.aes: AESCipher = None
        self.user_id: str  = None
        self.username: str = None
        self.authenticated = False
        self.dh            = DiffieHellman()


class BlackBoxServer:
    def __init__(self):
        self.db             = BlackBoxDB()
        self.nonce_registry = NonceRegistry(ttl_seconds=300)
        self.rate_limiter   = TokenBucket(capacity=20, refill_rate=2.0)
        self.rsa            = RSAKeyPair(bits=1024)
        self._running       = False
        self._server_sock   = None
        self.log_callback   = None

        # ── Server-side AES key for at-rest encryption ──────────────
        # Generated once per server instance, used to encrypt all
        # message bodies before storing in the database.
        self._storage_aes   = AESCipher(os.urandom(32))

    def _log(self, msg: str):
        ts   = time.strftime("%H:%M:%S")
        full = f"[{ts}] {msg}"
        print(full)
        if self.log_callback:
            self.log_callback(full)

    # ── Network I/O ───────────────────────────────────────────────

    def _send(self, conn: socket.socket, data: dict):
        raw = json.dumps(data).encode("utf-8")
        conn.sendall(len(raw).to_bytes(4, "big") + raw)

    def _recv(self, conn: socket.socket) -> dict:
        length = int.from_bytes(self._recv_exact(conn, 4), "big")
        return json.loads(self._recv_exact(conn, length).decode("utf-8"))

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Connection closed")
            buf += chunk
        return buf

    # ── Handshake ─────────────────────────────────────────────────

    def _do_handshake(self, session: ClientSession) -> bool:
        try:
            self._send(session.conn, {
                "type":       "HANDSHAKE_INIT",
                "dh_pub":     session.dh.public_key,
                "rsa_pub_n":  str(self.rsa.public_key["n"]),
                "rsa_pub_e":  self.rsa.public_key["e"],
                "server_version": "BlackBox/1.0"
            })
            msg = self._recv(session.conn)
            if msg.get("type") != "HANDSHAKE_RESPONSE":
                return False
            client_dh_pub      = int(msg["dh_pub"])
            shared_secret      = session.dh.compute_shared_secret(client_dh_pub)
            session.aes        = AESCipher(shared_secret)
            self._send(session.conn, {"type": "HANDSHAKE_OK", "status": "encrypted"})
            self._log(f"[HANDSHAKE] Session established with {session.ip}")
            return True
        except Exception as e:
            self._log(f"[HANDSHAKE ERROR] {session.ip}: {e}")
            return False

    # ── Client loop ───────────────────────────────────────────────

    def _handle_client(self, conn: socket.socket, addr):
        session = ClientSession(conn, addr)
        self._log(f"[CONNECT] {session.ip}:{addr[1]}")
        try:
            if not self._do_handshake(session):
                conn.close()
                return

            while True:
                if not self.rate_limiter.consume(session.ip):
                    self._send_encrypted(session, {
                        "status": "error",
                        "message": "RATE_LIMITED — too many requests, slow down"
                    })
                    self._log(f"[RATE LIMIT] {session.ip} exceeded limit")
                    continue

                try:
                    msg = self._recv(session.conn)
                except ConnectionError:
                    break

                if session.aes and msg.get("type") == "ENVELOPE":
                    try:
                        payload  = open_envelope(msg["data"], session.aes, self.nonce_registry)
                        response = self._dispatch(payload, session)
                    except ValueError as e:
                        response = {"status": "error", "message": str(e)}
                        self._log(f"[SECURITY] {session.ip}: {e}")
                else:
                    response = {"status": "error", "message": "Expected encrypted envelope"}

                self._send_encrypted(session, response)

        except Exception as e:
            self._log(f"[CLIENT ERROR] {session.ip}: {e}")
        finally:
            conn.close()
            self._log(f"[DISCONNECT] {session.ip}")

    def _send_encrypted(self, session: ClientSession, payload: dict):
        if session.aes:
            nonce     = self.nonce_registry.generate_nonce()
            encrypted = create_envelope(payload, session.aes, nonce)
            self._send(session.conn, {"type": "ENVELOPE", "data": encrypted})
        else:
            self._send(session.conn, payload)

    # ── Dispatcher ────────────────────────────────────────────────

    def _dispatch(self, payload: dict, session: ClientSession) -> dict:
        action   = payload.get("action", "")
        handlers = {
            "REGISTER":      self._handle_register,
            "LOGIN":         self._handle_login,
            "DROP_MESSAGE":  self._handle_drop,
            "RETRIEVE_DROP": self._handle_retrieve,
            "LIST_DROPS":    self._handle_list_drops,
            "LIST_USERS":    self._handle_list_users,
            "SERVER_STATUS": self._handle_status,
        }
        handler = handlers.get(action)
        if not handler:
            return {"status": "error", "message": f"Unknown action: {action}"}
        if action not in ("REGISTER", "LOGIN") and not session.authenticated:
            return {"status": "error", "message": "NOT_AUTHENTICATED"}
        return handler(payload, session)

    # ── Handlers ──────────────────────────────────────────────────

    def _handle_register(self, payload: dict, session: ClientSession) -> dict:
        username = payload.get("username", "").strip()
        password = payload.get("password", "")
        rsa_pub  = payload.get("rsa_pub")
        if not username or not password or not rsa_pub:
            return {"status": "error", "message": "Missing fields"}
        # Commas are reserved as the multi-recipient separator — block them in usernames
        if "," in username:
            return {"status": "error", "message": "Username cannot contain a comma (,)"}
        # Password minimum length
        if len(password) < 8:
            return {"status": "error", "message": "Passphrase must be at least 8 characters long"}
        user_id = hashlib.sha256(f"{username}{time.time()}".encode()).hexdigest()
        ok = self.db.register_user(user_id, username, password, rsa_pub)
        if ok:
            self._log(f"[REGISTER] New user: {username}")
            return {"status": "ok", "message": f"User '{username}' registered", "user_id": user_id}
        return {"status": "error", "message": "Username already taken"}

    def _handle_login(self, payload: dict, session: ClientSession) -> dict:
        username = payload.get("username", "")
        password = payload.get("password", "")
        user     = self.db.authenticate_user(username, password)
        if user:
            session.authenticated = True
            session.user_id       = user["user_id"]
            session.username      = user["username"]
            self._log(f"[LOGIN] {username} authenticated")
            return {"status": "ok", "message": f"Welcome, {username}", "user_id": user["user_id"]}
        self._log(f"[LOGIN FAIL] {username} from {session.ip}")
        return {"status": "error", "message": "Invalid credentials"}

    def _handle_drop(self, payload: dict, session: ClientSession) -> dict:
        """
        Receive plaintext message + optional images, encrypt everything with
        server storage key, store in DB as a single JSON blob.

        Images arrive as base64-encoded strings (max 2).
        Each image is AES-encrypted individually before storage.

        Multi-recipient support:
          - payload["recipients"] is a list of usernames
          - One separate drop per recipient
          - Empty list = open drop
        """
        import json as _json, base64 as _b64
        message       = payload.get("message", "")
        recipients    = payload.get("recipients", [])
        self_destruct = payload.get("self_destruct", True)
        images_b64    = payload.get("images", [])      # list of base64 strings, max 2

        if not message and not images_b64:
            return {"status": "error", "message": "No message body or images"}
        if len(images_b64) > 2:
            return {"status": "error", "message": "Maximum 2 images allowed per drop"}

        # Build a combined payload dict, encrypt images individually
        encrypted_images = []
        for img_b64 in images_b64:
            try:
                img_bytes = _b64.b64decode(img_b64)
                enc_img   = self._storage_aes.encrypt(img_bytes)
                encrypted_images.append(enc_img.hex())
            except Exception as e:
                return {"status": "error", "message": f"Image encryption failed: {e}"}

        # Pack text + encrypted image refs into one JSON blob, then AES-encrypt the whole thing
        drop_payload = _json.dumps({
            "text":   message,
            "images": encrypted_images   # list of hex-encoded AES blobs
        }).encode("utf-8")
        encrypted_body = self._storage_aes.encrypt(drop_payload)

        # ── Open drop (no recipients specified) ───────────────────
        if not recipients:
            drop_id = os.urandom(16).hex()
            ok = self.db.store_drop(
                drop_id, session.user_id,
                encrypted_body,
                recipient_id=None,
                self_destruct=self_destruct
            )
            if ok:
                self._log(f"[DROP] {session.username} → OPEN drop {drop_id[:8]}...")
                return {"status": "ok", "drop_ids": [drop_id],
                        "message": f"Open drop stored (1 drop)"}
            return {"status": "error", "message": "Failed to store drop"}

        # ── Multi-recipient drop ───────────────────────────────────
        # Resolve all usernames first — fail early if any is invalid
        resolved = []
        for name in recipients:
            name = name.strip()
            if not name:
                continue
            user = self.db.get_user_by_name(name)
            if not user:
                return {"status": "error", "message": f"User '{name}' not found"}
            resolved.append((name, user["user_id"]))

        if not resolved:
            return {"status": "error", "message": "No valid recipients found"}

        # Create one drop per recipient
        drop_ids = []
        for name, uid in resolved:
            drop_id = os.urandom(16).hex()
            ok = self.db.store_drop(
                drop_id, session.user_id,
                encrypted_body,
                recipient_id=uid,
                self_destruct=self_destruct
            )
            if ok:
                drop_ids.append(drop_id)
                self._log(f"[DROP] {session.username} → {name} drop {drop_id[:8]}...")

        names_str = ", ".join(r[0] for r in resolved)
        return {
            "status":   "ok",
            "drop_ids": drop_ids,
            "message":  f"Drop sent to {len(drop_ids)} recipient(s): {names_str}"
        }

    def _handle_retrieve(self, payload: dict, session: ClientSession) -> dict:
        """
        Fetch drop from DB, decrypt with server storage key,
        return plaintext inside the session envelope.
        """
        drop_id = payload.get("drop_id")
        if not drop_id:
            return {"status": "error", "message": "No drop_id provided"}

        drop = self.db.retrieve_drop(drop_id, session.user_id)
        if not drop:
            return {"status": "error", "message": "Drop not found or already retrieved"}

        self._log(f"[RETRIEVE] {session.username} retrieved drop {drop_id[:8]}...")

        import json as _json, base64 as _b64
        # Decrypt the stored body with the server storage key
        raw_body = drop["encrypted_body"]
        if isinstance(raw_body, bytes) and raw_body != b"[DESTROYED]":
            try:
                decrypted_blob = self._storage_aes.decrypt(raw_body)
                drop_payload   = _json.loads(decrypted_blob.decode("utf-8"))
                plaintext      = drop_payload.get("text", "")
                enc_images     = drop_payload.get("images", [])
                # Decrypt each image back to raw bytes, re-encode as base64 for transit
                images_out = []
                for enc_hex in enc_images:
                    img_bytes = self._storage_aes.decrypt(bytes.fromhex(enc_hex))
                    images_out.append(_b64.b64encode(img_bytes).decode("ascii"))
            except Exception as e:
                self._log(f"[DECRYPT ERROR] {e}")
                plaintext  = "[SERVER DECRYPTION ERROR]"
                images_out = []
        else:
            plaintext  = "[MESSAGE ALREADY DESTROYED]"
            images_out = []

        return {
            "status":     "ok",
            "drop_id":    drop["drop_id"],
            "sender_id":  drop["sender_id"],
            "message":    plaintext,
            "images":     images_out,       # list of base64 strings, empty if none
            "created_at": drop["created_at"]
        }

    def _handle_list_drops(self, payload: dict, session: ClientSession) -> dict:
        drops = self.db.list_drops_for_user(session.user_id)
        return {"status": "ok", "drops": drops}

    def _handle_list_users(self, payload: dict, session: ClientSession) -> dict:
        users = self.db.get_all_users()
        return {"status": "ok", "users": users}

    def _handle_status(self, payload: dict, session: ClientSession) -> dict:
        stats      = self.db.get_drop_stats()
        valid, msg = self.db.audit.verify_integrity()
        rate       = self.rate_limiter.get_status(session.ip)
        return {
            "status":         "ok",
            "db_stats":       stats,
            "audit_chain":    {"valid": valid, "message": msg},
            "rate_limiter":   rate,
            "server_version": "BlackBox/1.0"
        }

    # ── Lifecycle ─────────────────────────────────────────────────

    def start(self):
        self._running     = True
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((HOST, PORT))
        self._server_sock.listen(10)
        self._log(f"[SERVER] BlackBox listening on {HOST}:{PORT}")
        self.db.audit.log("SERVER_STARTED")
        while self._running:
            try:
                conn, addr = self._server_sock.accept()
                t = threading.Thread(
                    target=self._handle_client,
                    args=(conn, addr),
                    daemon=True
                )
                t.start()
            except OSError:
                break
        self._log("[SERVER] Shutdown complete")

    def stop(self):
        self._running = False
        if self._server_sock:
            self._server_sock.close()
        self.db.audit.log("SERVER_STOPPED")


if __name__ == "__main__":
    server = BlackBoxServer()
    try:
        server.start()
    except KeyboardInterrupt:
        server.stop()