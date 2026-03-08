"""
BlackBox Client Library
=======================
Fixed: Messages are sent as plaintext inside the encrypted envelope.
The envelope (AES-256 + HMAC) already protects them in transit.
The server stores them AES-encrypted at rest using its own key.
On retrieval the server decrypts and returns plaintext inside the
envelope — which the session AES then protects in transit back.

This removes the broken double-encryption that caused HMAC failures.
"""

import socket
import json
import time
import sys
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.crypto_engine import (
    DiffieHellman, AESCipher, RSAKeyPair,
    NonceRegistry, create_envelope, open_envelope
)


HOST = "127.0.0.1"
PORT = 9999


class BlackBoxClient:
    def __init__(self):
        self._sock: Optional[socket.socket] = None
        self._aes: Optional[AESCipher] = None
        self._nonce_registry = NonceRegistry()
        self.rsa = RSAKeyPair(bits=1024)
        self._server_rsa_pub: Optional[dict] = None
        self.user_id: Optional[str] = None
        self.username: Optional[str] = None
        self.authenticated = False

    # ── Network I/O ───────────────────────────────────────────────

    def _send(self, data: dict):
        raw = json.dumps(data).encode("utf-8")
        self._sock.sendall(len(raw).to_bytes(4, "big") + raw)

    def _recv(self) -> dict:
        length = int.from_bytes(self._recv_exact(4), "big")
        return json.loads(self._recv_exact(length).decode("utf-8"))

    def _recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("Server closed connection")
            buf += chunk
        return buf

    def _send_encrypted(self, payload: dict) -> dict:
        """Wrap payload in AES envelope, send, unwrap response."""
        nonce = self._nonce_registry.generate_nonce()
        encrypted = create_envelope(payload, self._aes, nonce)
        self._send({"type": "ENVELOPE", "data": encrypted})
        response_msg = self._recv()
        if response_msg.get("type") == "ENVELOPE":
            return open_envelope(response_msg["data"], self._aes, self._nonce_registry)
        return response_msg

    # ── Connection ────────────────────────────────────────────────

    def connect(self) -> bool:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.connect((HOST, PORT))
            return self._do_handshake()
        except ConnectionRefusedError:
            return False
        except Exception:
            return False

    def _do_handshake(self) -> bool:
        try:
            msg = self._recv()
            if msg.get("type") != "HANDSHAKE_INIT":
                return False
            server_dh_pub = int(msg["dh_pub"])
            self._server_rsa_pub = {
                "n": int(msg["rsa_pub_n"]),
                "e": int(msg["rsa_pub_e"])
            }
            dh = DiffieHellman()
            shared_secret = dh.compute_shared_secret(server_dh_pub)
            self._aes = AESCipher(shared_secret)
            self._send({"type": "HANDSHAKE_RESPONSE", "dh_pub": dh.public_key})
            confirm = self._recv()
            return confirm.get("type") == "HANDSHAKE_OK"
        except Exception as e:
            print(f"Handshake error: {e}")
            return False

    def disconnect(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        self.authenticated = False

    # ── API Methods ───────────────────────────────────────────────

    def register(self, username: str, password: str) -> dict:
        return self._send_encrypted({
            "action": "REGISTER",
            "username": username,
            "password": password,
            "rsa_pub": {
                "n": self.rsa.public_key["n"],
                "e": self.rsa.public_key["e"]
            }
        })

    def login(self, username: str, password: str) -> dict:
        result = self._send_encrypted({
            "action": "LOGIN",
            "username": username,
            "password": password
        })
        if result.get("status") == "ok":
            self.authenticated = True
            self.username = username
            self.user_id = result.get("user_id")
        return result

    def drop_message(self, message: str, recipient_field: str = "",
                     self_destruct: bool = True,
                     image_paths: list = None) -> dict:
        """
        Send a dead drop message with optional images (max 2).

        recipient_field: comma-separated usernames, blank = open drop
        image_paths: list of local file paths to attach (PNG/JPG/GIF/BMP/WEBP)
                     Images are read, base64-encoded, and sent inside the
                     AES-256 encrypted envelope. Server re-encrypts at rest.
        """
        import base64 as _b64

        # Parse recipients
        if recipient_field and recipient_field.strip():
            recipients = [r.strip() for r in recipient_field.split(",") if r.strip()]
        else:
            recipients = []

        # Encode images as base64
        images_b64 = []
        for path in (image_paths or []):
            with open(path, "rb") as img_f:
                images_b64.append(_b64.b64encode(img_f.read()).decode("ascii"))

        return self._send_encrypted({
            "action":        "DROP_MESSAGE",
            "message":       message,
            "recipients":    recipients,
            "self_destruct": self_destruct,
            "images":        images_b64
        })


    def retrieve_drop(self, drop_id: str) -> dict:
        """
        Retrieve a dead drop. The server decrypts the stored blob and
        returns the plaintext message inside the encrypted envelope.
        No client-side decryption needed — envelope unwrapping handles it.
        """
        result = self._send_encrypted({
            "action": "RETRIEVE_DROP",
            "drop_id": drop_id
        })
        if result.get("status") == "ok":
            # Message arrives already decrypted inside the envelope
            result["decrypted_message"] = result.get("message", "[empty]")
        return result

    def list_drops(self) -> dict:
        return self._send_encrypted({"action": "LIST_DROPS"})

    def list_users(self) -> dict:
        return self._send_encrypted({"action": "LIST_USERS"})

    def get_server_status(self) -> dict:
        return self._send_encrypted({"action": "SERVER_STATUS"})