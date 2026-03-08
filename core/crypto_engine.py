"""
BlackBox Crypto Engine
======================
Custom implementations of:
- Diffie-Hellman Key Exchange
- AES-256 encryption (via pycryptodome, but wrapped with custom padding/nonce logic)
- RSA key generation and encryption
- Nonce registry (replay attack prevention)
- Token bucket rate limiter (DoS prevention)
- Forensic byte erasure

Author: BlackBox System
"""

import os
import time
import hashlib
import hmac
import json
import struct
import threading
from typing import Optional

# ── We use the cryptography library only for the AES primitive block cipher ──
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as crypto_padding


# ══════════════════════════════════════════════════════════════════
#  SECTION 1: DIFFIE-HELLMAN KEY EXCHANGE (custom implementation)
# ══════════════════════════════════════════════════════════════════

# RFC 3526 Group 14 – 2048-bit MODP prime
DH_PRIME = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
)
DH_GENERATOR = 2


class DiffieHellman:
    """
    Full Diffie-Hellman key exchange implementation.
    Each instance generates a unique private key and computes a shared secret.
    """

    def __init__(self):
        # Private key: random 256-byte integer, reduced mod prime
        self._private_key = int.from_bytes(os.urandom(256), "big") % (DH_PRIME - 2) + 2
        self.public_key = pow(DH_GENERATOR, self._private_key, DH_PRIME)

    def compute_shared_secret(self, their_public_key: int) -> bytes:
        """Compute shared secret and derive a 32-byte AES key via SHA-256."""
        shared = pow(their_public_key, self._private_key, DH_PRIME)
        # Derive key material using SHA-256
        raw = shared.to_bytes((shared.bit_length() + 7) // 8, "big")
        return hashlib.sha256(raw).digest()  # 32 bytes → AES-256 key


# ══════════════════════════════════════════════════════════════════
#  SECTION 2: AES-256 ENCRYPTION (custom wrapper with HMAC auth)
# ══════════════════════════════════════════════════════════════════

class AESCipher:
    """
    AES-256-CBC encryption with:
    - Random IV per message
    - PKCS7 padding
    - HMAC-SHA256 authentication tag (encrypt-then-MAC)
    """

    def __init__(self, key: bytes):
        if len(key) != 32:
            raise ValueError("AES key must be exactly 32 bytes (AES-256)")
        self._enc_key = key
        # Derive separate MAC key to avoid key reuse
        self._mac_key = hashlib.sha256(key + b"MAC_DERIVE").digest()

    def _pad(self, data: bytes) -> bytes:
        padder = crypto_padding.PKCS7(128).padder()
        return padder.update(data) + padder.finalize()

    def _unpad(self, data: bytes) -> bytes:
        unpadder = crypto_padding.PKCS7(128).unpadder()
        return unpadder.update(data) + unpadder.finalize()

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Returns: IV (16) + Ciphertext + HMAC (32)
        """
        iv = os.urandom(16)
        cipher = Cipher(algorithms.AES(self._enc_key), modes.CBC(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(self._pad(plaintext)) + encryptor.finalize()
        # Compute HMAC over IV + ciphertext
        mac = hmac.new(self._mac_key, iv + ciphertext, hashlib.sha256).digest()
        return iv + ciphertext + mac

    def decrypt(self, blob: bytes) -> bytes:
        """
        Verifies HMAC then decrypts. Raises ValueError on tamper detection.
        """
        if len(blob) < 48:  # 16 IV + 16 min cipher + 32 HMAC
            raise ValueError("Ciphertext too short — possible tampering")
        iv = blob[:16]
        mac = blob[-32:]
        ciphertext = blob[16:-32]
        # Constant-time HMAC comparison (prevents timing attacks)
        expected_mac = hmac.new(self._mac_key, iv + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected_mac):
            raise ValueError("HMAC verification failed — message tampered or corrupted")
        cipher = Cipher(algorithms.AES(self._enc_key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        return self._unpad(padded)

    def encrypt_string(self, text: str) -> str:
        """Convenience: encrypt a string, return hex."""
        return self.encrypt(text.encode("utf-8")).hex()

    def decrypt_string(self, hex_blob: str) -> str:
        """Convenience: decrypt a hex string."""
        return self.decrypt(bytes.fromhex(hex_blob)).decode("utf-8")


# ══════════════════════════════════════════════════════════════════
#  SECTION 3: RSA KEY GENERATION (custom from scratch)
# ══════════════════════════════════════════════════════════════════

def _is_prime_miller_rabin(n: int, rounds: int = 20) -> bool:
    """Miller-Rabin primality test — custom implementation."""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(rounds):
        a = int.from_bytes(os.urandom((n.bit_length() + 7) // 8), "big") % (n - 4) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    """Generate a random prime of given bit length."""
    while True:
        candidate = int.from_bytes(os.urandom(bits // 8), "big")
        candidate |= (1 << (bits - 1))  # Set MSB
        candidate |= 1                   # Ensure odd
        if _is_prime_miller_rabin(candidate):
            return candidate


def _mod_inverse(e: int, phi: int) -> int:
    """Extended Euclidean Algorithm for modular inverse."""
    old_r, r = e, phi
    old_s, s = 1, 0
    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    return old_s % phi


class RSAKeyPair:
    """
    Custom RSA-2048 key pair generation and encryption.
    Uses e=65537 (Fermat prime, standard choice).
    """
    E = 65537  # Public exponent

    def __init__(self, bits: int = 2048):
        self.bits = bits
        p = _generate_prime(bits // 2)
        q = _generate_prime(bits // 2)
        while q == p:
            q = _generate_prime(bits // 2)
        self.n = p * q
        phi = (p - 1) * (q - 1)
        self.e = self.E
        self.d = _mod_inverse(self.E, phi)
        # Store public/private as dicts for serialization
        self.public_key = {"n": self.n, "e": self.e}
        self._private_key = {"n": self.n, "d": self.d}

    def encrypt_with_public(self, data: bytes, pub_key: dict) -> bytes:
        """RSA encrypt (used for small payloads like session keys)."""
        n, e = pub_key["n"], pub_key["e"]
        m = int.from_bytes(data, "big")
        if m >= n:
            raise ValueError("Message too large for RSA key size")
        c = pow(m, e, n)
        return c.to_bytes((n.bit_length() + 7) // 8, "big")

    def decrypt(self, ciphertext: bytes) -> bytes:
        """RSA decrypt with own private key."""
        n, d = self._private_key["n"], self._private_key["d"]
        c = int.from_bytes(ciphertext, "big")
        m = pow(c, d, n)
        return m.to_bytes((n.bit_length() + 7) // 8, "big").lstrip(b"\x00")

    def sign(self, data: bytes) -> bytes:
        """Sign data hash with private key."""
        digest = int.from_bytes(hashlib.sha256(data).digest(), "big")
        sig = pow(digest, self._private_key["d"], self.n)
        return sig.to_bytes((self.n.bit_length() + 7) // 8, "big")

    def verify(self, data: bytes, signature: bytes, pub_key: dict) -> bool:
        """Verify signature with public key."""
        n, e = pub_key["n"], pub_key["e"]
        sig_int = int.from_bytes(signature, "big")
        recovered = pow(sig_int, e, n)
        expected = int.from_bytes(hashlib.sha256(data).digest(), "big")
        return recovered == expected


# ══════════════════════════════════════════════════════════════════
#  SECTION 4: NONCE REGISTRY (replay attack prevention)
# ══════════════════════════════════════════════════════════════════

class NonceRegistry:
    """
    Custom hash-table based nonce tracker.
    Prevents replay attacks by rejecting previously seen nonces.
    Nonces older than TTL seconds are automatically expired.
    """

    def __init__(self, ttl_seconds: int = 300, buckets: int = 1024):
        self._ttl = ttl_seconds
        self._buckets = buckets
        # Custom hash table: list of lists (chaining)
        self._table: list[list[tuple]] = [[] for _ in range(buckets)]
        self._lock = threading.Lock()

    def _hash(self, nonce: str) -> int:
        """Custom polynomial hash → bucket index."""
        h = 0
        for ch in nonce:
            h = (h * 31 + ord(ch)) % self._buckets
        return h

    def _purge_expired(self):
        """Remove nonces older than TTL."""
        now = time.time()
        for bucket in self._table:
            bucket[:] = [(n, t) for (n, t) in bucket if now - t < self._ttl]

    def check_and_register(self, nonce: str) -> bool:
        """
        Returns True if nonce is fresh (first time seen).
        Returns False if nonce was already used (replay detected).
        """
        with self._lock:
            self._purge_expired()
            idx = self._hash(nonce)
            bucket = self._table[idx]
            for stored_nonce, _ in bucket:
                if stored_nonce == nonce:
                    return False  # REPLAY DETECTED
            bucket.append((nonce, time.time()))
            return True  # Fresh nonce, registered

    def generate_nonce(self) -> str:
        """Generate a cryptographically random nonce."""
        return os.urandom(32).hex()


# ══════════════════════════════════════════════════════════════════
#  SECTION 5: TOKEN BUCKET RATE LIMITER (DoS prevention)
# ══════════════════════════════════════════════════════════════════

class TokenBucket:
    """
    Custom token bucket algorithm for per-IP rate limiting.
    Each IP gets a bucket of tokens. Requests consume tokens.
    Tokens refill at a steady rate. Empty bucket = request denied.
    """

    def __init__(self, capacity: int = 10, refill_rate: float = 1.0):
        """
        capacity: max tokens per bucket (burst size)
        refill_rate: tokens added per second
        """
        self._capacity = capacity
        self._refill_rate = refill_rate
        self._buckets: dict[str, dict] = {}  # ip → {tokens, last_refill}
        self._lock = threading.Lock()

    def _refill(self, ip: str):
        """Refill tokens based on elapsed time since last request."""
        now = time.time()
        bucket = self._buckets[ip]
        elapsed = now - bucket["last_refill"]
        new_tokens = elapsed * self._refill_rate
        bucket["tokens"] = min(self._capacity, bucket["tokens"] + new_tokens)
        bucket["last_refill"] = now

    def consume(self, ip: str, tokens: int = 1) -> bool:
        """
        Attempt to consume tokens for an IP.
        Returns True if allowed, False if rate limit exceeded.
        """
        with self._lock:
            if ip not in self._buckets:
                self._buckets[ip] = {
                    "tokens": self._capacity,
                    "last_refill": time.time()
                }
            self._refill(ip)
            if self._buckets[ip]["tokens"] >= tokens:
                self._buckets[ip]["tokens"] -= tokens
                return True  # ALLOWED
            return False  # RATE LIMITED

    def get_status(self, ip: str) -> dict:
        """Return current token count for an IP."""
        with self._lock:
            if ip not in self._buckets:
                return {"tokens": self._capacity, "capacity": self._capacity}
            self._refill(ip)
            return {
                "tokens": round(self._buckets[ip]["tokens"], 2),
                "capacity": self._capacity
            }


# ══════════════════════════════════════════════════════════════════
#  SECTION 6: FORENSIC BYTE ERASURE
# ══════════════════════════════════════════════════════════════════

def forensic_erase(filepath: str, passes: int = 3) -> bool:
    """
    Overwrite a file with random bytes before deletion (DoD 5220.22-M inspired).
    Makes file recovery from disk forensics extremely difficult.
    """
    try:
        size = os.path.getsize(filepath)
        with open(filepath, "r+b") as f:
            for _ in range(passes):
                f.seek(0)
                f.write(os.urandom(size))
                f.flush()
                os.fsync(f.fileno())
        os.remove(filepath)
        return True
    except Exception:
        return False


# ══════════════════════════════════════════════════════════════════
#  SECTION 7: UTILITY — Secure message envelope
# ══════════════════════════════════════════════════════════════════

def create_envelope(payload: dict, aes_cipher: AESCipher, nonce: str) -> str:
    """
    Wrap payload in a signed, encrypted, nonce-stamped envelope.
    Returns hex string ready for transmission.
    """
    envelope = {
        "nonce": nonce,
        "timestamp": time.time(),
        "payload": payload
    }
    raw = json.dumps(envelope).encode("utf-8")
    return aes_cipher.encrypt(raw).hex()


def open_envelope(hex_blob: str, aes_cipher: AESCipher, nonce_registry: NonceRegistry) -> dict:
    """
    Decrypt and validate an envelope.
    Raises ValueError on replay, tamper, or expiry.
    """
    raw = aes_cipher.decrypt(bytes.fromhex(hex_blob))
    envelope = json.loads(raw.decode("utf-8"))
    # Replay check
    if not nonce_registry.check_and_register(envelope["nonce"]):
        raise ValueError("REPLAY ATTACK DETECTED — nonce already used")
    # Timestamp check (5 minute window)
    age = time.time() - envelope["timestamp"]
    if age > 300 or age < -10:
        raise ValueError(f"Message timestamp out of bounds (age={age:.1f}s)")
    return envelope["payload"]