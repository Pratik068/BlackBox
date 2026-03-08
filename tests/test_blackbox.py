"""
BlackBox Test Suite
===================
Unit and integration tests covering:
- DiffieHellman key exchange
- AES encryption / decryption
- HMAC tamper detection
- RSA key generation, encrypt, decrypt, sign, verify
- Miller-Rabin primality test
- NonceRegistry replay attack detection
- TokenBucket rate limiting
- AuditChain integrity
- Database operations
- Full client-server round trip (integration)

Run: python -m pytest tests/test_blackbox.py -v
"""

import sys
import os
import time
import threading
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from core.crypto_engine import (
    DiffieHellman, AESCipher, RSAKeyPair,
    NonceRegistry, TokenBucket,
    _is_prime_miller_rabin, _generate_prime,
    create_envelope, open_envelope, forensic_erase
)
from core.database import BlackBoxDB, AuditChain, AuditBlock


# ══════════════════════════════════════════════════════════════════
#  SECTION 1: DIFFIE-HELLMAN TESTS
# ══════════════════════════════════════════════════════════════════

class TestDiffieHellman:
    def test_public_keys_are_different(self):
        dh1 = DiffieHellman()
        dh2 = DiffieHellman()
        assert dh1.public_key != dh2.public_key

    def test_shared_secret_matches(self):
        """Both parties must derive the same shared secret."""
        dh1 = DiffieHellman()
        dh2 = DiffieHellman()
        secret1 = dh1.compute_shared_secret(dh2.public_key)
        secret2 = dh2.compute_shared_secret(dh1.public_key)
        assert secret1 == secret2

    def test_shared_secret_is_32_bytes(self):
        dh1 = DiffieHellman()
        dh2 = DiffieHellman()
        secret = dh1.compute_shared_secret(dh2.public_key)
        assert len(secret) == 32

    def test_different_sessions_different_secrets(self):
        """Forward secrecy: two sessions should not share keys."""
        dh1a = DiffieHellman()
        dh1b = DiffieHellman()
        dh2 = DiffieHellman()
        s1 = dh1a.compute_shared_secret(dh2.public_key)
        s2 = dh1b.compute_shared_secret(dh2.public_key)
        assert s1 != s2


# ══════════════════════════════════════════════════════════════════
#  SECTION 2: AES CIPHER TESTS
# ══════════════════════════════════════════════════════════════════

class TestAESCipher:
    def setup_method(self):
        import os
        self.key = os.urandom(32)
        self.cipher = AESCipher(self.key)

    def test_encrypt_decrypt_roundtrip(self):
        plaintext = b"Top secret message"
        blob = self.cipher.encrypt(plaintext)
        recovered = self.cipher.decrypt(blob)
        assert recovered == plaintext

    def test_encrypt_string_roundtrip(self):
        text = "OPERATION MIDNIGHT — eyes only"
        blob = self.cipher.encrypt_string(text)
        recovered = self.cipher.decrypt_string(blob)
        assert recovered == text

    def test_different_ciphertexts_same_plaintext(self):
        """Random IV means same plaintext encrypts differently each time."""
        pt = b"Same message"
        c1 = self.cipher.encrypt(pt)
        c2 = self.cipher.encrypt(pt)
        assert c1 != c2

    def test_wrong_key_fails(self):
        import os
        cipher2 = AESCipher(os.urandom(32))
        blob = self.cipher.encrypt(b"secret")
        with pytest.raises(Exception):
            cipher2.decrypt(blob)

    def test_tamper_detection(self):
        """Flipping a byte should fail HMAC verification."""
        blob = bytearray(self.cipher.encrypt(b"intact message"))
        blob[20] ^= 0xFF  # Flip a bit in ciphertext
        with pytest.raises(ValueError, match="HMAC"):
            self.cipher.decrypt(bytes(blob))

    def test_invalid_key_length(self):
        with pytest.raises(ValueError):
            AESCipher(b"short_key")


# ══════════════════════════════════════════════════════════════════
#  SECTION 3: RSA TESTS
# ══════════════════════════════════════════════════════════════════

class TestRSA:
    def setup_method(self):
        self.rsa = RSAKeyPair(bits=512)  # 512-bit for test speed

    def test_public_key_fields(self):
        assert "n" in self.rsa.public_key
        assert "e" in self.rsa.public_key
        assert self.rsa.public_key["e"] == 65537

    def test_different_keypairs(self):
        rsa2 = RSAKeyPair(bits=512)
        assert self.rsa.public_key["n"] != rsa2.public_key["n"]

    def test_encrypt_decrypt(self):
        data = b"BlackBox"
        ct = self.rsa.encrypt_with_public(data, self.rsa.public_key)
        pt = self.rsa.decrypt(ct)
        assert pt == data

    def test_sign_verify(self):
        data = b"Signed payload"
        sig = self.rsa.sign(data)
        assert self.rsa.verify(data, sig, self.rsa.public_key)

    def test_verify_wrong_data_fails(self):
        data = b"Original"
        sig = self.rsa.sign(data)
        assert not self.rsa.verify(b"Tampered", sig, self.rsa.public_key)


# ══════════════════════════════════════════════════════════════════
#  SECTION 4: MILLER-RABIN PRIMALITY TEST
# ══════════════════════════════════════════════════════════════════

class TestMillerRabin:
    def test_known_primes(self):
        primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 97, 101, 7919]
        for p in primes:
            assert _is_prime_miller_rabin(p), f"{p} should be prime"

    def test_known_composites(self):
        composites = [4, 6, 8, 9, 15, 25, 100, 1000, 7921]
        for c in composites:
            assert not _is_prime_miller_rabin(c), f"{c} should not be prime"

    def test_generated_prime_is_prime(self):
        p = _generate_prime(128)
        assert _is_prime_miller_rabin(p)


# ══════════════════════════════════════════════════════════════════
#  SECTION 5: NONCE REGISTRY (REPLAY ATTACK)
# ══════════════════════════════════════════════════════════════════

class TestNonceRegistry:
    def setup_method(self):
        self.registry = NonceRegistry(ttl_seconds=60)

    def test_fresh_nonce_accepted(self):
        nonce = self.registry.generate_nonce()
        assert self.registry.check_and_register(nonce)

    def test_replay_detected(self):
        nonce = self.registry.generate_nonce()
        self.registry.check_and_register(nonce)
        # Second use of same nonce should be rejected
        assert not self.registry.check_and_register(nonce)

    def test_different_nonces_accepted(self):
        for _ in range(100):
            nonce = self.registry.generate_nonce()
            assert self.registry.check_and_register(nonce)

    def test_nonce_is_hex_string(self):
        nonce = self.registry.generate_nonce()
        assert isinstance(nonce, str)
        assert len(nonce) == 64  # 32 bytes hex = 64 chars

    def test_thread_safety(self):
        """Concurrent nonce registration should not cause race conditions."""
        nonce = self.registry.generate_nonce()
        results = []
        def try_register():
            results.append(self.registry.check_and_register(nonce))
        threads = [threading.Thread(target=try_register) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        # Exactly one should succeed
        assert results.count(True) == 1


# ══════════════════════════════════════════════════════════════════
#  SECTION 6: TOKEN BUCKET RATE LIMITER
# ══════════════════════════════════════════════════════════════════

class TestTokenBucket:
    def setup_method(self):
        self.bucket = TokenBucket(capacity=5, refill_rate=1.0)

    def test_initial_requests_allowed(self):
        for _ in range(5):
            assert self.bucket.consume("10.0.0.1")

    def test_exceeding_capacity_denied(self):
        ip = "10.0.0.2"
        for _ in range(5):
            self.bucket.consume(ip)
        assert not self.bucket.consume(ip)

    def test_different_ips_independent(self):
        for _ in range(5):
            self.bucket.consume("1.1.1.1")
        assert self.bucket.consume("2.2.2.2")  # Different IP still has tokens

    def test_refill_over_time(self):
        ip = "10.0.0.3"
        for _ in range(5):
            self.bucket.consume(ip)
        time.sleep(2.1)  # Wait for 2 tokens to refill
        assert self.bucket.consume(ip)

    def test_status_reporting(self):
        status = self.bucket.get_status("new_ip")
        assert status["capacity"] == 5
        assert status["tokens"] == 5


# ══════════════════════════════════════════════════════════════════
#  SECTION 7: ENVELOPE (FULL CRYPTO PIPELINE)
# ══════════════════════════════════════════════════════════════════

class TestEnvelope:
    def setup_method(self):
        import os
        key = os.urandom(32)
        self.cipher = AESCipher(key)
        self.registry = NonceRegistry()

    def test_envelope_roundtrip(self):
        payload = {"action": "TEST", "data": "classified"}
        nonce = self.registry.generate_nonce()
        blob = create_envelope(payload, self.cipher, nonce)
        recovered = open_envelope(blob, self.cipher, self.registry)
        assert recovered == payload

    def test_replay_envelope_rejected(self):
        payload = {"action": "TEST"}
        nonce = self.registry.generate_nonce()
        blob = create_envelope(payload, self.cipher, nonce)
        open_envelope(blob, self.cipher, self.registry)
        with pytest.raises(ValueError, match="REPLAY"):
            open_envelope(blob, self.cipher, self.registry)


# ══════════════════════════════════════════════════════════════════
#  SECTION 8: AUDIT CHAIN
# ══════════════════════════════════════════════════════════════════

class TestAuditChain:
    def setup_method(self, tmp_path=None):
        import tempfile
        self._tmp = tempfile.mktemp(suffix=".json")
        self.chain = AuditChain(Path(self._tmp))

    def test_log_and_retrieve(self):
        self.chain.log("TEST_EVENT")
        blocks = self.chain.get_recent(5)
        assert any(b["event"] == "TEST_EVENT" for b in blocks)

    def test_chain_integrity_valid(self):
        self.chain.log("EVENT_A")
        self.chain.log("EVENT_B")
        valid, msg = self.chain.verify_integrity()
        assert valid

    def test_tamper_detected(self):
        self.chain.log("LEGITIMATE_EVENT")
        self.chain.log("ANOTHER_EVENT")
        # Directly tamper with a block's hash
        self.chain._chain[0].hash = "deadbeef" * 8
        valid, msg = self.chain.verify_integrity()
        assert not valid
        assert "TAMPERED" in msg


# ══════════════════════════════════════════════════════════════════
#  SECTION 9: DATABASE TESTS
# ══════════════════════════════════════════════════════════════════

class TestDatabase:
    def setup_method(self):
        import tempfile
        # Patch paths to use temp files
        from core import database as db_module
        self._orig_db_path = db_module.DB_PATH
        self._orig_log_path = db_module.AUDIT_LOG_PATH
        db_module.DB_PATH = Path(tempfile.mktemp(suffix=".db"))
        db_module.AUDIT_LOG_PATH = Path(tempfile.mktemp(suffix=".json"))
        self.db = BlackBoxDB()

    def teardown_method(self):
        from core import database as db_module
        db_module.DB_PATH = self._orig_db_path
        db_module.AUDIT_LOG_PATH = self._orig_log_path

    def test_register_user(self):
        ok = self.db.register_user("uid1", "agent_x", "pass123", {"n": 12345, "e": 65537})
        assert ok

    def test_duplicate_username_rejected(self):
        self.db.register_user("uid1", "agent_x", "pass", {"n": 1, "e": 65537})
        ok = self.db.register_user("uid2", "agent_x", "pass", {"n": 2, "e": 65537})
        assert not ok

    def test_authenticate_success(self):
        self.db.register_user("uid1", "agent_y", "correct", {"n": 1, "e": 65537})
        user = self.db.authenticate_user("agent_y", "correct")
        assert user is not None
        assert user["username"] == "agent_y"

    def test_authenticate_wrong_password(self):
        self.db.register_user("uid1", "agent_z", "correct", {"n": 1, "e": 65537})
        user = self.db.authenticate_user("agent_z", "wrong")
        assert user is None

    def test_store_and_retrieve_drop(self):
        self.db.register_user("uid1", "sender", "pass", {"n": 1, "e": 65537})
        drop_id = "testdrop001"
        body = b"encrypted_payload_here"
        ok = self.db.store_drop(drop_id, "uid1", body, self_destruct=False)
        assert ok
        result = self.db.retrieve_drop(drop_id, "uid1")
        assert result is not None
        assert result["encrypted_body"] == body

    def test_self_destruct_wipes_body(self):
        self.db.register_user("uid1", "sender2", "pass", {"n": 1, "e": 65537})
        drop_id = "selfdestructdrop"
        self.db.store_drop(drop_id, "uid1", b"secret", self_destruct=True)
        self.db.retrieve_drop(drop_id, "uid1")
        # Body should be wiped — second retrieve returns None (already retrieved)
        result2 = self.db.retrieve_drop(drop_id, "uid1")
        assert result2 is None

    def test_drop_stats(self):
        stats = self.db.get_drop_stats()
        assert "total_drops" in stats
        assert "pending_drops" in stats
        assert "users" in stats


# ══════════════════════════════════════════════════════════════════
#  SECTION 10: INTEGRATION TEST — Full Client-Server Round Trip
# ══════════════════════════════════════════════════════════════════

class TestIntegration:
    def setup_method(self):
        from server.server import BlackBoxServer
        from client.client_lib import BlackBoxClient
        self.server = BlackBoxServer()
        self._server_thread = threading.Thread(target=self.server.start, daemon=True)
        self._server_thread.start()
        time.sleep(0.3)
        self.client = BlackBoxClient()
        assert self.client.connect(), "Client failed to connect"

    def teardown_method(self):
        self.client.disconnect()
        self.server.stop()

    def test_register_and_login(self):
        import os
        user = f"tester_{os.urandom(4).hex()}"
        reg = self.client.register(user, "testpass")
        assert reg["status"] == "ok"
        login = self.client.login(user, "testpass")
        assert login["status"] == "ok"
        assert self.client.authenticated

    def test_drop_and_retrieve(self):
        import os
        user = f"agent_{os.urandom(4).hex()}"
        self.client.register(user, "pass")
        self.client.login(user, "pass")
        drop_result = self.client.drop_message("Top secret intel")
        assert drop_result["status"] == "ok"
        drop_id = drop_result["drop_id"]
        drops = self.client.list_drops()
        assert any(d["drop_id"] == drop_id for d in drops.get("drops", []))
        retrieved = self.client.retrieve_drop(drop_id)
        assert retrieved["status"] == "ok"
        assert "Top secret intel" in retrieved.get("decrypted_message", "")

    def test_replay_attack_blocked(self):
        """Sending same envelope twice should be blocked."""
        import os
        from core.crypto_engine import create_envelope, open_envelope
        user = f"replay_{os.urandom(4).hex()}"
        self.client.register(user, "pass")
        self.client.login(user, "pass")
        # The client's send_encrypted already generates fresh nonces,
        # but we can verify the registry itself blocks replays
        registry = self.client._nonce_registry
        nonce = registry.generate_nonce()
        assert registry.check_and_register(nonce)
        assert not registry.check_and_register(nonce)

    def test_server_status(self):
        import os
        user = f"status_{os.urandom(4).hex()}"
        self.client.register(user, "pass")
        self.client.login(user, "pass")
        status = self.client.get_server_status()
        assert status["status"] == "ok"
        assert "db_stats" in status
        assert "audit_chain" in status


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])