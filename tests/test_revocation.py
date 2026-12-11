"""
Tests for QuantumX Key Revocation
"""

import pytest
import time
from pathlib import Path
from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair
from quantumnx.core.classical_engine import ClassicalEngine, ClassicalAlgorithm, ClassicalKeyPair
from quantumnx.core.revocation import RevocationManager, RevocationReason, RevokedKeyEntry, OCSPResponder
from quantumnx.utils.exceptions import RevocationError


class TestRevocationManager:
    """Test Revocation Manager functionality."""

    @pytest.fixture
    def manager(self, tmp_path):
        crl_file = tmp_path / "test_crl.json"
        return RevocationManager(crl_file)

    @pytest.fixture
    def pqc_keypair(self):
        engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        return engine.generate_keypair(key_id="pqc_test_key")

    @pytest.fixture
    def classical_keypair(self):
        engine = ClassicalEngine(ClassicalAlgorithm.ED25519)
        return engine.generate_keypair(key_id="classical_test_key")

    def test_revoke_pqc_key(self, manager, pqc_keypair):
        """Test revoking a PQC key."""
        entry = manager.revoke_key(
            pqc_keypair,
            RevocationReason.KEY_COMPROMISE,
            revoked_by="admin_key"
        )

        assert isinstance(entry, RevokedKeyEntry)
        assert entry.key_id == pqc_keypair.key_id
        assert entry.algorithm == pqc_keypair.algorithm.value
        assert entry.reason == RevocationReason.KEY_COMPROMISE
        assert entry.revoked_by == "admin_key"
        assert entry.public_key_hash == "sha256" + "x" * 64  # Will be actual hash

    def test_revoke_classical_key(self, manager, classical_keypair):
        """Test revoking a classical key."""
        entry = manager.revoke_key(
            classical_keypair,
            RevocationReason.SUPERSEDED
        )

        assert entry.key_id == classical_keypair.key_id
        assert entry.algorithm == classical_keypair.algorithm.value
        assert entry.reason == RevocationReason.SUPERSEDED

    def test_is_revoked_true(self, manager, pqc_keypair):
        """Test that revoked key returns True."""
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)
        assert manager.is_revoked(pqc_keypair) is True

    def test_is_revoked_false(self, manager, pqc_keypair):
        """Test that non-revoked key returns False."""
        assert manager.is_revoked(pqc_keypair) is False

    def test_unrevoke_key(self, manager, pqc_keypair):
        """Test removing key from revocation list."""
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)
        assert manager.is_revoked(pqc_keypair) is True

        result = manager.unrevoke_key(pqc_keypair.key_id)
        assert result is True
        assert manager.is_revoked(pqc_keypair) is False

    def test_unrevoke_nonexistent(self, manager):
        """Test unrevoking non-existent key."""
        result = manager.unrevoke_key("nonexistent_key")
        assert result is False

    def test_get_revocation_info(self, manager, pqc_keypair):
        """Test getting detailed revocation info."""
        manager.revoke_key(pqc_keypair, RevocationReason.CA_COMPROMISE, revoked_by="ca_key")
        info = manager.get_revocation_info(pqc_keypair)

        assert info is not None
        assert info.reason == RevocationReason.CA_COMPROMISE
        assert info.revoked_by == "ca_key"

    def test_get_revocation_info_not_revoked(self, manager, pqc_keypair):
        """Test getting info for non-revoked key."""
        info = manager.get_revocation_info(pqc_keypair)
        assert info is None

    def test_list_revoked(self, manager, pqc_keypair, classical_keypair):
        """Test listing all revoked keys."""
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)
        manager.revoke_key(classical_keypair, RevocationReason.SUPERSEDED)

        entries = manager.list_revoked()
        assert len(entries) == 2
        # Should be sorted by revoked_at descending
        assert entries[0].revoked_at >= entries[1].revoked_at

    def test_temporary_hold_expiry(self, manager, pqc_keypair):
        """Test temporary hold (certificate_hold) expiry."""
        # Revoke with hold that expires in 1 second
        expires_at = time.time() + 1
        manager.revoke_key(
            pqc_keypair,
            RevocationReason.CERTIFICATE_HOLD,
            expires_at=expires_at
        )

        assert manager.is_revoked(pqc_keypair) is True

        # Wait for expiry
        time.sleep(1.5)

        # Should now be automatically cleaned up
        assert manager.is_revoked(pqc_keypair) is False

    def test_cleanup_expired(self, manager, pqc_keypair):
        """Test manual cleanup of expired holds."""
        expires_at = time.time() + 1
        manager.revoke_key(pqc_keypair, RevocationReason.CERTIFICATE_HOLD, expires_at=expires_at)
        time.sleep(1.5)

        cleaned = manager.cleanup_expired()
        assert cleaned == 1
        assert manager.is_revoked(pqc_keypair) is False

    def test_export_import_crl(self, manager, pqc_keypair, tmp_path):
        """Test CRL export and import."""
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)

        export_file = tmp_path / "exported_crl.json"
        manager.export_crl(export_file)

        # Create new manager and import
        new_manager = RevocationManager()
        imported = new_manager.import_crl(export_file)

        assert imported == 1
        assert new_manager.is_revoked(pqc_keypair) is True

    def test_import_crl_merge(self, manager, pqc_keypair, tmp_path):
        """Test CRL import with merge."""
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)

        export_file = tmp_path / "exported_crl.json"
        manager.export_crl(export_file)

        # New manager with existing entry
        new_manager = RevocationManager()
        # Add a different key first
        other_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        other_key = other_engine.generate_keypair(key_id="other_key")
        new_manager.revoke_key(other_key, RevocationReason.SUPERSEDED)

        # Import with merge
        imported = new_manager.import_crl(export_file, merge=True)
        assert imported == 1  # Only the new one imported

        assert new_manager.is_revoked(pqc_keypair) is True
        assert new_manager.is_revoked(other_key) is True

    def test_authority_key_id(self, manager, pqc_keypair):
        """Test setting authority key ID."""
        manager.set_authority("ca_root_key")
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)

        entry = manager.get_revocation_info(pqc_keypair)
        assert entry.revoked_by == "ca_root_key"

    def test_verify_with_revocation(self, manager, pqc_keypair):
        """Test signature verification with revocation checking."""
        pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        test_data = b"Test data for revocation verification"
        sign_result = pqc_engine.sign(test_data, pqc_keypair.private_key)

        # Verify valid signature (not revoked)
        is_valid, msg = manager.verify_with_revocation(
            pqc_keypair, test_data, sign_result.signature, pqc_engine
        )
        assert is_valid is True

        # Revoke key
        manager.revoke_key(pqc_keypair, RevocationReason.KEY_COMPROMISE)

        # Verify should now fail due to revocation
        is_valid, msg = manager.verify_with_revocation(
            pqc_keypair, test_data, sign_result.signature, pqc_engine
        )
        assert is_valid is False
        assert "revoked" in msg.lower()


class TestRevokedKeyEntry:
    """Test RevokedKeyEntry dataclass."""

    def test_is_expired(self):
        """Test expiry detection."""
        entry = RevokedKeyEntry(
            key_id="test",
            algorithm="Dilithium5",
            public_key_hash="hash",
            revoked_at=time.time(),
            reason=RevocationReason.CERTIFICATE_HOLD,
            revoked_by="admin",
            expires_at=time.time() - 100  # Expired 100 seconds ago
        )
        assert entry.is_expired is True

        entry2 = RevokedKeyEntry(
            key_id="test2",
            algorithm="Dilithium5",
            public_key_hash="hash",
            revoked_at=time.time(),
            reason=RevocationReason.CERTIFICATE_HOLD,
            revoked_by="admin",
            expires_at=time.time() + 100  # Expires in 100 seconds
        )
        assert entry2.is_expired is False

    def test_is_temporary_hold(self):
        """Test temporary hold detection."""
        entry = RevokedKeyEntry(
            key_id="test",
            algorithm="Dilithium5",
            public_key_hash="hash",
            revoked_at=time.time(),
            reason=RevocationReason.CERTIFICATE_HOLD,
            revoked_by="admin",
            expires_at=time.time() + 100
        )
        assert entry.is_temporary_hold is True

        entry2 = RevokedKeyEntry(
            key_id="test2",
            algorithm="Dilithium5",
            public_key_hash="hash",
            revoked_at=time.time(),
            reason=RevocationReason.KEY_COMPROMISE,
            revoked_by="admin"
        )
        assert entry2.is_temporary_hold is False

    def test_serialization(self):
        """Test to_dict and from_dict."""
        original = RevokedKeyEntry(
            key_id="test_key",
            algorithm="Dilithium5",
            public_key_hash="abc123",
            revoked_at=1234567890.0,
            reason=RevocationReason.KEY_COMPROMISE,
            revoked_by="admin_key",
            expires_at=1234567990.0,
            metadata={"note": "test"}
        )

        d = original.to_dict()
        restored = RevokedKeyEntry.from_dict(d)

        assert restored.key_id == original.key_id
        assert restored.algorithm == original.algorithm
        assert restored.public_key_hash == original.public_key_hash
        assert restored.revoked_at == original.revoked_at
        assert restored.reason == original.reason
        assert restored.revoked_by == original.revoked_by
        assert restored.expires_at == original.expires_at
        assert restored.metadata == original.metadata


class TestOCSPResponder:
    """Test OCSP Responder simulation."""

    def test_check_status_good(self):
        """Test status check for non-revoked key."""
        manager = RevocationManager()
        engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        keypair = engine.generate_keypair()

        responder = OCSPResponder(manager)
        result = responder.check_status(keypair)

        assert result["status"] == "good"
        assert result["key_id"] == keypair.key_id
        assert "checked_at" in result

    def test_check_status_revoked(self):
        """Test status check for revoked key."""
        manager = RevocationManager()
        engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        keypair = engine.generate_keypair()

        manager.revoke_key(keypair, RevocationReason.KEY_COMPROMISE)

        responder = OCSPResponder(manager)
        result = responder.check_status(keypair)

        assert result["status"] == "revoked"
        assert result["key_id"] == keypair.key_id
        assert result["reason"] == "key_compromise"

    def test_batch_check(self):
        """Test batch status checking."""
        manager = RevocationManager()
        engine = PQCEngine(PQCAlgorithm.DILITHIUM5)

        keypair1 = engine.generate_keypair(key_id="key1")
        keypair2 = engine.generate_keypair(key_id="key2")
        keypair3 = engine.generate_keypair(key_id="key3")

        manager.revoke_key(keypair2, RevocationReason.SUPERSEDED)

        responder = OCSPResponder(manager)
        results = responder.batch_check([keypair1, keypair2, keypair3])

        assert len(results) == 3
        assert results[0]["status"] == "good"
        assert results[1]["status"] == "revoked"
        assert results[2]["status"] == "good"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])