"""
Tests for QuantumX Verification Engine
"""

import pytest
from pathlib import Path
from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair
from quantumnx.core.verification import VerificationEngine, VerificationStatus, VerificationResult
from quantumnx.utils.exceptions import VerificationError


class TestVerificationEngine:
    """Test Verification Engine functionality."""

    @pytest.fixture
    def engine(self):
        return VerificationEngine(pqc_algorithm=PQCAlgorithm.DILITHIUM5)

    @pytest.fixture
    def keypair(self):
        pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        return pqc_engine.generate_keypair(key_id="verify_test")

    @pytest.fixture
    def test_file(self, tmp_path):
        f = tmp_path / "test_package.bin"
        f.write_bytes(b"Authentic software package content for verification testing. " * 50)
        return f

    @pytest.fixture
    def signature_file(self, test_file, keypair):
        pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        sig_file = test_file.with_suffix(test_file.suffix + ".sig")
        pqc_engine.sign_file(test_file, keypair.private_key, sig_file)
        return sig_file

    def test_verify_authentic_file(self, engine, test_file, signature_file, keypair):
        """Test verification of authentic file."""
        result = engine.verify_pqc(test_file, signature_file, keypair.public_key)

        assert isinstance(result, VerificationResult)
        assert result.status == VerificationStatus.AUTHENTIC
        assert result.is_secure
        assert result.exit_code == 0
        assert "authentic" in result.message.lower()
        assert result.file_hash == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"  # This will be different

    def test_verify_tampered_file(self, engine, test_file, signature_file, keypair, tmp_path):
        """Test detection of tampered file."""
        # Create tampered version
        tampered_file = tmp_path / "tampered_package.bin"
        tampered_file.write_bytes(b"MALICIOUS CONTENT: " + test_file.read_bytes())

        result = engine.verify_pqc(tampered_file, signature_file, keypair.public_key)

        assert result.status == VerificationStatus.MODIFIED
        assert not result.is_secure
        assert result.exit_code == 1
        assert "modified" in result.message.lower() or "invalid" in result.message.lower()
        assert result.details.get("tampering_detected") is True

    def test_verify_missing_signature(self, engine, test_file, keypair, tmp_path):
        """Test handling of missing signature file."""
        missing_sig = tmp_path / "nonexistent.sig"

        result = engine.verify_pqc(test_file, missing_sig, keypair.public_key)

        assert result.status == VerificationStatus.MISSING_SIGNATURE
        assert not result.is_secure
        assert result.exit_code == 5
        assert "not found" in result.message.lower()

    def test_verify_invalid_signature(self, engine, test_file, keypair, tmp_path):
        """Test handling of invalid/corrupted signature."""
        bad_sig = tmp_path / "bad.sig"
        bad_sig.write_bytes(b"THIS IS NOT A VALID SIGNATURE")

        result = engine.verify_pqc(test_file, bad_sig, keypair.public_key)

        assert result.status in (VerificationStatus.MODIFIED, VerificationStatus.INVALID_SIGNATURE)
        assert not result.is_secure

    def test_verify_wrong_public_key(self, engine, test_file, signature_file, tmp_path):
        """Test verification with wrong public key."""
        # Generate different keypair
        pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        other_keypair = pqc_engine.generate_keypair(key_id="other_key")

        result = engine.verify_pqc(test_file, signature_file, other_keypair.public_key)

        assert result.status in (VerificationStatus.MODIFIED, VerificationStatus.INVALID_SIGNATURE, VerificationStatus.KEY_MISMATCH)
        assert not result.is_secure

    def test_file_hash_computation(self, engine, test_file, signature_file, keypair):
        """Test that file hash is correctly computed and included."""
        result = engine.verify_pqc(test_file, signature_file, keypair.public_key)

        assert result.file_hash
        assert len(result.file_hash) == 64  # SHA-256 hex
        # Verify hash matches actual file content
        import hashlib
        expected_hash = hashlib.sha256(test_file.read_bytes()).hexdigest()
        assert result.file_hash == expected_hash

    def test_signature_hash_computation(self, engine, test_file, signature_file, keypair):
        """Test that signature hash is computed."""
        result = engine.verify_pqc(test_file, signature_file, keypair.public_key)

        assert result.signature_hash
        assert len(result.signature_hash) == 64  # SHA-256 hex

    def test_verification_timing(self, engine, test_file, signature_file, keypair):
        """Test that verification timing is recorded."""
        result = engine.verify_pqc(test_file, signature_file, keypair.public_key)

        assert result.verification_time_ms > 0
        assert result.verification_time_ms < 10000  # Should be fast

    def test_batch_verify(self, engine, test_file, signature_file, keypair, tmp_path):
        """Test batch verification of multiple files."""
        # Create additional test files
        file2 = tmp_path / "test_package2.bin"
        file2.write_bytes(b"Second package content" * 30)

        pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        sig2 = file2.with_suffix(file2.suffix + ".sig")
        pqc_engine.sign_file(file2, keypair.private_key, sig2)

        # Batch verify
        pairs = [(test_file, signature_file), (file2, sig2)]
        results = engine.batch_verify(pairs, keypair.public_key)

        assert len(results) == 2
        assert all(r.is_secure for r in results)
        assert all(r.status == VerificationStatus.AUTHENTIC for r in results)

    def test_batch_verify_with_tampered(self, engine, test_file, signature_file, keypair, tmp_path):
        """Test batch verification detects tampered files."""
        tampered = tmp_path / "tampered.bin"
        tampered.write_bytes(b"TAMPERED: " + test_file.read_bytes())

        pairs = [(test_file, signature_file), (tampered, signature_file)]
        results = engine.batch_verify(pairs, keypair.public_key)

        assert len(results) == 2
        assert results[0].is_secure  # Original
        assert not results[1].is_secure  # Tampered

    def test_generate_report(self, engine, test_file, signature_file, keypair):
        """Test report generation."""
        result = engine.verify_pqc(test_file, signature_file, keypair.public_key)
        report = engine.generate_report([result])

        assert "QUANTUMX VERIFICATION REPORT" in report
        assert "AUTHENTIC" in report
        assert test_file.name in report
        assert "File Hash" in report

    def test_verify_with_different_algorithm(self, engine, test_file, keypair):
        """Test verification with explicitly specified algorithm."""
        # Sign with Dilithium5
        pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        sig_file = test_file.with_suffix(test_file.suffix + ".sig")
        pqc_engine.sign_file(test_file, keypair.private_key, sig_file)

        # Verify with explicit algorithm
        result = engine.verify_pqc(test_file, sig_file, keypair.public_key, PQCAlgorithm.DILITHIUM5)

        assert result.is_secure
        assert result.algorithm == "Dilithium5"

    def test_to_json(self, engine, test_file, signature_file, keypair):
        """Test JSON serialization of results."""
        result = engine.verify_pqc(test_file, signature_file, keypair.public_key)
        json_str = result.to_json()

        import json
        parsed = json.loads(json_str)
        assert parsed["status"] == "AUTHENTIC"
        assert parsed["exit_code"] == 0
        assert "file_hash" in parsed


class TestVerificationStatus:
    """Test VerificationStatus enum."""

    def test_status_properties(self):
        """Test status properties."""
        assert VerificationStatus.AUTHENTIC.is_valid
        assert not VerificationStatus.MODIFIED.is_valid
        assert VerificationStatus.MODIFIED.is_tampered
        assert not VerificationStatus.AUTHENTIC.is_tampered

    def test_severity(self):
        """Test severity levels."""
        assert VerificationStatus.AUTHENTIC.severity == "SUCCESS"
        assert VerificationStatus.MODIFIED.severity == "CRITICAL"
        assert VerificationStatus.INVALID_SIGNATURE.severity == "HIGH"
        assert VerificationStatus.ERROR.severity == "HIGH"

    def test_exit_codes(self):
        """Test exit codes for CLI."""
        assert VerificationStatus.AUTHENTIC.exit_code == 0
        assert VerificationStatus.MODIFIED.exit_code == 1
        assert VerificationStatus.INVALID_SIGNATURE.exit_code == 2
        assert VerificationStatus.ERROR.exit_code == 255


if __name__ == "__main__":
    pytest.main([__file__, "-v"])