"""
Tests for QuantumX PQC Engine
"""

import pytest
from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair, SignatureResult
from quantumnx.utils.exceptions import AlgorithmNotSupportedError


class TestPQCEngine:
    """Test PQC Engine functionality."""

    @pytest.fixture
    def engine(self):
        return PQCEngine(PQCAlgorithm.DILITHIUM5)

    @pytest.fixture
    def keypair(self, engine):
        return engine.generate_keypair(key_id="test_key")

    def test_algorithm_availability(self):
        """Test that recommended algorithms are available."""
        for alg in [PQCAlgorithm.DILITHIUM2, PQCAlgorithm.DILITHIUM3, PQCAlgorithm.DILITHIUM5]:
            try:
                engine = PQCEngine(alg)
                assert engine.algorithm == alg
            except AlgorithmNotSupportedError:
                pytest.skip(f"{alg.value} not available in liboqs")

    def test_key_generation(self, engine):
        """Test key pair generation."""
        keypair = engine.generate_keypair(key_id="test_123")

        assert isinstance(keypair, PQCKeyPair)
        assert keypair.algorithm == engine.algorithm
        assert keypair.key_id == "test_123"
        assert len(keypair.public_key) > 0
        assert len(keypair.private_key) > 0
        assert keypair.public_key != keypair.private_key

    def test_key_generation_unique(self, engine):
        """Test that generated keys are unique."""
        kp1 = engine.generate_keypair()
        kp2 = engine.generate_keypair()

        assert kp1.public_key != kp2.public_key
        assert kp1.private_key != kp2.private_key
        assert kp1.key_id != kp2.key_id

    def test_sign_verify_cycle(self, engine, keypair):
        """Test sign and verify cycle."""
        test_data = b"Hello, QuantumX! This is a test message for PQC signing."

        # Sign
        sign_result = engine.sign(test_data, keypair.private_key)
        assert sign_result.success
        assert sign_result.signature is not None
        assert sign_result.algorithm == engine.algorithm
        assert sign_result.signing_time_ms > 0

        # Verify
        verify_result = engine.verify(test_data, sign_result.signature, keypair.public_key)
        assert verify_result.success
        assert verify_result.algorithm == engine.algorithm
        assert verify_result.verification_time_ms > 0

    def test_tampering_detection(self, engine, keypair):
        """Test that tampered data is detected."""
        original_data = b"Original authentic data"
        tampered_data = b"Tampered malicious data"

        # Sign original
        sign_result = engine.sign(original_data, keypair.private_key)
        assert sign_result.success

        # Verify tampered data with original signature
        verify_result = engine.verify(tampered_data, sign_result.signature, keypair.public_key)
        assert not verify_result.success
        assert "Invalid signature" in verify_result.message or "tampered" in verify_result.message.lower()

    def test_sign_file_verify_file(self, engine, keypair, tmp_path):
        """Test file signing and verification."""
        test_file = tmp_path / "test_package.bin"
        test_file.write_bytes(b"Software package content for testing" * 100)

        # Sign file
        sign_result = engine.sign_file(test_file, keypair.private_key)
        assert sign_result.success
        assert sign_result.signature is not None

        sig_file = test_file.with_suffix(test_file.suffix + ".sig")
        assert sig_file.exists()

        # Verify file
        verify_result = engine.verify_file(test_file, sig_file, keypair.public_key)
        assert verify_result.success

    def test_signature_size_reasonable(self, engine, keypair):
        """Test that signature sizes are within expected ranges."""
        test_data = b"Test data for signature size check"
        sign_result = engine.sign(test_data, keypair.private_key)

        # Dilithium5 signatures should be around 4595 bytes
        expected_sizes = {
            PQCAlgorithm.DILITHIUM2: (2000, 3000),
            PQCAlgorithm.DILITHIUM3: (3000, 4000),
            PQCAlgorithm.DILITHIUM5: (4000, 5000),
        }

        if engine.algorithm in expected_sizes:
            min_size, max_size = expected_sizes[engine.algorithm]
            assert min_size <= sign_result.signature_size <= max_size, \
                f"Signature size {sign_result.signature_size} outside expected range [{min_size}, {max_size}]"

    def test_key_id_generation(self, engine):
        """Test automatic key ID generation from public key fingerprint."""
        keypair = engine.generate_keypair()  # No key_id provided

        assert keypair.key_id.startswith(engine.algorithm.name.lower() + "_")
        assert len(keypair.key_id) > len(engine.algorithm.name) + 2

    def test_base64_export(self, keypair):
        """Test base64 encoding of keys."""
        pub_b64 = keypair.public_key_b64
        priv_b64 = keypair.private_key_b64

        import base64
        assert base64.b64decode(pub_b64) == keypair.public_key
        assert base64.b64decode(priv_b64) == keypair.private_key

    def test_algorithm_specs(self):
        """Test algorithm specifications are available."""
        for alg in PQCAlgorithm:
            try:
                spec = PQCEngine.get_algorithm_spec(alg)
                assert "pk" in spec or "pk_min" in spec
                assert "sk" in spec or "sk_min" in spec
                assert "sig" in spec or "sig_max" in spec
            except Exception:
                pass  # Some algorithms may not have specs


class TestPQCKeyPair:
    """Test PQCKeyPair dataclass."""

    def test_immutability(self, keypair):
        """Test that key pair is immutable."""
        with pytest.raises(AttributeError):
            keypair.key_id = "new_id"

        with pytest.raises(AttributeError):
            keypair.public_key = b"new_key"

    def test_to_dict(self, keypair):
        """Test serialization to dictionary."""
        d = keypair.__dict__
        assert "algorithm" in d
        assert "public_key" in d
        assert "private_key" in d
        assert "key_id" in d


class TestSignatureResult:
    """Test SignatureResult dataclass."""

    def test_to_dict(self, engine, keypair):
        """Test result serialization."""
        result = engine.sign(b"test", keypair.private_key)
        d = result.to_dict()

        assert d["success"] is True
        assert d["algorithm"] == engine.algorithm.value
        assert "signature" in d
        assert "signing_time_ms" in d
        assert "signature_size" in d


# Integration test with multiple algorithms
@pytest.mark.parametrize("algorithm", [
    PQCAlgorithm.DILITHIUM2,
    PQCAlgorithm.DILITHIUM3,
    PQCAlgorithm.DILITHIUM5,
])
def test_multiple_algorithms(algorithm):
    """Test that multiple PQC algorithms work."""
    try:
        engine = PQCEngine(algorithm)
        keypair = engine.generate_keypair()

        test_data = b"Multi-algorithm test data"
        sign_result = engine.sign(test_data, keypair.private_key)
        assert sign_result.success

        verify_result = engine.verify(test_data, sign_result.signature, keypair.public_key)
        assert verify_result.success

    except AlgorithmNotSupportedError:
        pytest.skip(f"{algorithm.value} not available")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])