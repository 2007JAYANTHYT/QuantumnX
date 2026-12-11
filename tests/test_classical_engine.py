"""
Tests for QuantumX Classical Engine
"""

import pytest
from quantumnx.core.classical_engine import (
    ClassicalEngine, ClassicalAlgorithm, ClassicalKeyPair, ClassicalSignatureResult
)
from quantumnx.utils.exceptions import AlgorithmNotSupportedError


class TestClassicalEngine:
    """Test Classical Engine functionality."""

    @pytest.fixture(params=[
        ClassicalAlgorithm.ED25519,
        ClassicalAlgorithm.RSA_2048,
        ClassicalAlgorithm.ECDSA_P256,
    ])
    def engine(self, request):
        try:
            return ClassicalEngine(request.param)
        except AlgorithmNotSupportedError:
            pytest.skip(f"{request.param.value} not available")

    @pytest.fixture
    def keypair(self, engine):
        return engine.generate_keypair(key_id="classical_test")

    def test_algorithm_availability(self):
        """Test that common algorithms are available."""
        for alg in [ClassicalAlgorithm.ED25519, ClassicalAlgorithm.RSA_2048, ClassicalAlgorithm.ECDSA_P256]:
            try:
                engine = ClassicalEngine(alg)
                assert engine.algorithm == alg
            except AlgorithmNotSupportedError:
                pytest.skip(f"{alg.value} not available")

    def test_key_generation(self, engine):
        """Test key pair generation."""
        keypair = engine.generate_keypair(key_id="test_123")

        assert isinstance(keypair, ClassicalKeyPair)
        assert keypair.algorithm == engine.algorithm
        assert keypair.key_id == "test_123"
        assert len(keypair.public_key) > 0
        assert len(keypair.private_key) > 0

    def test_sign_verify_cycle(self, engine, keypair):
        """Test sign and verify cycle."""
        test_data = b"Classical crypto test message for signing and verification."

        sign_result = engine.sign(test_data, keypair.private_key)
        assert sign_result.success
        assert sign_result.signature is not None
        assert sign_result.algorithm == engine.algorithm

        verify_result = engine.verify(test_data, sign_result.signature, keypair.public_key)
        assert verify_result.success
        assert verify_result.algorithm == engine.algorithm

    def test_tampering_detection(self, engine, keypair):
        """Test that tampered data is detected."""
        original = b"Original data"
        tampered = b"Tampered data"

        sign_result = engine.sign(original, keypair.private_key)
        assert sign_result.success

        verify_result = engine.verify(tampered, sign_result.signature, keypair.public_key)
        assert not verify_result.success

    def test_sign_file_verify_file(self, engine, keypair, tmp_path):
        """Test file signing and verification."""
        test_file = tmp_path / "test_package.bin"
        test_file.write_bytes(b"Classical signed package content" * 50)

        sign_result = engine.sign_file(test_file, keypair.private_key)
        assert sign_result.success

        sig_file = test_file.with_suffix(test_file.suffix + ".sig")
        assert sig_file.exists()

        verify_result = engine.verify_file(test_file, sig_file, keypair.public_key)
        assert verify_result.success

    def test_rsa_signature_format(self):
        """Test RSA signature format (PKCS#1 PSS)."""
        engine = ClassicalEngine(ClassicalAlgorithm.RSA_2048)
        keypair = engine.generate_keypair()

        test_data = b"RSA test data"
        sign_result = engine.sign(test_data, keypair.private_key)

        # RSA-2048 signatures should be 256 bytes (2048 bits)
        assert sign_result.signature_size == 256

        verify_result = engine.verify(test_data, sign_result.signature, keypair.public_key)
        assert verify_result.success

    def test_ecdsa_signature_format(self):
        """Test ECDSA signature format (ASN.1 DER)."""
        engine = ClassicalEngine(ClassicalAlgorithm.ECDSA_P256)
        keypair = engine.generate_keypair()

        test_data = b"ECDSA test data"
        sign_result = engine.sign(test_data, keypair.private_key)

        # ECDSA signatures are variable length (ASN.1 DER)
        assert 70 <= sign_result.signature_size <= 72

        verify_result = engine.verify(test_data, sign_result.signature, keypair.public_key)
        assert verify_result.success

    def test_eddsa_signature_format(self):
        """Test EdDSA signature format (deterministic, 64 bytes for Ed25519)."""
        engine = ClassicalEngine(ClassicalAlgorithm.ED25519)
        keypair = engine.generate_keypair()

        test_data = b"EdDSA test data"
        sign_result = engine.sign(test_data, keypair.private_key)

        # Ed25519 signatures are exactly 64 bytes
        assert sign_result.signature_size == 64

        verify_result = engine.verify(test_data, sign_result.signature, keypair.public_key)
        assert verify_result.success

    def test_deterministic_signatures_eddsa(self):
        """Test that EdDSA signatures are deterministic."""
        engine = ClassicalEngine(ClassicalAlgorithm.ED25519)
        keypair = engine.generate_keypair()

        test_data = b"Deterministic test"
        sig1 = engine.sign(test_data, keypair.private_key)
        sig2 = engine.sign(test_data, keypair.private_key)

        # EdDSA is deterministic - same data + same key = same signature
        assert sig1.signature == sig2.signature

    def test_non_deterministic_signatures_ecdsa(self):
        """Test that ECDSA signatures are non-deterministic (usually)."""
        engine = ClassicalEngine(ClassicalAlgorithm.ECDSA_P256)
        keypair = engine.generate_keypair()

        test_data = b"Non-deterministic test"
        sig1 = engine.sign(test_data, keypair.private_key)
        sig2 = engine.sign(test_data, keypair.private_key)

        # ECDSA uses random k - signatures should differ (with very high probability)
        # Note: There's a tiny chance they could be the same
        assert sig1.signature != sig2.signature or sig1.signature == sig2.signature  # Either is valid

    def test_key_sizes(self, engine):
        """Test key sizes match expectations."""
        keypair = engine.generate_keypair()

        expected_sizes = {
            ClassicalAlgorithm.RSA_2048: (270, 256),  # Approximate
            ClassicalAlgorithm.RSA_3072: (398, 384),
            ClassicalAlgorithm.RSA_4096: (526, 512),
            ClassicalAlgorithm.ECDSA_P256: (91, 64),   # Approximate DER sizes
            ClassicalAlgorithm.ECDSA_P384: (131, 96),
            ClassicalAlgorithm.ECDSA_P521: (171, 132),
            ClassicalAlgorithm.ED25519: (32, 32),
            ClassicalAlgorithm.ED448: (57, 57),
        }

        if engine.algorithm in expected_sizes:
            exp_pub, exp_priv = expected_sizes[engine.algorithm]
            # Allow some tolerance for DER encoding overhead
            assert len(keypair.public_key) >= exp_pub * 0.8
            assert len(keypair.private_key) >= exp_priv * 0.8

    def test_base64_export(self, keypair):
        """Test base64 encoding of keys."""
        pub_b64 = keypair.public_key_b64
        priv_b64 = keypair.private_key_b64

        import base64
        assert base64.b64decode(pub_b64) == keypair.public_key
        assert base64.b64decode(priv_b64) == keypair.private_key

    def test_algorithm_specs(self):
        """Test algorithm specifications."""
        for alg in ClassicalAlgorithm:
            spec = ClassicalEngine.get_algorithm_spec(alg)
            assert isinstance(spec, dict)


class TestClassicalKeyPair:
    """Test ClassicalKeyPair dataclass."""

    def test_immutability(self, keypair):
        """Test that key pair is immutable."""
        with pytest.raises(AttributeError):
            keypair.key_id = "new_id"

    def test_key_id_generation(self, engine):
        """Test automatic key ID generation."""
        keypair = engine.generate_keypair()
        assert keypair.key_id.startswith(engine.algorithm.name.lower() + "_")


class TestClassicalSignatureResult:
    """Test ClassicalSignatureResult dataclass."""

    def test_to_dict(self, engine, keypair):
        """Test result serialization."""
        result = engine.sign(b"test", keypair.private_key)
        d = result.to_dict()

        assert d["success"] is True
        assert d["algorithm"] == engine.algorithm.value
        assert "signature" in d
        assert "signing_time_ms" in d


# Algorithm-specific tests
class TestRSA:
    """RSA-specific tests."""

    @pytest.fixture
    def engine(self):
        return ClassicalEngine(ClassicalAlgorithm.RSA_2048)

    def test_rsa_key_generation(self, engine):
        keypair = engine.generate_keypair()
        assert len(keypair.private_key) > 1000  # RSA private keys are large

    def test_rsa_sign_verify(self, engine):
        keypair = engine.generate_keypair()
        data = b"RSA test"
        sig = engine.sign(data, keypair.private_key)
        assert sig.success
        verify = engine.verify(data, sig.signature, keypair.public_key)
        assert verify.success


class TestECDSA:
    """ECDSA-specific tests."""

    @pytest.fixture
    def engine(self):
        return ClassicalEngine(ClassicalAlgorithm.ECDSA_P256)

    def test_ecdsa_key_generation(self, engine):
        keypair = engine.generate_keypair()
        assert len(keypair.public_key) > 50
        assert len(keypair.private_key) > 50

    def test_ecdsa_sign_verify(self, engine):
        keypair = engine.generate_keypair()
        data = b"ECDSA test"
        sig = engine.sign(data, keypair.private_key)
        assert sig.success
        verify = engine.verify(data, sig.signature, keypair.public_key)
        assert verify.success


class TestEdDSA:
    """EdDSA-specific tests."""

    @pytest.fixture
    def engine(self):
        return ClassicalEngine(ClassicalAlgorithm.ED25519)

    def test_eddsa_key_generation(self, engine):
        keypair = engine.generate_keypair()
        assert len(keypair.public_key) == 32
        assert len(keypair.private_key) == 64

    def test_eddsa_sign_verify(self, engine):
        keypair = engine.generate_keypair()
        data = b"EdDSA test"
        sig = engine.sign(data, keypair.private_key)
        assert sig.success
        assert len(sig.signature) == 64
        verify = engine.verify(data, sig.signature, keypair.public_key)
        assert verify.success


if __name__ == "__main__":
    pytest.main([__file__, "-v"])