"""
Post-Quantum Cryptography Engine for QuantumX

Implements NIST-standardized PQC digital signature algorithms:
- CRYSTALS-Dilithium (FIPS 204) - Primary standard
- FALCON (FIPS 205) - Alternative standard
- SPHINCS+ (FIPS 206) - Hash-based backup standard

All algorithms provide quantum-resistant digital signatures.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal, Optional

try:
    import oqs
    # Check if this is the correct liboqs-python module
    HAS_OQS = hasattr(oqs, 'get_enabled_sig_mechanisms') and hasattr(oqs, 'Signature')
except ImportError:
    oqs = None
    HAS_OQS = False

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import utils

from quantumnx.utils.exceptions import (
    PQCError,
    KeyGenerationError,
    SigningError,
    VerificationError,
    AlgorithmNotSupportedError,
)


class _MockOQS:
    """Mock OQS module for when liboqs is not available."""
    
    @staticmethod
    def get_enabled_sig_mechanisms() -> list:
        return []
    
    class Signature:
        def __init__(self, algorithm: str):
            raise RuntimeError(
                f"liboqs not available. Cannot use PQC algorithm '{algorithm}'. "
                "Please install liboqs (https://github.com/open-quantum-safe/liboqs) "
                "and liboqs-python to use Post-Quantum Cryptography algorithms. "
                "Classical algorithms (RSA, ECDSA, EdDSA) are available as alternatives."
            )


# Use mock if oqs not available or wrong module
if not HAS_OQS:
    oqs = _MockOQS()


class PQCAlgorithm(str, Enum):
    """NIST-standardized PQC Digital Signature Algorithms."""

    # CRYSTALS-Dilithium variants (FIPS 204) - PRIMARY STANDARD
    DILITHIUM2 = "Dilithium2"      # NIST Level 2 (≈AES-128 security)
    DILITHIUM3 = "Dilithium3"      # NIST Level 3 (≈AES-192 security)
    DILITHIUM5 = "Dilithium5"      # NIST Level 5 (≈AES-256 security) - RECOMMENDED

    # FALCON variants (FIPS 205) - ALTERNATIVE STANDARD
    FALCON512 = "Falcon512"        # NIST Level 1 (≈AES-128 security)
    FALCON1024 = "Falcon1024"      # NIST Level 5 (≈AES-256 security)

    # SPHINCS+ variants (FIPS 206) - HASH-BASED BACKUP
    SPHINCS_SHA2_128F = "SPHINCS+-SHA2-128f-simple"   # Fast, larger sigs
    SPHINCS_SHA2_128S = "SPHINCS+-SHA2-128s-simple"   # Small, slower sigs
    SPHINCS_SHA2_192F = "SPHINCS+-SHA2-192f-simple"
    SPHINCS_SHA2_192S = "SPHINCS+-SHA2-192s-simple"
    SPHINCS_SHA2_256F = "SPHINCS+-SHA2-256f-simple"
    SPHINCS_SHA2_256S = "SPHINCS+-SHA2-256s-simple"
    SPHINCS_SHAKE_128F = "SPHINCS+-SHAKE-128f-simple"
    SPHINCS_SHAKE_128S = "SPHINCS+-SHAKE-128s-simple"
    SPHINCS_SHAKE_192F = "SPHINCS+-SHAKE-192f-simple"
    SPHINCS_SHAKE_192S = "SPHINCS+-SHAKE-192s-simple"
    SPHINCS_SHAKE_256F = "SPHINCS+-SHAKE-256f-simple"
    SPHINCS_SHAKE_256S = "SPHINCS+-SHAKE-256s-simple"

    @property
    def is_dilithium(self) -> bool:
        return self.name.startswith("DILITHIUM")

    @property
    def is_falcon(self) -> bool:
        return self.name.startswith("FALCON")

    @property
    def is_sphincs(self) -> bool:
        return self.name.startswith("SPHINCS")

    @property
    def nist_level(self) -> int:
        """Return NIST security level (1-5)."""
        if self == PQCAlgorithm.DILITHIUM2:
            return 2
        elif self == PQCAlgorithm.DILITHIUM3:
            return 3
        elif self == PQCAlgorithm.DILITHIUM5:
            return 5
        elif self == PQCAlgorithm.FALCON512:
            return 1
        elif self == PQCAlgorithm.FALCON1024:
            return 5
        elif "128" in self.value:
            return 1
        elif "192" in self.value:
            return 3
        elif "256" in self.value:
            return 5
        return 1

    @property
    def recommended(self) -> bool:
        """Return True for recommended algorithms."""
        return self in (
            PQCAlgorithm.DILITHIUM5,   # Primary recommendation
            PQCAlgorithm.DILITHIUM3,   # Balanced
            PQCAlgorithm.FALCON1024,   # Compact signatures
        )


@dataclass(frozen=True, slots=True)
class PQCKeyPair:
    """Immutable PQC key pair container."""

    algorithm: PQCAlgorithm
    public_key: bytes
    private_key: bytes
    key_id: str = field(default="")
    created_at: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.key_id:
            # Generate key ID from public key fingerprint
            fp = hashlib.sha256(self.public_key).hexdigest()[:16]
            object.__setattr__(self, "key_id", f"{self.algorithm.name.lower()}_{fp}")

    @property
    def public_key_b64(self) -> str:
        """Public key as base64 string."""
        import base64
        return base64.b64encode(self.public_key).decode()

    @property
    def private_key_b64(self) -> str:
        """Private key as base64 string."""
        import base64
        return base64.b64encode(self.private_key).decode()

    def export_public_pem(self) -> bytes:
        """Export public key in PEM format."""
        return self.public_key  # OQS keys are raw bytes, PEM not standard for PQC

    def export_private_pem(self) -> bytes:
        """Export private key in PEM format."""
        return self.private_key


@dataclass(frozen=True, slots=True)
class SignatureResult:
    """Result of a signing or verification operation."""

    success: bool
    algorithm: PQCAlgorithm
    message: str
    signature: bytes | None = None
    verification_time_ms: float = 0.0
    signing_time_ms: float = 0.0
    signature_size: int = 0
    public_key_size: int = 0
    private_key_size: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def signature_b64(self) -> str | None:
        """Signature as base64 string."""
        if self.signature is None:
            return None
        import base64
        return base64.b64encode(self.signature).decode()

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "success": self.success,
            "algorithm": self.algorithm.value,
            "message": self.message,
            "signature": self.signature_b64,
            "verification_time_ms": self.verification_time_ms,
            "signing_time_ms": self.signing_time_ms,
            "signature_size": self.signature_size,
            "public_key_size": self.public_key_size,
            "private_key_size": self.private_key_size,
            "metadata": self.metadata,
        }


class PQCEngine:
    """
    Post-Quantum Cryptography Engine for digital signatures.

    Provides a unified interface for all NIST-standardized PQC signature algorithms.
    Uses liboqs via the oqs Python bindings for high-performance, audited implementations.
    """

    # Algorithm specifications with expected key/signature sizes
    ALGORITHM_SPECS = {
        PQCAlgorithm.DILITHIUM2: {"pk": 1312, "sk": 2528, "sig": 2420, "level": 2},
        PQCAlgorithm.DILITHIUM3: {"pk": 1952, "sk": 4000, "sig": 3293, "level": 3},
        PQCAlgorithm.DILITHIUM5: {"pk": 2592, "sk": 4864, "sig": 4595, "level": 5},
        PQCAlgorithm.FALCON512: {"pk": 897, "sk": 1281, "sig": 666, "level": 1},
        PQCAlgorithm.FALCON1024: {"pk": 1793, "sk": 2305, "sig": 1280, "level": 5},
        PQCAlgorithm.SPHINCS_SHA2_128F: {"pk": 32, "sk": 64, "sig": 17088, "level": 1},
        PQCAlgorithm.SPHINCS_SHA2_128S: {"pk": 32, "sk": 64, "sig": 7856, "level": 1},
        PQCAlgorithm.SPHINCS_SHA2_192F: {"pk": 48, "sk": 96, "sig": 35664, "level": 3},
        PQCAlgorithm.SPHINCS_SHA2_192S: {"pk": 48, "sk": 96, "sig": 16224, "level": 3},
        PQCAlgorithm.SPHINCS_SHA2_256F: {"pk": 64, "sk": 128, "sig": 49856, "level": 5},
        PQCAlgorithm.SPHINCS_SHA2_256S: {"pk": 64, "sk": 128, "sig": 29792, "level": 5},
        PQCAlgorithm.SPHINCS_SHAKE_128F: {"pk": 32, "sk": 64, "sig": 16832, "level": 1},
        PQCAlgorithm.SPHINCS_SHAKE_128S: {"pk": 32, "sk": 64, "sig": 7744, "level": 1},
        PQCAlgorithm.SPHINCS_SHAKE_192F: {"pk": 48, "sk": 96, "sig": 35040, "level": 3},
        PQCAlgorithm.SPHINCS_SHAKE_192S: {"pk": 48, "sk": 96, "sig": 15888, "level": 3},
        PQCAlgorithm.SPHINCS_SHAKE_256F: {"pk": 64, "sk": 128, "sig": 49120, "level": 5},
        PQCAlgorithm.SPHINCS_SHAKE_256S: {"pk": 64, "sk": 128, "sig": 29184, "level": 5},
    }

    def __init__(self, algorithm: PQCAlgorithm = PQCAlgorithm.DILITHIUM5):
        """
        Initialize PQC engine with specified algorithm.

        Args:
            algorithm: PQC algorithm to use (default: Dilithium5 - NIST Level 5)

        Raises:
            AlgorithmNotSupportedError: If algorithm is not available in liboqs
        """
        self.algorithm = algorithm
        self._signer: oqs.Signature | None = None
        self._verify_algorithm_availability()

    def _verify_algorithm_availability(self) -> None:
        """Verify the algorithm is available in liboqs."""
        available = oqs.get_enabled_sig_mechanisms()
        if self.algorithm.value not in available:
            raise AlgorithmNotSupportedError(
                f"Algorithm {self.algorithm.value} not available in liboqs. "
                f"Available: {available}"
            )

    def _get_signer(self) -> oqs.Signature:
        """Get or create the OQS signer instance."""
        if self._signer is None:
            self._signer = oqs.Signature(self.algorithm.value)
        return self._signer

    def generate_keypair(self, key_id: str = "", metadata: dict | None = None) -> PQCKeyPair:
        """
        Generate a new PQC key pair.

        Args:
            key_id: Optional custom key identifier
            metadata: Optional metadata to attach to key pair

        Returns:
            PQCKeyPair containing public and private keys

        Raises:
            KeyGenerationError: If key generation fails
        """
        try:
            signer = self._get_signer()
            public_key = signer.generate_keypair()
            private_key = signer.export_secret_key()

            return PQCKeyPair(
                algorithm=self.algorithm,
                public_key=public_key,
                private_key=private_key,
                key_id=key_id,
                metadata=metadata or {},
            )
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate {self.algorithm.value} keypair: {e}") from e

    def sign(self, data: bytes, private_key: bytes) -> SignatureResult:
        """
        Sign data using the private key.

        Args:
            data: Data to sign (file contents, hash, etc.)
            private_key: Private key bytes

        Returns:
            SignatureResult with signature and timing info

        Raises:
            SigningError: If signing fails
        """
        try:
            signer = self._get_signer()
            signer.import_secret_key(private_key)

            start = time.perf_counter()
            signature = signer.sign(data)
            signing_time_ms = (time.perf_counter() - start) * 1000

            return SignatureResult(
                success=True,
                algorithm=self.algorithm,
                message="Signature created successfully",
                signature=signature,
                signing_time_ms=signing_time_ms,
                signature_size=len(signature),
                public_key_size=len(signer.export_public_key()) if hasattr(signer, 'export_public_key') else 0,
                private_key_size=len(private_key),
                metadata={"data_size": len(data)},
            )
        except Exception as e:
            raise SigningError(f"Failed to sign data with {self.algorithm.value}: {e}") from e

    def verify(self, data: bytes, signature: bytes, public_key: bytes) -> SignatureResult:
        """
        Verify a signature against data using the public key.

        Args:
            data: Original data that was signed
            signature: Signature to verify
            public_key: Public key bytes

        Returns:
            SignatureResult with verification result and timing

        Raises:
            VerificationError: If verification fails due to error (not invalid signature)
        """
        try:
            signer = self._get_signer()

            start = time.perf_counter()
            is_valid = signer.verify(data, signature, public_key)
            verification_time_ms = (time.perf_counter() - start) * 1000

            return SignatureResult(
                success=is_valid,
                algorithm=self.algorithm,
                message="Signature verified successfully" if is_valid else "Invalid signature - data may be tampered",
                signature=signature,
                verification_time_ms=verification_time_ms,
                signature_size=len(signature),
                public_key_size=len(public_key),
                metadata={"data_size": len(data)},
            )
        except Exception as e:
            raise VerificationError(f"Failed to verify signature with {self.algorithm.value}: {e}") from e

    def sign_file(self, file_path: Path | str, private_key: bytes, output_path: Path | str | None = None) -> SignatureResult:
        """
        Sign a file and optionally save signature to disk.

        Args:
            file_path: Path to file to sign
            private_key: Private key bytes
            output_path: Optional path to save signature (default: file_path + .sig)

        Returns:
            SignatureResult with signature
        """
        file_path = Path(file_path)
        data = file_path.read_bytes()

        result = self.sign(data, private_key)

        if output_path is None:
            output_path = file_path.with_suffix(file_path.suffix + ".sig")
        else:
            output_path = Path(output_path)

        if result.signature:
            output_path.write_bytes(result.signature)

        result.metadata["file_path"] = str(file_path)
        result.metadata["signature_path"] = str(output_path)

        return result

    def verify_file(self, file_path: Path | str, signature_path: Path | str, public_key: bytes) -> SignatureResult:
        """
        Verify a file against its signature.

        Args:
            file_path: Path to file to verify
            signature_path: Path to signature file
            public_key: Public key bytes

        Returns:
            SignatureResult with verification result
        """
        file_path = Path(file_path)
        signature_path = Path(signature_path)

        data = file_path.read_bytes()
        signature = signature_path.read_bytes()

        result = self.verify(data, signature, public_key)
        result.metadata["file_path"] = str(file_path)
        result.metadata["signature_path"] = str(signature_path)

        return result

    @classmethod
    def get_supported_algorithms(cls) -> list[PQCAlgorithm]:
        """Get list of all supported PQC algorithms."""
        available = oqs.get_enabled_sig_mechanisms()
        return [alg for alg in PQCAlgorithm if alg.value in available]

    @classmethod
    def get_algorithm_spec(cls, algorithm: PQCAlgorithm) -> dict[str, int]:
        """Get expected key/signature sizes for an algorithm."""
        return cls.ALGORITHM_SPECS.get(algorithm, {})

    def __enter__(self) -> PQCEngine:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self._signer:
            self._signer = None