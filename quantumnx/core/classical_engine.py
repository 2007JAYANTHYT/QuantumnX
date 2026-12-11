"""
Classical Cryptography Engine for QuantumX

Provides classical digital signature algorithms (RSA, ECDSA, EdDSA) for
comparison with PQC algorithms. Used for benchmarking and migration analysis.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    rsa, ec, ed25519, ed448, padding, utils
)
from cryptography.exceptions import InvalidSignature

from quantumnx.utils.exceptions import (
    ClassicalCryptoError,
    KeyGenerationError,
    SigningError,
    VerificationError,
    AlgorithmNotSupportedError,
)


class ClassicalAlgorithm(str, Enum):
    """Classical digital signature algorithms."""

    # RSA variants
    RSA_2048 = "RSA-2048"
    RSA_3072 = "RSA-3072"
    RSA_4096 = "RSA-4096"

    # ECDSA variants (NIST curves)
    ECDSA_P256 = "ECDSA-P256"      # secp256r1 ≈ AES-128
    ECDSA_P384 = "ECDSA-P384"      # secp384r1 ≈ AES-192
    ECDSA_P521 = "ECDSA-P521"      # secp521r1 ≈ AES-256

    # EdDSA variants (modern, faster, deterministic)
    ED25519 = "Ed25519"            # ≈ AES-128, 64-byte sigs
    ED448 = "Ed448"                # ≈ AES-224, 114-byte sigs

    @property
    def nist_level(self) -> int:
        """Approximate NIST security level."""
        levels = {
            ClassicalAlgorithm.RSA_2048: 1,
            ClassicalAlgorithm.RSA_3072: 2,
            ClassicalAlgorithm.RSA_4096: 3,
            ClassicalAlgorithm.ECDSA_P256: 1,
            ClassicalAlgorithm.ECDSA_P384: 2,
            ClassicalAlgorithm.ECDSA_P521: 3,
            ClassicalAlgorithm.ED25519: 1,
            ClassicalAlgorithm.ED448: 2,
        }
        return levels.get(self, 1)

    @property
    def is_rsa(self) -> bool:
        return self.name.startswith("RSA")

    @property
    def is_ecdsa(self) -> bool:
        return self.name.startswith("ECDSA")

    @property
    def is_eddsa(self) -> bool:
        return self.name.startswith("ED")


@dataclass(frozen=True, slots=True)
class ClassicalKeyPair:
    """Immutable classical key pair container."""

    algorithm: ClassicalAlgorithm
    public_key: bytes
    private_key: bytes
    key_id: str = field(default="")
    created_at: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.key_id:
            fp = hashlib.sha256(self.public_key).hexdigest()[:16]
            object.__setattr__(self, "key_id", f"{self.algorithm.name.lower()}_{fp}")

    @property
    def public_key_b64(self) -> str:
        import base64
        return base64.b64encode(self.public_key).decode()

    @property
    def private_key_b64(self) -> str:
        import base64
        return base64.b64encode(self.private_key).decode()

    def export_public_pem(self) -> bytes:
        return self.public_key

    def export_private_pem(self) -> bytes:
        return self.private_key


@dataclass(frozen=True, slots=True)
class ClassicalSignatureResult:
    """Result of classical signing or verification."""

    success: bool
    algorithm: ClassicalAlgorithm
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
        if self.signature is None:
            return None
        import base64
        return base64.b64encode(self.signature).decode()

    def to_dict(self) -> dict[str, Any]:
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


class ClassicalEngine:
    """
    Classical Cryptography Engine for digital signatures.

    Supports RSA, ECDSA, and EdDSA for comparison with PQC algorithms.
    """

    # Algorithm specifications
    ALGORITHM_SPECS = {
        ClassicalAlgorithm.RSA_2048: {"pk_min": 270, "sk_min": 1200, "sig": 256, "level": 1},
        ClassicalAlgorithm.RSA_3072: {"pk_min": 398, "sk_min": 1700, "sig": 384, "level": 2},
        ClassicalAlgorithm.RSA_4096: {"pk_min": 526, "sk_min": 2300, "sig": 512, "level": 3},
        ClassicalAlgorithm.ECDSA_P256: {"pk": 91, "sk": 68, "sig_max": 72, "level": 1},
        ClassicalAlgorithm.ECDSA_P384: {"pk": 131, "sk": 96, "sig_max": 104, "level": 2},
        ClassicalAlgorithm.ECDSA_P521: {"pk": 171, "sk": 132, "sig_max": 140, "level": 3},
        ClassicalAlgorithm.ED25519: {"pk": 32, "sk": 64, "sig": 64, "level": 1},
        ClassicalAlgorithm.ED448: {"pk": 57, "sk": 114, "sig": 114, "level": 2},
    }

    def __init__(self, algorithm: ClassicalAlgorithm = ClassicalAlgorithm.ED25519):
        """
        Initialize classical engine with specified algorithm.

        Args:
            algorithm: Classical algorithm to use (default: Ed25519)
        """
        self.algorithm = algorithm

    def _get_hash_algorithm(self) -> hashes.HashAlgorithm:
        """Get appropriate hash algorithm for the signature scheme."""
        if self.algorithm in (ClassicalAlgorithm.ED25519, ClassicalAlgorithm.ED448):
            return hashes.SHA512()  # EdDSA uses SHA-512 internally
        return hashes.SHA256()

    def _get_private_key(self, private_key: bytes):
        """Load private key from bytes."""
        if self.algorithm.is_rsa:
            return serialization.load_pem_private_key(private_key, password=None)
        elif self.algorithm.is_ecdsa:
            return serialization.load_pem_private_key(private_key, password=None)
        elif self.algorithm.is_eddsa:
            if self.algorithm == ClassicalAlgorithm.ED25519:
                return ed25519.Ed25519PrivateKey.from_private_bytes(private_key)
            else:
                return ed448.Ed448PrivateKey.from_private_bytes(private_key)
        raise AlgorithmNotSupportedError(f"Unknown algorithm: {self.algorithm}")

    def _get_public_key(self, public_key: bytes):
        """Load public key from bytes."""
        if self.algorithm.is_rsa:
            return serialization.load_pem_public_key(public_key)
        elif self.algorithm.is_ecdsa:
            return serialization.load_pem_public_key(public_key)
        elif self.algorithm.is_eddsa:
            if self.algorithm == ClassicalAlgorithm.ED25519:
                return ed25519.Ed25519PublicKey.from_public_bytes(public_key)
            else:
                return ed448.Ed448PublicKey.from_public_bytes(public_key)
        raise AlgorithmNotSupportedError(f"Unknown algorithm: {self.algorithm}")

    def generate_keypair(self, key_id: str = "", metadata: dict | None = None) -> ClassicalKeyPair:
        """Generate a new classical key pair."""
        try:
            if self.algorithm == ClassicalAlgorithm.RSA_2048:
                private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            elif self.algorithm == ClassicalAlgorithm.RSA_3072:
                private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            elif self.algorithm == ClassicalAlgorithm.RSA_4096:
                private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
            elif self.algorithm == ClassicalAlgorithm.ECDSA_P256:
                private_key = ec.generate_private_key(ec.SECP256R1())
            elif self.algorithm == ClassicalAlgorithm.ECDSA_P384:
                private_key = ec.generate_private_key(ec.SECP384R1())
            elif self.algorithm == ClassicalAlgorithm.ECDSA_P521:
                private_key = ec.generate_private_key(ec.SECP521R1())
            elif self.algorithm == ClassicalAlgorithm.ED25519:
                private_key = ed25519.Ed25519PrivateKey.generate()
            elif self.algorithm == ClassicalAlgorithm.ED448:
                private_key = ed448.Ed448PrivateKey.generate()
            else:
                raise AlgorithmNotSupportedError(f"Algorithm {self.algorithm} not supported")

            # Serialize keys
            if self.algorithm.is_rsa or self.algorithm.is_ecdsa:
                private_pem = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
                public_pem = private_key.public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            else:  # EdDSA
                private_pem = private_key.private_bytes_raw()
                public_pem = private_key.public_key().public_bytes_raw()

            return ClassicalKeyPair(
                algorithm=self.algorithm,
                public_key=public_pem,
                private_key=private_pem,
                key_id=key_id,
                metadata=metadata or {},
            )
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate {self.algorithm.value} keypair: {e}") from e

    def sign(self, data: bytes, private_key: bytes) -> ClassicalSignatureResult:
        """Sign data using the private key."""
        try:
            priv_key = self._get_private_key(private_key)

            start = time.perf_counter()

            if self.algorithm.is_rsa:
                signature = priv_key.sign(
                    data,
                    padding.PSS(
                        mgf=padding.MGF1(self._get_hash_algorithm()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    self._get_hash_algorithm()
                )
            elif self.algorithm.is_ecdsa:
                signature = priv_key.sign(
                    data,
                    ec.ECDSA(self._get_hash_algorithm())
                )
            else:  # EdDSA
                signature = priv_key.sign(data)

            signing_time_ms = (time.perf_counter() - start) * 1000

            return ClassicalSignatureResult(
                success=True,
                algorithm=self.algorithm,
                message="Signature created successfully",
                signature=signature,
                signing_time_ms=signing_time_ms,
                signature_size=len(signature),
                public_key_size=len(priv_key.public_key().public_bytes_raw() if self.algorithm.is_eddsa
                                   else priv_key.public_key().public_bytes(
                                       encoding=serialization.Encoding.PEM,
                                       format=serialization.PublicFormat.SubjectPublicKeyInfo
                                   )),
                private_key_size=len(private_key),
                metadata={"data_size": len(data), "hash_algorithm": self._get_hash_algorithm().name},
            )
        except Exception as e:
            raise SigningError(f"Failed to sign with {self.algorithm.value}: {e}") from e

    def verify(self, data: bytes, signature: bytes, public_key: bytes) -> ClassicalSignatureResult:
        """Verify a signature against data using the public key."""
        try:
            pub_key = self._get_public_key(public_key)

            start = time.perf_counter()

            if self.algorithm.is_rsa:
                pub_key.verify(
                    signature,
                    data,
                    padding.PSS(
                        mgf=padding.MGF1(self._get_hash_algorithm()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    self._get_hash_algorithm()
                )
                is_valid = True
            elif self.algorithm.is_ecdsa:
                pub_key.verify(signature, data, ec.ECDSA(self._get_hash_algorithm()))
                is_valid = True
            else:  # EdDSA
                pub_key.verify(signature, data)
                is_valid = True

            verification_time_ms = (time.perf_counter() - start) * 1000

            return ClassicalSignatureResult(
                success=is_valid,
                algorithm=self.algorithm,
                message="Signature verified successfully" if is_valid else "Invalid signature",
                signature=signature,
                verification_time_ms=verification_time_ms,
                signature_size=len(signature),
                public_key_size=len(public_key),
                metadata={"data_size": len(data)},
            )
        except InvalidSignature:
            return ClassicalSignatureResult(
                success=False,
                algorithm=self.algorithm,
                message="Invalid signature - data may be tampered",
                signature=signature,
                verification_time_ms=0.0,
                signature_size=len(signature),
                public_key_size=len(public_key),
                metadata={"data_size": len(data)},
            )
        except Exception as e:
            raise VerificationError(f"Failed to verify with {self.algorithm.value}: {e}") from e

    def sign_file(self, file_path: Path | str, private_key: bytes, output_path: Path | str | None = None) -> ClassicalSignatureResult:
        """Sign a file and optionally save signature to disk."""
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

    def verify_file(self, file_path: Path | str, signature_path: Path | str, public_key: bytes) -> ClassicalSignatureResult:
        """Verify a file against its signature."""
        file_path = Path(file_path)
        signature_path = Path(signature_path)

        data = file_path.read_bytes()
        signature = signature_path.read_bytes()

        result = self.verify(data, signature, public_key)
        result.metadata["file_path"] = str(file_path)
        result.metadata["signature_path"] = str(signature_path)
        return result

    @classmethod
    def get_algorithm_spec(cls, algorithm: ClassicalAlgorithm) -> dict[str, int]:
        return cls.ALGORITHM_SPECS.get(algorithm, {})

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        pass