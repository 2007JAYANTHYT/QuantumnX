"""
Verification Engine for QuantumX

Provides high-level verification workflow including tampering detection,
status reporting, and batch verification capabilities.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair, SignatureResult
from quantumnx.core.classical_engine import ClassicalEngine, ClassicalAlgorithm, ClassicalKeyPair, ClassicalSignatureResult
from quantumnx.utils.exceptions import VerificationError, TamperingDetectedError, AlgorithmNotSupportedError


class VerificationStatus(str, Enum):
    """Verification status codes."""

    AUTHENTIC = "AUTHENTIC"           # File is authentic, signature valid
    MODIFIED = "MODIFIED"             # File was modified after signing
    INVALID_SIGNATURE = "INVALID"     # Signature is invalid/corrupted
    KEY_MISMATCH = "KEY_MISMATCH"     # Public key doesn't match signature
    ALGORITHM_MISMATCH = "ALGO_MISMATCH"  # Algorithm doesn't match
    MISSING_SIGNATURE = "NO_SIGNATURE"    # No signature file found
    MISSING_PUBLIC_KEY = "NO_PUBKEY"      # Public key not provided
    ERROR = "ERROR"                   # Verification error occurred

    @property
    def is_valid(self) -> bool:
        return self == VerificationStatus.AUTHENTIC

    @property
    def is_tampered(self) -> bool:
        return self == VerificationStatus.MODIFIED

    @property
    def severity(self) -> str:
        severities = {
            VerificationStatus.AUTHENTIC: "SUCCESS",
            VerificationStatus.MODIFIED: "CRITICAL",
            VerificationStatus.INVALID_SIGNATURE: "HIGH",
            VerificationStatus.KEY_MISMATCH: "HIGH",
            VerificationStatus.ALGORITHM_MISMATCH: "MEDIUM",
            VerificationStatus.MISSING_SIGNATURE: "MEDIUM",
            VerificationStatus.MISSING_PUBLIC_KEY: "MEDIUM",
            VerificationStatus.ERROR: "HIGH",
        }
        return severities.get(self, "UNKNOWN")


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Complete verification result with status and details."""

    status: VerificationStatus
    algorithm: str
    file_path: str
    signature_path: str | None = None
    public_key_id: str | None = None
    message: str = ""
    file_hash: str = ""           # SHA-256 of verified file
    signature_hash: str = ""      # SHA-256 of signature
    verification_time_ms: float = 0.0
    timestamp: float = field(default_factory=time.time)
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def is_secure(self) -> bool:
        """True if verification passed (file is authentic)."""
        return self.status == VerificationStatus.AUTHENTIC

    @property
    def exit_code(self) -> int:
        """Exit code for CLI usage."""
        codes = {
            VerificationStatus.AUTHENTIC: 0,
            VerificationStatus.MODIFIED: 1,
            VerificationStatus.INVALID_SIGNATURE: 2,
            VerificationStatus.KEY_MISMATCH: 3,
            VerificationStatus.ALGORITHM_MISMATCH: 4,
            VerificationStatus.MISSING_SIGNATURE: 5,
            VerificationStatus.MISSING_PUBLIC_KEY: 6,
            VerificationStatus.ERROR: 255,
        }
        return codes.get(self.status, 255)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "algorithm": self.algorithm,
            "file_path": self.file_path,
            "signature_path": self.signature_path,
            "public_key_id": self.public_key_id,
            "message": self.message,
            "file_hash": self.file_hash,
            "signature_hash": self.signature_hash,
            "verification_time_ms": self.verification_time_ms,
            "timestamp": self.timestamp,
            "details": self.details,
            "exit_code": self.exit_code,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


class VerificationEngine:
    """
    High-level verification engine for software package authentication.

    Handles the complete verification workflow:
    1. Load file and signature
    2. Compute file hash for integrity tracking
    3. Verify signature using appropriate engine
    4. Detect tampering (file modified after signing)
    5. Report clear status with actionable information
    """

    def __init__(
        self,
        pqc_algorithm: PQCAlgorithm = PQCAlgorithm.DILITHIUM5,
        classical_algorithm: ClassicalAlgorithm | None = None,
    ):
        """
        Initialize verification engine.

        Args:
            pqc_algorithm: Default PQC algorithm for verification
            classical_algorithm: Optional classical algorithm for comparison
        """
        self._pqc_engine = None
        self._pqc_algorithm = pqc_algorithm
        self.classical_engine = ClassicalEngine(classical_algorithm) if classical_algorithm else None
        self._default_pqc = pqc_algorithm
        self._default_classical = classical_algorithm

    @property
    def pqc_engine(self):
        """Lazy-load PQC engine to handle missing liboqs gracefully."""
        if self._pqc_engine is None:
            try:
                self._pqc_engine = PQCEngine(self._pqc_algorithm)
            except AlgorithmNotSupportedError:
                # Create a mock engine that raises clear errors
                class MockPQCEngine:
                    def __init__(self, alg):
                        self.algorithm = alg
                    def verify(self, *args, **kwargs):
                        raise AlgorithmNotSupportedError(
                            "PQC algorithms not available. liboqs not installed. "
                            "Please install liboqs and liboqs-python for PQC support."
                        )
                self._pqc_engine = MockPQCEngine(self._pqc_algorithm)
        return self._pqc_engine

    def verify_pqc(
        self,
        file_path: Path | str,
        signature_path: Path | str,
        public_key: bytes,
        algorithm: PQCAlgorithm | None = None,
    ) -> VerificationResult:
        """
        Verify a file using PQC signature.

        Args:
            file_path: Path to file to verify
            signature_path: Path to signature file
            public_key: Public key bytes
            algorithm: Optional PQC algorithm override

        Returns:
            VerificationResult with complete status
        """
        file_path = Path(file_path)
        signature_path = Path(signature_path)

        start = time.perf_counter()

        # Compute file hash for integrity tracking
        file_data = file_path.read_bytes()
        file_hash = hashlib.sha256(file_data).hexdigest()

        # Load signature
        if not signature_path.exists():
            return VerificationResult(
                status=VerificationStatus.MISSING_SIGNATURE,
                algorithm=(algorithm or self._default_pqc).value,
                file_path=str(file_path),
                signature_path=str(signature_path),
                message=f"Signature file not found: {signature_path}",
                file_hash=file_hash,
                verification_time_ms=(time.perf_counter() - start) * 1000,
                details={"error": "signature_file_missing"},
            )

        signature_data = signature_path.read_bytes()
        signature_hash = hashlib.sha256(signature_data).hexdigest()

        # Use specified algorithm or default
        engine = PQCEngine(algorithm) if algorithm else self.pqc_engine

        try:
            result = engine.verify(file_data, signature_data, public_key)
            verification_time = (time.perf_counter() - start) * 1000

            if result.success:
                return VerificationResult(
                    status=VerificationStatus.AUTHENTIC,
                    algorithm=engine.algorithm.value,
                    file_path=str(file_path),
                    signature_path=str(signature_path),
                    message="File is authentic and unmodified",
                    file_hash=file_hash,
                    signature_hash=signature_hash,
                    verification_time_ms=verification_time,
                    details={
                        "signing_time_ms": result.signing_time_ms,
                        "signature_size": result.signature_size,
                        "key_size": result.public_key_size,
                    },
                )
            else:
                # Determine if it's modification or invalid signature
                return VerificationResult(
                    status=VerificationStatus.MODIFIED,
                    algorithm=engine.algorithm.value,
                    file_path=str(file_path),
                    signature_path=str(signature_path),
                    message="File has been modified or signature is invalid",
                    file_hash=file_hash,
                    signature_hash=signature_hash,
                    verification_time_ms=verification_time,
                    details={
                        "signing_time_ms": result.signing_time_ms,
                        "signature_size": result.signature_size,
                        "tampering_detected": True,
                    },
                )

        except Exception as e:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                algorithm=(algorithm or self._default_pqc).value,
                file_path=str(file_path),
                signature_path=str(signature_path),
                message=f"Verification error: {e}",
                file_hash=file_hash,
                signature_hash=signature_hash,
                verification_time_ms=(time.perf_counter() - start) * 1000,
                details={"error": str(e), "error_type": type(e).__name__},
            )

    def verify_classical(
        self,
        file_path: Path | str,
        signature_path: Path | str,
        public_key: bytes,
        algorithm: ClassicalAlgorithm | None = None,
    ) -> VerificationResult:
        """Verify a file using classical signature algorithm."""
        if not self.classical_engine and not algorithm:
            raise VerificationError("No classical engine configured")

        file_path = Path(file_path)
        signature_path = Path(signature_path)

        start = time.perf_counter()
        file_data = file_path.read_bytes()
        file_hash = hashlib.sha256(file_data).hexdigest()

        if not signature_path.exists():
            return VerificationResult(
                status=VerificationStatus.MISSING_SIGNATURE,
                algorithm=(algorithm or self._default_classical).value if algorithm else "UNKNOWN",
                file_path=str(file_path),
                signature_path=str(signature_path),
                message=f"Signature file not found: {signature_path}",
                file_hash=file_hash,
                verification_time_ms=(time.perf_counter() - start) * 1000,
                details={"error": "signature_file_missing"},
            )

        signature_data = signature_path.read_bytes()
        signature_hash = hashlib.sha256(signature_data).hexdigest()

        engine = ClassicalEngine(algorithm) if algorithm else self.classical_engine

        try:
            result = engine.verify(file_data, signature_data, public_key)
            verification_time = (time.perf_counter() - start) * 1000

            if result.success:
                return VerificationResult(
                    status=VerificationStatus.AUTHENTIC,
                    algorithm=engine.algorithm.value,
                    file_path=str(file_path),
                    signature_path=str(signature_path),
                    message="File is authentic and unmodified (classical)",
                    file_hash=file_hash,
                    signature_hash=signature_hash,
                    verification_time_ms=verification_time,
                    details={
                        "signing_time_ms": result.signing_time_ms,
                        "signature_size": result.signature_size,
                        "key_size": result.public_key_size,
                    },
                )
            else:
                return VerificationResult(
                    status=VerificationStatus.MODIFIED,
                    algorithm=engine.algorithm.value,
                    file_path=str(file_path),
                    signature_path=str(signature_path),
                    message="File has been modified or signature is invalid (classical)",
                    file_hash=file_hash,
                    signature_hash=signature_hash,
                    verification_time_ms=verification_time,
                    details={"tampering_detected": True},
                )
        except Exception as e:
            return VerificationResult(
                status=VerificationStatus.ERROR,
                algorithm=(algorithm or self._default_classical).value if algorithm else "UNKNOWN",
                file_path=str(file_path),
                signature_path=str(signature_path),
                message=f"Classical verification error: {e}",
                file_hash=file_hash,
                signature_hash=signature_hash,
                verification_time_ms=(time.perf_counter() - start) * 1000,
                details={"error": str(e)},
            )

    def verify_auto(
        self,
        file_path: Path | str,
        signature_path: Path | str,
        public_key: bytes,
        prefer_pqc: bool = True,
    ) -> VerificationResult:
        """
        Automatically detect algorithm and verify.

        Tries PQC first (if prefer_pqc), then classical.
        """
        # Try to detect algorithm from signature size or try both
        # For simplicity, try PQC first then classical
        if prefer_pqc:
            for alg in [PQCAlgorithm.DILITHIUM5, PQCAlgorithm.DILITHIUM3, PQCAlgorithm.FALCON1024]:
                try:
                    result = self.verify_pqc(file_path, signature_path, public_key, alg)
                    if result.status != VerificationStatus.ERROR:
                        return result
                except Exception:
                    continue

        if self.classical_engine:
            for alg in [ClassicalAlgorithm.ED25519, ClassicalAlgorithm.RSA_2048, ClassicalAlgorithm.ECDSA_P256]:
                try:
                    result = self.verify_classical(file_path, signature_path, public_key, alg)
                    if result.status != VerificationStatus.ERROR:
                        return result
                except Exception:
                    continue

        return VerificationResult(
            status=VerificationStatus.ERROR,
            algorithm="AUTO",
            file_path=str(file_path),
            signature_path=str(signature_path),
            message="Could not verify with any supported algorithm",
            verification_time_ms=0,
            details={"tried_algorithms": "all"},
        )

    def batch_verify(
        self,
        file_signature_pairs: list[tuple[Path | str, Path | str]],
        public_key: bytes,
        algorithm: PQCAlgorithm | None = None,
        parallel: bool = False,
    ) -> list[VerificationResult]:
        """
        Verify multiple files in batch using PQC.

        Args:
            file_signature_pairs: List of (file_path, signature_path) tuples
            public_key: Public key to use for all verifications
            algorithm: PQC algorithm to use
            parallel: Whether to verify in parallel (future enhancement)

        Returns:
            List of VerificationResult objects
        """
        results = []
        for file_path, sig_path in file_signature_pairs:
            result = self.verify_pqc(file_path, sig_path, public_key, algorithm)
            results.append(result)
        return results

    def batch_verify_classical(
        self,
        file_signature_pairs: list[tuple[Path | str, Path | str]],
        public_key: bytes,
        algorithm: ClassicalAlgorithm | None = None,
    ) -> list[VerificationResult]:
        """
        Verify multiple files in batch using classical algorithms.

        Args:
            file_signature_pairs: List of (file_path, signature_path) tuples
            public_key: Public key to use for all verifications
            algorithm: Classical algorithm to use

        Returns:
            List of VerificationResult objects
        """
        if not self.classical_engine:
            raise VerificationError("No classical engine configured")
        
        results = []
        for file_path, sig_path in file_signature_pairs:
            result = self.verify_classical(file_path, sig_path, public_key, algorithm)
            results.append(result)
        return results

    def verify_with_manifest(
        self,
        manifest_path: Path | str,
        public_key: bytes,
        algorithm: PQCAlgorithm | None = None,
    ) -> list[VerificationResult]:
        """
        Verify files listed in a manifest file.

        Manifest format (JSON):
        {
            "algorithm": "Dilithium5",
            "files": [
                {"path": "file1.txt", "signature": "file1.txt.sig"},
                {"path": "file2.bin", "signature": "file2.bin.sig"}
            ]
        }
        """
        import json
        manifest_path = Path(manifest_path)
        manifest = json.loads(manifest_path.read_text())

        pairs = []
        for entry in manifest.get("files", []):
            file_path = manifest_path.parent / entry["path"]
            sig_path = manifest_path.parent / entry["signature"]
            pairs.append((file_path, sig_path))

        return self.batch_verify(pairs, public_key, algorithm)

    def generate_report(self, results: list[VerificationResult], output_path: Path | str | None = None) -> str:
        """Generate a human-readable verification report."""
        lines = [
            "=" * 70,
            "QUANTUMX VERIFICATION REPORT",
            "=" * 70,
            f"Total files verified: {len(results)}",
            f"Authentic: {sum(1 for r in results if r.is_secure)}",
            f"Tampered/Invalid: {sum(1 for r in results if not r.is_secure)}",
            f"Errors: {sum(1 for r in results if r.status == VerificationStatus.ERROR)}",
            "-" * 70,
        ]

        for i, result in enumerate(results, 1):
            status_icon = "[OK]" if result.is_secure else "[FAIL]"
            lines.extend([
                f"\n[{i}] {status_icon} {result.file_path}",
                f"    Status: {result.status.value} ({result.status.severity})",
                f"    Algorithm: {result.algorithm}",
                f"    File Hash: {result.file_hash[:16]}...",
                f"    Message: {result.message}",
                f"    Time: {result.verification_time_ms:.2f} ms",
            ])

        report = "\n".join(lines)

        if output_path:
            Path(output_path).write_text(report)

        return report