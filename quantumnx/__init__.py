"""
QuantumX - Post-Quantum Cryptography Software Package Verification Tool

A lightweight, quantum-resistant digital signature tool for software package
authentication and integrity verification using NIST-standardized PQC algorithms.

Core Features:
- PQC Key Generation (CRYSTALS-Dilithium, FALCON, SPHINCS+)
- Digital Signing & Verification
- Tampering Detection
- Classical vs PQC Comparison
- Performance Benchmarking
- Key Revocation
- Web Interface
- Batch Verification

Author: QuantumX Team
License: MIT
"""

__version__ = "1.0.0"
__author__ = "QuantumX Team"
__email__ = "team@quantumnx.dev"
__license__ = "MIT"

from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, SignatureResult
from quantumnx.core.classical_engine import ClassicalEngine, ClassicalAlgorithm
from quantumnx.core.verification import VerificationEngine, VerificationStatus
from quantumnx.core.revocation import RevocationManager, RevocationReason
from quantumnx.core.benchmark import BenchmarkEngine, BenchmarkResult

__all__ = [
    # Core PQC
    "PQCEngine",
    "PQCAlgorithm",
    "SignatureResult",
    # Classical Crypto (for comparison)
    "ClassicalEngine",
    "ClassicalAlgorithm",
    # Verification
    "VerificationEngine",
    "VerificationStatus",
    # Key Revocation
    "RevocationManager",
    "RevocationReason",
    # Benchmarking
    "BenchmarkEngine",
    "BenchmarkResult",
]