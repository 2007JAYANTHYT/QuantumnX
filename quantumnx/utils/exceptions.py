"""
Custom Exceptions for QuantumX

Provides structured exception hierarchy for better error handling
and debugging across the application.
"""


class QuantumXError(Exception):
    """Base exception for all QuantumX errors."""

    def __init__(self, message: str, details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __str__(self) -> str:
        if self.details:
            return f"{self.message} (Details: {self.details})"
        return self.message


class PQCError(QuantumXError):
    """Base exception for PQC-related errors."""
    pass


class ClassicalCryptoError(QuantumXError):
    """Base exception for classical cryptography errors."""
    pass


class KeyGenerationError(QuantumXError):
    """Raised when key generation fails."""
    pass


class SigningError(QuantumXError):
    """Raised when signing operation fails."""
    pass


class VerificationError(QuantumXError):
    """Raised when verification operation fails."""
    pass


class AlgorithmNotSupportedError(QuantumXError):
    """Raised when an algorithm is not available or supported."""
    pass


class TamperingDetectedError(VerificationError):
    """Raised when file tampering is detected during verification."""
    pass


class RevocationError(QuantumXError):
    """Raised when revocation operations fail."""
    pass


class KeyRevokedError(VerificationError):
    """Raised when a key has been revoked."""
    pass


class BenchmarkError(QuantumXError):
    """Raised when benchmark operations fail."""
    pass


class ConfigurationError(QuantumXError):
    """Raised when configuration is invalid."""
    pass


class FileOperationError(QuantumXError):
    """Raised when file operations fail."""
    pass


class WebInterfaceError(QuantumXError):
    """Raised when web interface operations fail."""
    pass