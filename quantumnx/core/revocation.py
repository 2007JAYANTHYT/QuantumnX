"""
Key Revocation Manager for QuantumX

Provides basic cryptographic key revocation functionality including:
- Certificate Revocation List (CRL) management
- Online Certificate Status Protocol (OCSP) simulation
- Key compromise handling
- Revocation reason codes
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from quantumnx.core.pqc_engine import PQCAlgorithm, PQCKeyPair
from quantumnx.core.classical_engine import ClassicalAlgorithm, ClassicalKeyPair
from quantumnx.utils.exceptions import RevocationError


class RevocationReason(str, Enum):
    """Standard revocation reason codes (RFC 5280)."""

    UNSPECIFIED = "unspecified"              # Reason not specified
    KEY_COMPROMISE = "key_compromise"        # Private key compromised
    CA_COMPROMISE = "ca_compromise"          # CA private key compromised
    AFFILIATION_CHANGED = "affiliation_changed"  # Owner affiliation changed
    SUPERSEDED = "superseded"                # Key superseded by new key
    CESSATION_OF_OPERATION = "cessation_of_operation"  # Key no longer used
    CERTIFICATE_HOLD = "certificate_hold"    # Temporary hold
    REMOVE_FROM_CRL = "remove_from_crl"      # Remove from CRL
    PRIVILEGE_WITHDRAWN = "privilege_withdrawn"  # Privileges revoked
    AA_COMPROMISE = "aa_compromise"          # Attribute authority compromised


@dataclass(frozen=True, slots=True)
class RevokedKeyEntry:
    """Entry in the Certificate Revocation List (CRL)."""

    key_id: str
    algorithm: str
    public_key_hash: str      # SHA-256 of public key
    revoked_at: float
    reason: RevocationReason
    revoked_by: str           # Key ID of revoking authority
    expires_at: float | None = None  # Optional expiry (for temporary holds)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def is_expired(self) -> bool:
        """Check if revocation entry has expired (for temporary holds)."""
        if self.expires_at is None:
            return False
        return time.time() > self.expires_at

    @property
    def is_temporary_hold(self) -> bool:
        return self.reason == RevocationReason.CERTIFICATE_HOLD and self.expires_at is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key_hash": self.public_key_hash,
            "revoked_at": self.revoked_at,
            "reason": self.reason.value,
            "revoked_by": self.revoked_by,
            "expires_at": self.expires_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RevokedKeyEntry:
        return cls(
            key_id=data["key_id"],
            algorithm=data["algorithm"],
            public_key_hash=data["public_key_hash"],
            revoked_at=data["revoked_at"],
            reason=RevocationReason(data["reason"]),
            revoked_by=data["revoked_by"],
            expires_at=data.get("expires_at"),
            metadata=data.get("metadata", {}),
        )


class RevocationManager:
    """
    Key Revocation Manager with CRL (Certificate Revocation List) support.

    Features:
    - Add/remove revoked keys
    - Check revocation status
    - Export/import CRL
    - Support for temporary holds (certificate_hold)
    - Automatic cleanup of expired holds
    """

    def __init__(self, crl_path: Path | str | None = None):
        """
        Initialize revocation manager.

        Args:
            crl_path: Optional path to CRL file for persistence
        """
        self.crl_path = Path(crl_path) if crl_path else None
        self._revoked_keys: dict[str, RevokedKeyEntry] = {}
        self._authority_key_id: str | None = None
        self._load_crl()

    def _load_crl(self) -> None:
        """Load CRL from disk if exists."""
        if self.crl_path and self.crl_path.exists():
            try:
                data = json.loads(self.crl_path.read_text())
                self._authority_key_id = data.get("authority_key_id")
                for entry_data in data.get("revoked_keys", []):
                    entry = RevokedKeyEntry.from_dict(entry_data)
                    self._revoked_keys[entry.key_id] = entry
            except Exception as e:
                raise RevocationError(f"Failed to load CRL: {e}") from e

    def _save_crl(self) -> None:
        """Save CRL to disk."""
        if not self.crl_path:
            return

        data = {
            "version": 1,
            "authority_key_id": self._authority_key_id,
            "updated_at": time.time(),
            "revoked_keys": [entry.to_dict() for entry in self._revoked_keys.values()],
        }
        self.crl_path.write_text(json.dumps(data, indent=2))

    def set_authority(self, authority_key_id: str) -> None:
        """Set the revocation authority key ID."""
        self._authority_key_id = authority_key_id
        self._save_crl()

    def revoke_key(
        self,
        key_pair: PQCKeyPair | ClassicalKeyPair,
        reason: RevocationReason = RevocationReason.KEY_COMPROMISE,
        revoked_by: str | None = None,
        expires_at: float | None = None,
        metadata: dict | None = None,
    ) -> RevokedKeyEntry:
        """
        Revoke a key pair.

        Args:
            key_pair: Key pair to revoke
            reason: Reason for revocation
            revoked_by: Key ID of revoking authority (defaults to manager authority)
            expires_at: Optional expiry timestamp (for temporary holds)
            metadata: Additional metadata

        Returns:
            RevokedKeyEntry for the revoked key
        """
        # Compute public key hash
        public_key_hash = hashlib.sha256(key_pair.public_key).hexdigest()

        entry = RevokedKeyEntry(
            key_id=key_pair.key_id,
            algorithm=key_pair.algorithm.value,
            public_key_hash=public_key_hash,
            revoked_at=time.time(),
            reason=reason,
            revoked_by=revoked_by or self._authority_key_id or "self",
            expires_at=expires_at,
            metadata=metadata or {},
        )

        self._revoked_keys[key_pair.key_id] = entry
        self._save_crl()

        return entry

    def unrevoke_key(self, key_id: str) -> bool:
        """
        Remove a key from the revocation list.

        Args:
            key_id: Key ID to unrevoke

        Returns:
            True if key was found and removed
        """
        if key_id in self._revoked_keys:
            del self._revoked_keys[key_id]
            self._save_crl()
            return True
        return False

    def is_revoked(self, key_pair: PQCKeyPair | ClassicalKeyPair) -> bool:
        """
        Check if a key is revoked.

        Args:
            key_pair: Key pair to check

        Returns:
            True if key is currently revoked
        """
        entry = self._revoked_keys.get(key_pair.key_id)
        if not entry:
            # Also check by public key hash (in case key_id differs)
            public_key_hash = hashlib.sha256(key_pair.public_key).hexdigest()
            for e in self._revoked_keys.values():
                if e.public_key_hash == public_key_hash and not e.is_expired:
                    return True
            return False

        # Check if temporary hold has expired
        if entry.is_expired:
            # Auto-cleanup expired holds
            del self._revoked_keys[key_pair.key_id]
            self._save_crl()
            return False

        return True

    def get_revocation_info(self, key_pair: PQCKeyPair | ClassicalKeyPair) -> RevokedKeyEntry | None:
        """Get detailed revocation information for a key."""
        entry = self._revoked_keys.get(key_pair.key_id)
        if entry and not entry.is_expired:
            return entry

        # Check by public key hash
        public_key_hash = hashlib.sha256(key_pair.public_key).hexdigest()
        for e in self._revoked_keys.values():
            if e.public_key_hash == public_key_hash and not e.is_expired:
                return e

        return None

    def list_revoked(self, include_expired: bool = False) -> list[RevokedKeyEntry]:
        """List all revoked keys."""
        entries = list(self._revoked_keys.values())
        if not include_expired:
            entries = [e for e in entries if not e.is_expired]
        return sorted(entries, key=lambda e: e.revoked_at, reverse=True)

    def cleanup_expired(self) -> int:
        """Remove expired temporary holds. Returns count of removed entries."""
        expired = [k for k, v in self._revoked_keys.items() if v.is_expired]
        for k in expired:
            del self._revoked_keys[k]
        if expired:
            self._save_crl()
        return len(expired)

    def export_crl(self, output_path: Path | str) -> None:
        """Export CRL to a file."""
        output_path = Path(output_path)
        data = {
            "version": 1,
            "authority_key_id": self._authority_key_id,
            "updated_at": time.time(),
            "revoked_keys": [entry.to_dict() for entry in self._revoked_keys.values()],
        }
        output_path.write_text(json.dumps(data, indent=2))

    def import_crl(self, input_path: Path | str, merge: bool = True) -> int:
        """
        Import CRL from a file.

        Args:
            input_path: Path to CRL file
            merge: Whether to merge with existing CRL (True) or replace (False)

        Returns:
            Number of entries imported
        """
        input_path = Path(input_path)
        data = json.loads(input_path.read_text())

        if not merge:
            self._revoked_keys.clear()

        count = 0
        for entry_data in data.get("revoked_keys", []):
            entry = RevokedKeyEntry.from_dict(entry_data)
            if entry.key_id not in self._revoked_keys:
                self._revoked_keys[entry.key_id] = entry
                count += 1

        self._save_crl()
        return count

    def verify_with_revocation(
        self,
        key_pair: PQCKeyPair | ClassicalKeyPair,
        data: bytes,
        signature: bytes,
        pqc_engine: "PQCEngine" | None = None,
        classical_engine: "ClassicalEngine" | None = None,
    ) -> tuple[bool, str]:
        """
        Verify signature with revocation checking.

        Returns:
            Tuple of (is_valid, message)
        """
        # Check revocation status first
        if self.is_revoked(key_pair):
            info = self.get_revocation_info(key_pair)
            reason = info.reason.value if info else "unknown"
            return False, f"Key revoked: {reason}"

        # Perform actual signature verification
        if isinstance(key_pair, PQCKeyPair):
            engine = pqc_engine or PQCEngine(key_pair.algorithm)
            result = engine.verify(data, signature, key_pair.public_key)
            return result.success, result.message
        else:
            engine = classical_engine or ClassicalEngine(key_pair.algorithm)
            result = engine.verify(data, signature, key_pair.public_key)
            return result.success, result.message


class OCSPResponder:
    """
    Simulated OCSP (Online Certificate Status Protocol) Responder.

    Provides real-time revocation status checking without full CRL download.
    In production, this would be a network service.
    """

    def __init__(self, revocation_manager: RevocationManager):
        self.manager = revocation_manager

    def check_status(self, key_pair: PQCKeyPair | ClassicalKeyPair) -> dict[str, Any]:
        """
        Check revocation status (OCSP-like response).

        Returns:
            Dict with status: "good", "revoked", "unknown"
        """
        if self.manager.is_revoked(key_pair):
            info = self.manager.get_revocation_info(key_pair)
            return {
                "status": "revoked",
                "key_id": key_pair.key_id,
                "revoked_at": info.revoked_at if info else None,
                "reason": info.reason.value if info else "unknown",
                "revoked_by": info.revoked_by if info else None,
            }

        # Check if key is known (in CRL as non-revoked or in issued keys)
        # For simplicity, return "good" if not revoked
        return {
            "status": "good",
            "key_id": key_pair.key_id,
            "checked_at": time.time(),
        }

    def batch_check(self, key_pairs: list[PQCKeyPair | ClassicalKeyPair]) -> list[dict[str, Any]]:
        """Check multiple keys in batch."""
        return [self.check_status(kp) for kp in key_pairs]