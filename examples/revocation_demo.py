#!/usr/bin/env python3
"""
Key Revocation Demo

Demonstrates CRL (Certificate Revocation List) and OCSP-style key revocation.
"""

from quantumnx import PQCEngine, RevocationManager, RevocationReason, OCSPResponder
from quantumnx.core.pqc_engine import PQCAlgorithm, PQCKeyPair
from pathlib import Path
import tempfile
import time


def main():
    print("=" * 60)
    print("QuantumX - Key Revocation Demo")
    print("=" * 60)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        crl_path = tmpdir / "crl.json"

        # 1. Create revocation manager
        print("\n1. Creating Revocation Manager...")
        manager = RevocationManager(crl_path)
        manager.set_authority("root_ca_key_2024")
        print(f"   CRL file: {crl_path}")
        print(f"   Authority: root_ca_key_2024")

        # 2. Generate test keys
        print("\n2. Generating test keys...")
        engine = PQCEngine(PQCAlgorithm.DILITHIUM5)

        prod_key = engine.generate_keypair(key_id="production_key_v1")
        staging_key = engine.generate_keypair(key_id="staging_key_v1")
        compromised_key = engine.generate_keypair(key_id="compromised_key_v1")
        superseded_key = engine.generate_keypair(key_id="old_key_v1")

        keys = {
            "production": prod_key,
            "staging": staging_key,
            "compromised": compromised_key,
            "superseded": superseded_key,
        }

        for name, kp in keys.items():
            print(f"   {name}: {kp.key_id}")

        # 3. Revoke keys with different reasons
        print("\n3. Revoking keys...")

        # Compromised key - immediate revocation
        entry = manager.revoke_key(
            compromised_key,
            RevocationReason.KEY_COMPROMISE,
            revoked_by="security_team",
            metadata={"incident_id": "INC-2024-001", "detected": "2024-01-15"}
        )
        print(f"   ✅ Revoked: {compromised_key.key_id} (KEY_COMPROMISE)")

        # Superseded key - planned rotation
        entry = manager.revoke_key(
            superseded_key,
            RevocationReason.SUPERSEDED,
            revoked_by="key_rotation_policy",
            metadata={"replaced_by": "production_key_v2"}
        )
        print(f"   ✅ Revoked: {superseded_key.key_id} (SUPERSEDED)")

        # Temporary hold on staging key (expires in 2 seconds for demo)
        expires_at = time.time() + 2
        entry = manager.revoke_key(
            staging_key,
            RevocationReason.CERTIFICATE_HOLD,
            revoked_by="deployment_pipeline",
            expires_at=expires_at,
            metadata={"reason": "pending_security_review"}
        )
        print(f"   ⏸️  Hold: {staging_key.key_id} (CERTIFICATE_HOLD, expires in 2s)")

        # 4. Check revocation status
        print("\n4. Checking revocation status...")
        for name, kp in keys.items():
            is_revoked = manager.is_revoked(kp)
            status = "🔴 REVOKED" if is_revoked else "🟢 ACTIVE"
            print(f"   {status} - {name} ({kp.key_id})")

        # 5. Get detailed revocation info
        print("\n5. Detailed revocation information...")
        for name, kp in keys.items():
            info = manager.get_revocation_info(kp)
            if info:
                print(f"   {name}:")
                print(f"     Reason: {info.reason.value}")
                print(f"     Revoked by: {info.revoked_by}")
                print(f"     Revoked at: {info.revoked_at}")
                if info.expires_at:
                    print(f"     Expires at: {info.expires_at}")
                print(f"     Metadata: {info.metadata}")

        # 6. Test signature verification with revocation checking
        print("\n6. Verification with revocation checking...")
        test_data = b"Critical software update package"

        for name, kp in keys.items():
            sign_result = engine.sign(test_data, kp.private_key)

            is_valid, msg = manager.verify_with_revocation(
                kp, test_data, sign_result.signature, engine
            )

            status = "✅ VALID" if is_valid else "❌ REJECTED"
            print(f"   {status} - {name}: {msg}")

        # 7. Test temporary hold expiry
        print("\n7. Testing temporary hold expiry (waiting 3 seconds)...")
        time.sleep(3)

        is_revoked = manager.is_revoked(staging_key)
        status = "🔴 REVOKED" if is_revoked else "🟢 ACTIVE (hold expired)"
        print(f"   Staging key: {status}")

        # Cleanup should have removed expired hold
        cleaned = manager.cleanup_expired()
        print(f"   Cleaned up {cleaned} expired entries")

        # 8. List all revoked keys
        print("\n8. Current CRL contents...")
        entries = manager.list_revoked(include_expired=True)
        for entry in entries:
            expiry = f" (expires: {entry.expires_at})" if entry.expires_at else ""
            print(f"   - {entry.key_id}: {entry.reason.value}{expiry}")

        # 9. Export/Import CRL
        print("\n9. CRL Export/Import...")
        export_path = tmpdir / "exported_crl.json"
        manager.export_crl(export_path)
        print(f"   Exported to: {export_path}")

        # Create new manager and import
        new_manager = RevocationManager()
        imported = new_manager.import_crl(export_path)
        print(f"   Imported {imported} entries to new manager")

        # Verify import worked
        print(f"   Compromised key revoked in new manager: {new_manager.is_revoked(compromised_key)}")

        # 10. OCSP Responder simulation
        print("\n10. OCSP Responder simulation...")
        responder = OCSPResponder(manager)

        for name, kp in keys.items():
            result = responder.check_status(kp)
            print(f"   {name}: {result['status'].upper()} - {result.get('reason', 'N/A')}")

    print("\n" + "=" * 60)
    print("Key Revocation Demo completed!")
    print("=" * 60)


if __name__ == "__main__":
    main()