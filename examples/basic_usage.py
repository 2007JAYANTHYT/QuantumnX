#!/usr/bin/env python3
"""
Basic QuantumX Usage Example

Demonstrates core functionality: key generation, signing, verification, and tampering detection.
"""

from quantumnx import PQCEngine, VerificationEngine, PQCAlgorithm
from quantumnx.core.pqc_engine import PQCKeyPair
from pathlib import Path
import tempfile


def main():
    print("=" * 60)
    print("QuantumX - Basic Usage Example")
    print("=" * 60)

    # 1. Generate PQC key pair
    print("\n1. Generating Dilithium5 key pair...")
    engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
    keypair: PQCKeyPair = engine.generate_keypair(key_id="example_app_v1")

    print(f"   Key ID: {keypair.key_id}")
    print(f"   Algorithm: {keypair.algorithm.value}")
    print(f"   Public Key: {len(keypair.public_key)} bytes")
    print(f"   Private Key: {len(keypair.private_key)} bytes")

    # 2. Create test software package
    print("\n2. Creating test software package...")
    with tempfile.TemporaryDirectory() as tmpdir:
        package_path = Path(tmpdir) / "my_app_v1.0.zip"
        package_content = b"PK\x03\x04" + b"Software package content: " + b"x" * 1000
        package_path.write_bytes(package_content)
        print(f"   Package: {package_path.name} ({len(package_content)} bytes)")

        # 3. Sign the package
        print("\n3. Signing package with PQC private key...")
        sig_path = package_path.with_suffix(package_path.suffix + ".sig")
        sign_result = engine.sign_file(package_path, keypair.private_key, sig_path)

        print(f"   Signature: {sig_path.name} ({sign_result.signature_size} bytes)")
        print(f"   Signing time: {sign_result.signing_time_ms:.2f} ms")

        # 4. Verify authentic package
        print("\n4. Verifying authentic package...")
        verify_engine = VerificationEngine(PQCAlgorithm.DILITHIUM5)
        result = verify_engine.verify_pqc(package_path, sig_path, keypair.public_key)

        print(f"   Status: {result.status.value}")
        print(f"   Message: {result.message}")
        print(f"   File Hash: {result.file_hash[:16]}...")
        print(f"   Verification time: {result.verification_time_ms:.2f} ms")
        print(f"   ✅ SECURE" if result.is_secure else "   ❌ COMPROMISED")

        # 5. Test tampering detection
        print("\n5. Testing tampering detection...")
        tampered_path = Path(tmpdir) / "my_app_v1.0_TAMPERED.zip"
        tampered_path.write_bytes(b"MALICIOUS: " + package_content)

        result = verify_engine.verify_pqc(tampered_path, sig_path, keypair.public_key)

        print(f"   Status: {result.status.value}")
        print(f"   Message: {result.message}")
        print(f"   Tampering detected: {result.details.get('tampering_detected', False)}")
        print(f"   ✅ TAMPERING DETECTED" if not result.is_secure else "   ❌ FAILED TO DETECT")

        # 6. Test invalid signature
        print("\n6. Testing invalid signature detection...")
        bad_sig = Path(tmpdir) / "bad.sig"
        bad_sig.write_bytes(b"NOT_A_VALID_SIGNATURE")

        result = verify_engine.verify_pqc(package_path, bad_sig, keypair.public_key)

        print(f"   Status: {result.status.value}")
        print(f"   Message: {result.message}")
        print(f"   ✅ INVALID SIGNATURE REJECTED" if not result.is_secure else "   ❌ FAILED TO REJECT")

    print("\n" + "=" * 60)
    print("Example completed successfully!")
    print("=" * 60)


if __name__ == "__main__":
    main()