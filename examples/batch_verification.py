#!/usr/bin/env python3
"""
Batch Verification Example

Demonstrates verifying multiple files using manifest files and batch operations.
"""

from quantumnx import PQCEngine, VerificationEngine, PQCAlgorithm
from quantumnx.core.pqc_engine import PQCKeyPair
from pathlib import Path
import tempfile
import json


def create_test_packages(tmpdir: Path, count: int = 5) -> list[Path]:
    """Create multiple test packages."""
    packages = []
    for i in range(count):
        pkg_path = tmpdir / f"package_{i+1}.bin"
        content = f"Software Package #{i+1}\nVersion: 1.0.{i}\nContent: " + "x" * 500
        pkg_path.write_bytes(content.encode())
        packages.append(pkg_path)
    return packages


def create_manifest(packages: list[Path], signatures: list[Path], manifest_path: Path, algorithm: str):
    """Create a manifest file for batch verification."""
    manifest = {
        "algorithm": algorithm,
        "files": [
            {"path": pkg.name, "signature": sig.name}
            for pkg, sig in zip(packages, signatures)
        ]
    }
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return manifest_path


def main():
    print("=" * 60)
    print("QuantumX - Batch Verification Example")
    print("=" * 60)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)

        # 1. Generate key pair
        print("\n1. Generating PQC key pair...")
        engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
        keypair = engine.generate_keypair(key_id="batch_release_key")
        print(f"   Key ID: {keypair.key_id}")

        # 2. Create test packages
        print("\n2. Creating test packages...")
        packages = create_test_packages(tmpdir, 5)
        for pkg in packages:
            print(f"   Created: {pkg.name} ({pkg.stat().st_size} bytes)")

        # 3. Sign all packages
        print("\n3. Signing all packages...")
        signatures = []
        for pkg in packages:
            sig_path = pkg.with_suffix(pkg.suffix + ".sig")
            result = engine.sign_file(pkg, keypair.private_key, sig_path)
            signatures.append(sig_path)
            print(f"   Signed: {pkg.name} -> {sig_path.name} ({result.signature_size} bytes)")

        # 4. Create manifest
        print("\n4. Creating manifest...")
        manifest_path = tmpdir / "manifest.json"
        create_manifest(packages, signatures, manifest_path, "Dilithium5")
        print(f"   Manifest: {manifest_path.name}")

        # 5. Batch verify using VerificationEngine
        print("\n5. Batch verification (Python API)...")
        verify_engine = VerificationEngine(PQCAlgorithm.DILITHIUM5)

        # Method 1: Using batch_verify with pairs
        pairs = list(zip(packages, signatures))
        results = verify_engine.batch_verify(pairs, keypair.public_key)

        print(f"   Verified {len(results)} packages:")
        for result in results:
            status = "✅ AUTHENTIC" if result.is_secure else "❌ TAMPERED/INVALID"
            print(f"   {status} - {result.file_path}")

        # Method 2: Using manifest
        print("\n6. Verification via manifest...")
        results = verify_engine.verify_with_manifest(manifest_path, keypair.public_key)

        for result in results:
            status = "✅ AUTHENTIC" if result.is_secure else "❌ TAMPERED/INVALID"
            print(f"   {status} - {Path(result.file_path).name}")

        # 6. Generate report
        print("\n7. Generating verification report...")
        report = verify_engine.generate_report(results)
        print(report)

        # 7. Test with tampered package
        print("\n8. Testing tampering detection in batch...")
        tampered = tmpdir / "package_tampered.bin"
        tampered.write_bytes(b"MALICIOUS CONTENT: " + packages[0].read_bytes())

        # Replace one signature pair with tampered file
        tampered_pairs = [(tampered, signatures[0])] + pairs[1:]
        results = verify_engine.batch_verify(tampered_pairs, keypair.public_key)

        authentic_count = sum(1 for r in results if r.is_secure)
        tampered_count = len(results) - authentic_count

        print(f"   Results: {authentic_count} authentic, {tampered_count} tampered")
        for result in results:
            status = "✅" if result.is_secure else "❌"
            print(f"   {status} {Path(result.file_path).name}: {result.status.value}")

        # 8. Save report to file
        report_path = tmpdir / "verification_report.txt"
        verify_engine.generate_report(results, report_path)
        print(f"\n9. Report saved to: {report_path}")

    print("\n" + "=" * 60)
    print("Batch verification example completed!")
    print("=" * 60)


if __name__ == "__main__":
    main()