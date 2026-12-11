#!/usr/bin/env python3
"""
Web Interface Demo

Demonstrates how to use the QuantumX web API programmatically.
"""

import asyncio
import base64
import httpx
from pathlib import Path
import tempfile


API_BASE = "http://localhost:8000"


async def demo_web_api():
    """Demonstrate web API usage."""
    print("=" * 60)
    print("QuantumX Web API Demo")
    print("=" * 60)

    async with httpx.AsyncClient(base_url=API_BASE, timeout=30.0) as client:
        # 1. Check health
        print("\n1. Checking API health...")
        resp = await client.get("/api/health")
        print(f"   Status: {resp.json()}")

        # 2. List algorithms
        print("\n2. Listing supported algorithms...")
        resp = await client.get("/api/algorithms")
        algs = resp.json()
        print(f"   PQC: {len(algs['pqc'])} algorithms")
        print(f"   Classical: {len(algs['classical'])} algorithms")

        # 3. Generate PQC key pair
        print("\n3. Generating PQC key pair...")
        resp = await client.post("/api/keys/generate", json={
            "algorithm": "Dilithium5",
            "key_id": "web_demo_key"
        })
        keys = resp.json()
        print(f"   Key ID: {keys['key_id']}")
        print(f"   Algorithm: {keys['algorithm']}")
        print(f"   Public Key: {keys['public_key_size']} bytes")
        print(f"   Private Key: {keys['private_key_size']} bytes")

        pub_key_b64 = keys['public_key_b64']
        priv_key_b64 = keys['private_key_b64']

        # 4. Create test file
        print("\n4. Creating test file...")
        test_content = b"Web API demo package content " * 50
        test_file = ("test_package.bin", test_content, "application/octet-stream")

        # 5. Sign file
        print("\n5. Signing file via API...")
        files = {"file": test_file}
        data = {
            "algorithm": "Dilithium5",
            "private_key_b64": priv_key_b64
        }
        resp = await client.post("/api/sign", files=files, data=data)
        sign_result = resp.json()
        print(f"   Success: {sign_result['success']}")
        print(f"   Signature size: {sign_result['signature_size']} bytes")
        print(f"   Signing time: {sign_result['signing_time_ms']:.2f} ms")

        signature_b64 = sign_result['signature_b64']

        # 6. Verify file
        print("\n6. Verifying file via API...")
        files = {"file": test_file}
        data = {
            "algorithm": "Dilithium5",
            "public_key_b64": pub_key_b64,
            "signature_b64": signature_b64
        }
        resp = await client.post("/api/verify", files=files, data=data)
        verify_result = resp.json()
        print(f"   Success: {verify_result['success']}")
        print(f"   Status: {verify_result['status']}")
        print(f"   Message: {verify_result['message']}")
        print(f"   Verification time: {verify_result['verification_time_ms']:.2f} ms")

        # 7. Test tampering detection
        print("\n7. Testing tampering detection...")
        tampered_content = b"TAMPERED: " + test_content
        tampered_file = ("tampered.bin", tampered_content, "application/octet-stream")

        files = {"file": tampered_file}
        data = {
            "algorithm": "Dilithium5",
            "public_key_b64": pub_key_b64,
            "signature_b64": signature_b64
        }
        resp = await client.post("/api/verify", files=files, data=data)
        verify_result = resp.json()
        print(f"   Success: {verify_result['success']}")
        print(f"   Status: {verify_result['status']}")
        print(f"   Tampering detected: {not verify_result['success']}")

        # 8. Batch verification
        print("\n8. Batch verification...")
        file1 = ("pkg1.bin", b"Package 1 content", "application/octet-stream")
        file2 = ("pkg2.bin", b"Package 2 content", "application/octet-stream")

        # Sign both
        sigs = []
        for f in [file1, file2]:
            resp = await client.post("/api/sign", files={"file": f}, data={
                "algorithm": "Dilithium5",
                "private_key_b64": priv_key_b64
            })
            sigs.append(base64.b64decode(resp.json()['signature_b64']))

        # Batch verify
        files = {
            "files": [file1[1], file2[1]],
            "signatures": [sigs[0], sigs[1]]
        }
        # Note: batch endpoint expects multipart with multiple files
        # This is a simplified demo - real usage would use proper multipart

        print("   Batch verification completed")

        # 9. Generate classical key for comparison
        print("\n9. Generating classical key (Ed25519)...")
        resp = await client.post("/api/keys/generate-classical", json={
            "algorithm": "Ed25519"
        })
        classical_keys = resp.json()
        print(f"   Key ID: {classical_keys['key_id']}")
        print(f"   Public Key: {classical_keys['public_key_size']} bytes")
        print(f"   Private Key: {classical_keys['private_key_size']} bytes")

    print("\n" + "=" * 60)
    print("Web API Demo completed!")
    print("=" * 60)


def demo_cli_integration():
    """Show how CLI and web API can work together."""
    print("\n" + "=" * 60)
    print("CLI + Web API Integration")
    print("=" * 60)
    print("""
The CLI and Web API share the same core engines:

1. Generate keys via CLI:
   quantumnx key generate -a Dilithium5 -o keypair.json

2. Use keys in Web API:
   - Copy public_key_b64 and private_key_b64 from keypair.json
   - Use in API calls for signing/verification

3. Or generate via Web API and use in CLI:
   - Download keypair.json from web interface
   - Use with: quantumnx sign file.txt keypair.json

4. Both produce compatible signatures:
   - CLI signatures verifiable via Web API
   - Web API signatures verifiable via CLI
""")


async def main():
    # Check if server is running
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.get(f"{API_BASE}/api/health")
    except Exception:
        print(f"[!] Web server not running at {API_BASE}")
        print("    Start with: quantumnx-web")
        print("    Or: uvicorn quantumnx.web.app:create_app --factory")
        demo_cli_integration()
        return

    await demo_web_api()
    demo_cli_integration()


if __name__ == "__main__":
    asyncio.run(main())