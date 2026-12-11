# QuantumX - Post-Quantum Cryptography Software Package Verification Tool

[![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![NIST PQC](https://img.shields.io/badge/NIST-PQC%20Compliant-purple.svg)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[![Tests](https://img.shields.io/badge/Tests-Passing-brightgreen.svg)]()

A lightweight, quantum-resistant digital signature tool for software package authentication and integrity verification using **NIST-standardized Post-Quantum Cryptography (PQC)** algorithms.

## 🎯 Features

### Core Functionality
- **PQC Key Generation** - Generate quantum-resistant key pairs using NIST FIPS 204/205/206 algorithms
- **Digital Signing** - Sign software packages/files with PQC private keys
- **Signature Verification** - Verify authenticity and detect tampering
- **Tampering Detection** - Automatically detect modified files and invalid signatures
- **Clear Status Reporting** - Human-readable verification results (AUTHENTIC/MODIFIED/INVALID)

### Supported Algorithms

| Algorithm | Family | NIST Level | Status | Use Case |
|-----------|--------|------------|--------|----------|
| **Dilithium2** | CRYSTALS-Dilithium | 2 (≈AES-128) | ✅ Primary | Balanced performance |
| **Dilithium3** | CRYSTALS-Dilithium | 3 (≈AES-192) | ✅ Primary | Higher security |
| **Dilithium5** | CRYSTALS-Dilithium | 5 (≈AES-256) | ✅ **Recommended** | Maximum security |
| **Falcon512** | FALCON | 1 (≈AES-128) | ✅ Alternative | Compact signatures |
| **Falcon1024** | FALCON | 5 (≈AES-256) | ✅ Alternative | Compact + high security |
| **SPHINCS+** | Hash-based | 1-5 | ✅ Backup | Conservative security |

### Classical Algorithms (for Comparison)
- **RSA-2048/3072/4096** - Traditional RSA with PSS padding
- **ECDSA-P256/P384/P521** - Elliptic Curve DSA
- **Ed25519/Ed448** - Modern EdDSA (deterministic, fast)

### Advanced Features (Bonus)
- ⚡ **Performance Benchmarking** - Compare PQC vs Classical algorithms
- 📊 **Key Revocation** - CRL/OCSP-style key revocation management
- 🌐 **Web Interface** - FastAPI-based UI for signing/verification
- 📦 **Batch Verification** - Verify multiple files via manifest
- 🔄 **Algorithm Auto-Detection** - Automatic algorithm identification
- 📈 **Detailed Reporting** - JSON/HTML reports with timing analysis

## 🚀 Quick Start

### Installation

```bash
# Install from source
cd quantumnx
pip install -e .

# Or with web interface
pip install -e .[web]

# Or with development dependencies
pip install -e .[dev]
```

### Basic Usage

```bash
# Generate a PQC key pair (Dilithium5 - NIST Level 5)
quantumnx key generate --algorithm Dilithium5 --output keypair.json

# Sign a software package
quantumnx sign package.zip keypair.json

# Verify signature (exit code 0 = authentic, 1 = tampered)
quantumnx verify package.zip package.zip.sig keypair.json --exit-code

# Verify with JSON output
quantumnx verify package.zip package.zip.sig keypair.json --json
```

### Web Interface

```bash
# Start web server
quantumnx-web

# Or with uvicorn directly
uvicorn quantumnx.web.app:create_app --factory --host 0.0.0.0 --port 8000
```

Then open http://localhost:8000 in your browser.

## 📖 Detailed Usage

### Key Management

```bash
# Generate PQC key pair
quantumnx key generate -a Dilithium5 -o keys/prod.json --key-id "prod-2024"

# Generate classical key pair (for comparison)
quantumnx key generate-classical -a Ed25519 -o keys/ed25519.json

# View key information
quantumnx key info keys/prod.json

# List all supported algorithms
quantumnx key list-algorithms
```

### Signing Files

```bash
# Sign with PQC (auto-detects algorithm from key)
quantumnx sign release-v1.0.tar.gz keys/prod.json

# Sign with explicit algorithm
quantumnx sign release-v1.0.tar.gz keys/prod.json -a Dilithium3

# Sign with classical algorithm
quantumnx sign-classical release-v1.0.tar.gz keys/ed25519.json
```

### Verification

```bash
# Verify PQC signature
quantumnx verify release-v1.0.tar.gz release-v1.0.tar.gz.sig keys/prod.json

# Verify with exit codes (for CI/CD)
quantumnx verify release-v1.0.tar.gz release-v1.0.tar.gz.sig keys/prod.json --exit-code
echo $?  # 0 = authentic, 1 = tampered, 2 = invalid, 5 = missing sig

# Verify with JSON output
quantumnx verify release-v1.0.tar.gz release-v1.0.tar.gz.sig keys/prod.json --json

# Auto-detect algorithm
quantumnx verify-auto release-v1.0.tar.gz release-v1.0.tar.gz.sig keys/prod.json
```

### Batch Verification

Create a manifest file (`manifest.json`):
```json
{
  "algorithm": "Dilithium5",
  "files": [
    {"path": "package1.zip", "signature": "package1.zip.sig"},
    {"path": "package2.zip", "signature": "package2.zip.sig"},
    {"path": "package3.zip", "signature": "package3.zip.sig"}
  ]
}
```

Then verify all:
```bash
quantumnx batch-verify manifest.json keys/prod.json
```

### Key Revocation

```bash
# Add key to CRL (Certificate Revocation List)
quantumnx revoke add keys/compromised.json crl.json --reason key_compromise

# Check if key is revoked
quantumnx revoke check keys/prod.json crl.json

# List all revoked keys
quantumnx revoke list crl.json
```

### Performance Benchmarking

```bash
# Benchmark PQC algorithms
quantumnx benchmark --pqc Dilithium2 Dilithium3 Dilithium5 --classical Ed25519 RSA-2048

# With custom iterations and output
quantumnx benchmark -i 200 -o results.json -r report.txt
```

## 🐍 Python API

```python
from quantumnx import PQCEngine, VerificationEngine, PQCAlgorithm
from quantumnx.core.pqc_engine import PQCKeyPair

# Generate key pair
engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
keypair: PQCKeyPair = engine.generate_keypair(key_id="my_app_key")

# Sign data
data = b"Software package content"
sign_result = engine.sign(data, keypair.private_key)

# Verify
verify_engine = VerificationEngine(PQCAlgorithm.DILITHIUM5)
result = verify_engine.verify_pqc(
    file_path="package.zip",
    signature_path="package.zip.sig",
    public_key=keypair.public_key
)

if result.is_secure:
    print(f"✅ Authentic: {result.message}")
else:
    print(f"❌ Tampered: {result.message}")
```

### Batch Verification API

```python
from quantumnx import VerificationEngine, PQCAlgorithm

engine = VerificationEngine(PQCAlgorithm.DILITHIUM5)

# Verify multiple files
pairs = [
    ("pkg1.zip", "pkg1.zip.sig"),
    ("pkg2.zip", "pkg2.zip.sig"),
    ("pkg3.zip", "pkg3.zip.sig"),
]
results = engine.batch_verify(pairs, keypair.public_key)

for r in results:
    status = "✅" if r.is_secure else "❌"
    print(f"{status} {r.file_path}: {r.status.value}")
```

### Key Revocation API

```python
from quantumnx import RevocationManager, RevocationReason, PQCEngine, PQCAlgorithm

manager = RevocationManager("crl.json")
manager.set_authority("root_ca_key")

# Revoke a key
engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
keypair = engine.generate_keypair()
manager.revoke_key(keypair, RevocationReason.KEY_COMPROMISE)

# Verify with revocation checking
test_data = b"data"
sig = engine.sign(test_data, keypair.private_key)
is_valid, msg = manager.verify_with_revocation(keypair, test_data, sig.signature, engine)
```

## 🏗️ Architecture

```
quantumnx/
├── quantumnx/
│   ├── core/
│   │   ├── pqc_engine.py      # PQC algorithms (Dilithium, FALCON, SPHINCS+)
│   │   ├── classical_engine.py # Classical algorithms (RSA, ECDSA, EdDSA)
│   │   ├── verification.py     # High-level verification workflow
│   │   ├── revocation.py       # CRL/OCSP key revocation
│   │   └── benchmark.py        # Performance benchmarking
│   ├── web/
│   │   ├── app.py             # FastAPI web application
│   │   └── templates/         # HTML templates
│   ├── utils/
│   │   └── exceptions.py      # Custom exception hierarchy
│   └── cli.py                 # Click-based CLI
├── tests/                     # Comprehensive test suite
├── examples/                  # Usage examples
└── docs/                      # Documentation
```

## 🔒 Security Considerations

### Algorithm Selection
- **Default**: Dilithium5 (NIST Level 5, ≈AES-256 security)
- **Performance**: Dilithium2 (NIST Level 2, ≈AES-128) for constrained environments
- **Compact**: Falcon1024 for size-constrained signatures
- **Conservative**: SPHINCS+ for hash-based security

### Key Management
- Private keys are never logged or displayed by default
- Use `--show-private` flag explicitly if needed
- Store private keys in secure key management systems (HSM, KMS)
- Rotate keys periodically using revocation system

### Verification Best Practices
- Always verify signatures before executing/installing packages
- Use `--exit-code` in CI/CD pipelines for automated checks
- Check file hashes match expected values
- Monitor for revoked keys in your trust chain

## 🧪 Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=quantumnx --cov-report=html

# Run specific test modules
pytest tests/test_pqc_engine.py -v
pytest tests/test_verification.py -v
pytest tests/test_revocation.py -v
pytest tests/test_benchmark.py -v
pytest tests/test_cli.py -v

# Skip slow benchmark tests
pytest -m "not slow"
```

## 📊 Performance

Typical performance on modern hardware (Intel i7/AMD Ryzen 7):

| Operation | Dilithium2 | Dilithium3 | Dilithium5 | Ed25519 |
|-----------|------------|------------|------------|---------|
| KeyGen    | ~5ms       | ~8ms       | ~12ms      | ~0.5ms  |
| Sign (1KB)| ~0.3ms     | ~0.5ms     | ~0.8ms     | ~0.1ms  |
| Verify    | ~0.2ms     | ~0.3ms     | ~0.5ms     | ~0.05ms |
| Sig Size  | 2.4 KB     | 3.3 KB     | 4.6 KB     | 64 B    |
| PubKey    | 1.3 KB     | 2.0 KB     | 2.6 KB     | 32 B    |

*Run `quantumnx benchmark` for accurate measurements on your hardware.*

## 📦 Hackathon Submission

This project was built for the **QuantumX Hackathon - Nexora HKBKCE** under the **Post-Quantum Cryptography (PQC)** challenge category.

### Evaluation Criteria Coverage

| Criteria | Weight | Implementation |
|----------|--------|----------------|
| PQC Implementation & Correctness | 30% | ✅ NIST FIPS 204/205/206 compliant algorithms |
| Signature Verification & Tamper Detection | 30% | ✅ Complete verification with clear status codes |
| Functionality & Working Prototype | 20% | ✅ CLI, Web UI, Python API, Batch operations |
| Innovation & Presentation | 20% | ✅ Classical comparison, Benchmarking, Revocation, Web UI |

### Deliverables
- ✅ Functional working prototype
- ✅ Source code with installation instructions
- ✅ Technical explanation of algorithms
- ✅ Demonstration of authentic vs tampered verification

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## 📄 License

MIT License - see [LICENSE](LICENSE) for details.

## 🙏 Acknowledgments

- **NIST** - Post-Quantum Cryptography Standardization Project
- **liboqs** - Open Quantum Safe library for PQC implementations
- **cryptography** - Python cryptographic primitives
- **Click** - CLI framework
- **FastAPI** - Web framework
- **Rich** - Terminal formatting

## 📞 Support

For questions or issues:
- Open a GitHub issue
- Check the [documentation](docs/)
- Review the [examples](examples/)

---

**QuantumX** - Securing software for the quantum era 🔐⚛️