"""
QuantumX Web Application

FastAPI-based web interface for PQC file signing and verification.
"""

from __future__ import annotations

import base64
import json
import tempfile
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair, SignatureResult
from quantumnx.core.classical_engine import ClassicalEngine, ClassicalAlgorithm, ClassicalKeyPair
from quantumnx.core.verification import VerificationEngine, VerificationResult, VerificationStatus
from quantumnx.core.revocation import RevocationManager, RevocationReason
from quantumnx.utils.exceptions import QuantumXError


# Pydantic Models
class KeyGenerateRequest(BaseModel):
    algorithm: str = Field(default="Dilithium5", description="PQC algorithm")
    key_id: Optional[str] = Field(default=None, description="Custom key ID")


class KeyGenerateResponse(BaseModel):
    key_id: str
    algorithm: str
    public_key_b64: str
    private_key_b64: str
    public_key_size: int
    private_key_size: int


class SignRequest(BaseModel):
    algorithm: str = Field(default="Dilithium5", description="PQC algorithm")
    private_key_b64: str = Field(description="Base64 encoded private key")


class SignResponse(BaseModel):
    success: bool
    algorithm: str
    signature_b64: str
    signature_size: int
    signing_time_ms: float
    message: str


class VerifyRequest(BaseModel):
    algorithm: str = Field(default="Dilithium5", description="PQC algorithm")
    public_key_b64: str = Field(description="Base64 encoded public key")
    signature_b64: str = Field(description="Base64 encoded signature")


class VerifyResponse(BaseModel):
    success: bool
    status: str
    algorithm: str
    message: str
    file_hash: str
    verification_time_ms: float


class BenchmarkRequest(BaseModel):
    pqc_algorithms: list[str] = Field(default=["Dilithium2", "Dilithium3", "Dilithium5"])
    classical_algorithms: list[str] = Field(default=["Ed25519", "RSA-2048"])
    iterations: int = Field(default=50, ge=10, le=1000)


# Create FastAPI app
def create_app() -> FastAPI:
    app = FastAPI(
        title="QuantumX Web Interface",
        description="Post-Quantum Cryptography Software Package Verification Tool",
        version="1.0.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
    )

    # Templates
    templates_dir = Path(__file__).parent / "templates"
    templates_dir.mkdir(exist_ok=True)
    templates = Jinja2Templates(directory=str(templates_dir))

    # Static files
    static_dir = Path(__file__).parent / "static"
    static_dir.mkdir(exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    # =========================================================================
    # Web UI Routes
    # =========================================================================

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        """Main dashboard."""
        return templates.TemplateResponse("index.html", {"request": request})

    @app.get("/keys", response_class=HTMLResponse)
    async def keys_page(request: Request):
        """Key management page."""
        return templates.TemplateResponse("keys.html", {"request": request})

    @app.get("/sign", response_class=HTMLResponse)
    async def sign_page(request: Request):
        """File signing page."""
        return templates.TemplateResponse("sign.html", {"request": request})

    @app.get("/verify", response_class=HTMLResponse)
    async def verify_page(request: Request):
        """File verification page."""
        return templates.TemplateResponse("verify.html", {"request": request})

    @app.get("/benchmark", response_class=HTMLResponse)
    async def benchmark_page(request: Request):
        """Benchmark page."""
        return templates.TemplateResponse("benchmark.html", {"request": request})

    # =========================================================================
    # API Routes - Key Management
    # =========================================================================

    @app.post("/api/keys/generate", response_model=KeyGenerateResponse)
    async def api_generate_key(request: KeyGenerateRequest):
        """Generate a new PQC key pair."""
        try:
            algorithm = PQCAlgorithm(request.algorithm)
            engine = PQCEngine(algorithm)
            keypair = engine.generate_keypair(key_id=request.key_id)

            return KeyGenerateResponse(
                key_id=keypair.key_id,
                algorithm=keypair.algorithm.value,
                public_key_b64=keypair.public_key_b64,
                private_key_b64=keypair.private_key_b64,
                public_key_size=len(keypair.public_key),
                private_key_size=len(keypair.private_key),
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid algorithm: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/keys/generate-classical")
    async def api_generate_classical_key(request: KeyGenerateRequest):
        """Generate a new classical key pair."""
        try:
            algorithm = ClassicalAlgorithm(request.algorithm)
            engine = ClassicalEngine(algorithm)
            keypair = engine.generate_keypair(key_id=request.key_id)

            return {
                "key_id": keypair.key_id,
                "algorithm": keypair.algorithm.value,
                "public_key_b64": keypair.public_key_b64,
                "private_key_b64": keypair.private_key_b64,
                "public_key_size": len(keypair.public_key),
                "private_key_size": len(keypair.private_key),
            }
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid algorithm: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.get("/api/algorithms")
    async def api_list_algorithms():
        """List all supported algorithms."""
        pqc_algs = []
        for alg in PQCAlgorithm:
            try:
                spec = PQCEngine.get_algorithm_spec(alg)
                pqc_algs.append({
                    "name": alg.value,
                    "nist_level": alg.nist_level,
                    "type": "Dilithium" if alg.is_dilithium else ("FALCON" if alg.is_falcon else "SPHINCS+"),
                    "recommended": alg.recommended,
                    "public_key_size": spec.get("pk", 0),
                    "private_key_size": spec.get("sk", 0),
                    "signature_size": spec.get("sig", 0),
                })
            except Exception:
                pass

        classical_algs = []
        for alg in ClassicalAlgorithm:
            spec = ClassicalEngine.get_algorithm_spec(alg)
            classical_algs.append({
                "name": alg.value,
                "nist_level": alg.nist_level,
                "type": "RSA" if alg.is_rsa else ("ECDSA" if alg.is_ecdsa else "EdDSA"),
                "public_key_size": spec.get("pk", spec.get("pk_min", 0)),
                "private_key_size": spec.get("sk", spec.get("sk_min", 0)),
                "signature_size": spec.get("sig", spec.get("sig_max", 0)),
            })

        return {"pqc": pqc_algs, "classical": classical_algs}

    # =========================================================================
    # API Routes - Signing
    # =========================================================================

    @app.post("/api/sign", response_model=SignResponse)
    async def api_sign(
        file: UploadFile = File(...),
        algorithm: str = Form(default="Dilithium5"),
        private_key_b64: str = Form(...),
    ):
        """Sign an uploaded file."""
        try:
            alg = PQCAlgorithm(algorithm)
            engine = PQCEngine(alg)

            # Read file
            file_data = await file.read()

            # Decode private key
            private_key = base64.b64decode(private_key_b64)

            # Sign
            result = engine.sign(file_data, private_key)

            if not result.success or result.signature is None:
                raise HTTPException(status_code=400, detail="Signing failed")

            return SignResponse(
                success=True,
                algorithm=result.algorithm.value,
                signature_b64=result.signature_b64,
                signature_size=result.signature_size,
                signing_time_ms=result.signing_time_ms,
                message=result.message,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid algorithm: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/sign-classical")
    async def api_sign_classical(
        file: UploadFile = File(...),
        algorithm: str = Form(default="Ed25519"),
        private_key_b64: str = Form(...),
    ):
        """Sign an uploaded file with classical algorithm."""
        try:
            alg = ClassicalAlgorithm(algorithm)
            engine = ClassicalEngine(alg)

            file_data = await file.read()
            private_key = base64.b64decode(private_key_b64)

            result = engine.sign(file_data, private_key)

            if not result.success or result.signature is None:
                raise HTTPException(status_code=400, detail="Signing failed")

            return {
                "success": True,
                "algorithm": result.algorithm.value,
                "signature_b64": result.signature_b64,
                "signature_size": result.signature_size,
                "signing_time_ms": result.signing_time_ms,
                "message": result.message,
            }
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid algorithm: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    # =========================================================================
    # API Routes - Verification
    # =========================================================================

    @app.post("/api/verify", response_model=VerifyResponse)
    async def api_verify(
        file: UploadFile = File(...),
        algorithm: str = Form(default="Dilithium5"),
        public_key_b64: str = Form(...),
        signature_b64: str = Form(...),
    ):
        """Verify an uploaded file against signature."""
        try:
            alg = PQCAlgorithm(algorithm)
            engine = VerificationEngine(pqc_algorithm=alg)

            file_data = await file.read()
            public_key = base64.b64decode(public_key_b64)
            signature = base64.b64decode(signature_b64)

            # Compute file hash
            import hashlib
            file_hash = hashlib.sha256(file_data).hexdigest()

            # Verify
            result = engine.pqc_engine.verify(file_data, signature, public_key)

            return VerifyResponse(
                success=result.success,
                status=VerificationStatus.AUTHENTIC.value if result.success else VerificationStatus.MODIFIED.value,
                algorithm=result.algorithm.value,
                message=result.message,
                file_hash=file_hash,
                verification_time_ms=result.verification_time_ms,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid algorithm: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    @app.post("/api/verify-classical")
    async def api_verify_classical(
        file: UploadFile = File(...),
        algorithm: str = Form(default="Ed25519"),
        public_key_b64: str = Form(...),
        signature_b64: str = Form(...),
    ):
        """Verify an uploaded file with classical algorithm."""
        try:
            alg = ClassicalAlgorithm(algorithm)
            engine = VerificationEngine(classical_algorithm=alg)

            file_data = await file.read()
            public_key = base64.b64decode(public_key_b64)
            signature = base64.b64decode(signature_b64)

            import hashlib
            file_hash = hashlib.sha256(file_data).hexdigest()

            result = engine.classical_engine.verify(file_data, signature, public_key)

            return {
                "success": result.success,
                "status": VerificationStatus.AUTHENTIC.value if result.success else VerificationStatus.MODIFIED.value,
                "algorithm": result.algorithm.value,
                "message": result.message,
                "file_hash": file_hash,
                "verification_time_ms": result.verification_time_ms,
            }
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid algorithm: {e}")
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    # =========================================================================
    # API Routes - Batch Verification
    # =========================================================================

    @app.post("/api/verify/batch")
    async def api_batch_verify(
        files: list[UploadFile] = File(...),
        signatures: list[UploadFile] = File(...),
        algorithm: str = Form(default="Dilithium5"),
        public_key_b64: str = Form(...),
    ):
        """Verify multiple files in batch."""
        try:
            if len(files) != len(signatures):
                raise HTTPException(status_code=400, detail="Number of files and signatures must match")

            alg = PQCAlgorithm(algorithm)
            engine = VerificationEngine(pqc_algorithm=alg)
            public_key = base64.b64decode(public_key_b64)

            results = []
            for file, sig_file in zip(files, signatures):
                file_data = await file.read()
                sig_data = await sig_file.read()

                import hashlib
                file_hash = hashlib.sha256(file_data).hexdigest()

                result = engine.pqc_engine.verify(file_data, sig_data, public_key)

                results.append({
                    "filename": file.filename,
                    "success": result.success,
                    "status": VerificationStatus.AUTHENTIC.value if result.success else VerificationStatus.MODIFIED.value,
                    "file_hash": file_hash,
                    "verification_time_ms": result.verification_time_ms,
                    "message": result.message,
                })

            return {
                "total": len(results),
                "authentic": sum(1 for r in results if r["success"]),
                "tampered": sum(1 for r in results if not r["success"]),
                "results": results,
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    # =========================================================================
    # API Routes - Benchmarking
    # =========================================================================

    @app.post("/api/benchmark")
    async def api_benchmark(request: BenchmarkRequest):
        """Run performance benchmarks."""
        try:
            pqc_algs = [PQCAlgorithm(a) for a in request.pqc_algorithms]
            classical_algs = [ClassicalAlgorithm(a) for a in request.classical_algorithms]

            engine = BenchmarkEngine(iterations=request.iterations)

            # Run benchmark (this may take a while)
            results = engine.run_full_benchmark(pqc_algs, classical_algs)

            return {
                "iterations": request.iterations,
                "results": {name: bench.to_dict() for name, bench in results.items()},
                "report": engine.generate_comparison_report(results),
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    # =========================================================================
    # API Routes - Revocation
    # =========================================================================

    @app.post("/api/revocation/check")
    async def api_revocation_check(
        public_key_b64: str = Form(...),
        algorithm: str = Form(default="Dilithium5"),
        crl_data: str = Form(...),  # JSON CRL data
    ):
        """Check if a key is revoked."""
        try:
            alg = PQCAlgorithm(algorithm)
            public_key = base64.b64decode(public_key_b64)

            # Create temporary keypair for checking
            keypair = PQCKeyPair(
                algorithm=alg,
                public_key=public_key,
                private_key=b"",  # Not needed for revocation check
            )

            manager = RevocationManager()
            # Import CRL from provided data
            import json
            crl_json = json.loads(crl_data)
            for entry_data in crl_json.get("revoked_keys", []):
                from quantumnx.core.revocation import RevokedKeyEntry
                entry = RevokedKeyEntry.from_dict(entry_data)
                manager._revoked_keys[entry.key_id] = entry

            is_revoked = manager.is_revoked(keypair)

            return {
                "revoked": is_revoked,
                "key_id": keypair.key_id,
            }
        except Exception as e:
            raise HTTPException(status_code=500, detail=str(e))

    # =========================================================================
    # Health Check
    # =========================================================================

    @app.get("/api/health")
    async def health_check():
        """Health check endpoint."""
        return {
            "status": "healthy",
            "version": "1.0.0",
            "timestamp": time.time(),
        }

    return app


# For direct execution
if __name__ == "__main__":
    import uvicorn
    app = create_app()
    uvicorn.run(app, host="0.0.0.0", port=8000)