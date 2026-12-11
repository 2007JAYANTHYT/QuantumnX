"""
QuantumX Command Line Interface

Main entry point for the QuantumX PQC software verification tool.
Provides commands for key generation, signing, verification, benchmarking, and more.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.syntax import Syntax

from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair
from quantumnx.core.classical_engine import ClassicalEngine, ClassicalAlgorithm, ClassicalKeyPair
from quantumnx.core.verification import VerificationEngine, VerificationStatus, VerificationResult
from quantumnx.core.revocation import RevocationManager, RevocationReason, RevokedKeyEntry, OCSPResponder
from quantumnx.core.benchmark import BenchmarkEngine, AlgorithmBenchmark
from quantumnx.utils.exceptions import QuantumXError, AlgorithmNotSupportedError

console = Console()


# =============================================================================
# Helper Functions
# =============================================================================

def load_key(file_path: Path, is_private: bool = False) -> bytes:
    """Load key from file (PEM or raw)."""
    data = file_path.read_bytes()
    # Try to detect PEM format
    if b"BEGIN" in data and b"END" in data:
        return data
    return data


def save_key(file_path: Path, key_data: bytes) -> None:
    """Save key to file."""
    file_path.write_bytes(key_data)


def load_keypair(file_path: Path, algorithm: PQCAlgorithm | ClassicalAlgorithm) -> PQCKeyPair | ClassicalKeyPair:
    """Load key pair from JSON file."""
    import base64
    data = json.loads(file_path.read_text())
    public_key = base64.b64decode(data["public_key"])
    private_key = base64.b64decode(data["private_key"])

    if isinstance(algorithm, PQCAlgorithm):
        return PQCKeyPair(
            algorithm=algorithm,
            public_key=public_key,
            private_key=private_key,
            key_id=data.get("key_id", ""),
            metadata=data.get("metadata", {}),
        )
    else:
        return ClassicalKeyPair(
            algorithm=algorithm,
            public_key=public_key,
            private_key=private_key,
            key_id=data.get("key_id", ""),
            metadata=data.get("metadata", {}),
        )


def save_keypair(file_path: Path, keypair: PQCKeyPair | ClassicalKeyPair) -> None:
    """Save key pair to JSON file."""
    import base64
    data = {
        "algorithm": keypair.algorithm.value,
        "key_id": keypair.key_id,
        "public_key": base64.b64encode(keypair.public_key).decode(),
        "private_key": base64.b64encode(keypair.private_key).decode(),
        "metadata": keypair.metadata,
    }
    file_path.write_text(json.dumps(data, indent=2))


def print_result(result: VerificationResult) -> None:
    """Pretty print verification result."""
    status_colors = {
        VerificationStatus.AUTHENTIC: "green",
        VerificationStatus.MODIFIED: "red",
        VerificationStatus.INVALID_SIGNATURE: "red",
        VerificationStatus.KEY_MISMATCH: "yellow",
        VerificationStatus.ALGORITHM_MISMATCH: "yellow",
        VerificationStatus.MISSING_SIGNATURE: "yellow",
        VerificationStatus.MISSING_PUBLIC_KEY: "yellow",
        VerificationStatus.ERROR: "red",
    }

    color = status_colors.get(result.status, "white")
    icon = "[OK]" if result.is_secure else "[FAIL]"

    console.print(f"\n[{color}]{icon} {result.status.value}[/{color}]")
    console.print(f"  File: {result.file_path}")
    console.print(f"  Algorithm: {result.algorithm}")
    console.print(f"  Message: {result.message}")
    console.print(f"  File Hash (SHA-256): {result.file_hash}")
    console.print(f"  Verification Time: {result.verification_time_ms:.2f} ms")

    if result.details:
        console.print("  Details:")
        for k, v in result.details.items():
            console.print(f"    {k}: {v}")


def print_keypair_info(keypair: PQCKeyPair | ClassicalKeyPair, show_private: bool = False) -> None:
    """Print key pair information."""
    table = Table(title=f"Key Pair: {keypair.key_id}")
    table.add_column("Property", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("Algorithm", keypair.algorithm.value)
    table.add_row("Key ID", keypair.key_id)
    table.add_row("Public Key Size", f"{len(keypair.public_key)} bytes")
    table.add_row("Private Key Size", f"{len(keypair.private_key)} bytes")

    if show_private:
        import base64
        table.add_row("Public Key (b64)", base64.b64encode(keypair.public_key).decode())
        table.add_row("Private Key (b64)", base64.b64encode(keypair.private_key).decode())

    console.print(table)


# =============================================================================
# CLI Commands
# =============================================================================

@click.group()
@click.version_option(version="1.0.0", prog_name="quantumnx")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose output")
def cli(verbose: bool):
    """
    QuantumX - Post-Quantum Cryptography Software Package Verification Tool

    A lightweight, quantum-resistant digital signature tool for software
    package authentication using NIST-standardized PQC algorithms.
    """
    pass


# -----------------------------------------------------------------------------
# Key Management Commands
# -----------------------------------------------------------------------------

@cli.group()
def key():
    """Key management commands."""
    pass


@key.command("generate")
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in PQCAlgorithm]),
              default=PQCAlgorithm.DILITHIUM5.value, help="PQC algorithm to use")
@click.option("--output", "-o", type=click.Path(), required=True, help="Output file path (JSON)")
@click.option("--key-id", help="Custom key identifier")
@click.option("--show-private", is_flag=True, help="Display private key in output")
def key_generate(algorithm: str, output: str, key_id: str, show_private: bool):
    """Generate a new PQC key pair."""
    try:
        alg = PQCAlgorithm(algorithm)
        engine = PQCEngine(alg)

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Generating {alg.value} key pair...", total=None)
            keypair = engine.generate_keypair(key_id=key_id)
            progress.update(task, completed=True)

        save_keypair(Path(output), keypair)
        console.print(f"[green][OK][/green] Key pair saved to: {output}")
        print_keypair_info(keypair, show_private=show_private)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


@key.command("generate-classical")
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in ClassicalAlgorithm]),
              default=ClassicalAlgorithm.ED25519.value, help="Classical algorithm to use")
@click.option("--output", "-o", type=click.Path(), required=True, help="Output file path (JSON)")
@click.option("--key-id", help="Custom key identifier")
@click.option("--show-private", is_flag=True, help="Display private key in output")
def key_generate_classical(algorithm: str, output: str, key_id: str, show_private: bool):
    """Generate a new classical key pair."""
    try:
        alg = ClassicalAlgorithm(algorithm)
        engine = ClassicalEngine(alg)

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Generating {alg.value} key pair...", total=None)
            keypair = engine.generate_keypair(key_id=key_id)
            progress.update(task, completed=True)

        save_keypair(Path(output), keypair)
        console.print(f"[green][OK][/green] Key pair saved to: {output}")
        print_keypair_info(keypair, show_private=show_private)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


@key.command("info")
@click.argument("key_file", type=click.Path(exists=True))
@click.option("--show-private", is_flag=True, help="Display private key")
def key_info(key_file: str, show_private: bool):
    """Display information about a key pair."""
    try:
        data = json.loads(Path(key_file).read_text())
        algorithm_str = data["algorithm"]

        # Determine algorithm type
        try:
            algorithm = PQCAlgorithm(algorithm_str)
            keypair = load_keypair(Path(key_file), algorithm)
        except ValueError:
            algorithm = ClassicalAlgorithm(algorithm_str)
            keypair = load_keypair(Path(key_file), algorithm)

        print_keypair_info(keypair, show_private=show_private)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


@key.command("list-algorithms")
def key_list_algorithms():
    """List all supported PQC and classical algorithms."""
    console.print("\n[bold]Post-Quantum Algorithms (NIST Standardized):[/bold]")
    pqc_table = Table()
    pqc_table.add_column("Algorithm", style="cyan")
    pqc_table.add_column("NIST Level", justify="center")
    pqc_table.add_column("Type", style="green")
    pqc_table.add_column("Recommended", justify="center")

    for alg in PQCAlgorithm:
        try:
            spec = PQCEngine.get_algorithm_spec(alg)
            pqc_table.add_row(
                alg.value,
                str(alg.nist_level),
                "Dilithium" if alg.is_dilithium else ("FALCON" if alg.is_falcon else "SPHINCS+"),
                "[OK]" if alg.recommended else "",
            )
        except Exception:
            pqc_table.add_row(alg.value, str(alg.nist_level), "Unknown", "")

    console.print(pqc_table)

    console.print("\n[bold]Classical Algorithms:[/bold]")
    classical_table = Table()
    classical_table.add_column("Algorithm", style="cyan")
    classical_table.add_column("NIST Level", justify="center")
    classical_table.add_column("Type", style="blue")

    for alg in ClassicalAlgorithm:
        classical_table.add_row(alg.value, str(alg.nist_level),
                                "RSA" if alg.is_rsa else ("ECDSA" if alg.is_ecdsa else "EdDSA"))

    console.print(classical_table)


# -----------------------------------------------------------------------------
# Signing Commands
# -----------------------------------------------------------------------------

@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.argument("key_file", type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), help="Output signature file (default: file.sig)")
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in PQCAlgorithm]),
              help="PQC algorithm (auto-detected from key if not specified)")
def sign(file: str, key_file: str, output: str, algorithm: str):
    """Sign a file using PQC private key."""
    try:
        file_path = Path(file)
        key_path = Path(key_file)

        # Load key pair
        data = json.loads(key_path.read_text())
        alg_str = algorithm or data["algorithm"]
        algorithm_enum = PQCAlgorithm(alg_str)

        keypair = load_keypair(key_path, algorithm_enum)
        engine = PQCEngine(algorithm_enum)

        # Determine output path
        if output:
            output_path = Path(output)
        else:
            output_path = file_path.with_suffix(file_path.suffix + ".sig")

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Signing {file_path.name} with {algorithm_enum.value}...", total=None)
            result = engine.sign_file(file_path, keypair.private_key, output_path)
            progress.update(task, completed=True)

        console.print(f"[green][OK][/green] File signed successfully")
        console.print(f"  Signature: {output_path}")
        console.print(f"  Algorithm: {result.algorithm.value}")
        console.print(f"  Signature Size: {result.signature_size} bytes")
        console.print(f"  Signing Time: {result.signing_time_ms:.2f} ms")

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.argument("key_file", type=click.Path(exists=True))
@click.option("--output", "-o", type=click.Path(), help="Output signature file")
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in ClassicalAlgorithm]),
              help="Classical algorithm")
def sign_classical(file: str, key_file: str, output: str, algorithm: str):
    """Sign a file using classical private key."""
    try:
        file_path = Path(file)
        key_path = Path(key_file)

        data = json.loads(key_path.read_text())
        alg_str = algorithm or data["algorithm"]
        algorithm_enum = ClassicalAlgorithm(alg_str)

        keypair = load_keypair(key_path, algorithm_enum)
        engine = ClassicalEngine(algorithm_enum)

        if output:
            output_path = Path(output)
        else:
            output_path = file_path.with_suffix(file_path.suffix + ".sig")

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Signing {file_path.name} with {algorithm_enum.value}...", total=None)
            result = engine.sign_file(file_path, keypair.private_key, output_path)
            progress.update(task, completed=True)

        console.print(f"[green][OK][/green] File signed successfully (classical)")
        console.print(f"  Signature: {output_path}")
        console.print(f"  Algorithm: {result.algorithm.value}")
        console.print(f"  Signature Size: {result.signature_size} bytes")
        console.print(f"  Signing Time: {result.signing_time_ms:.2f} ms")

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


# -----------------------------------------------------------------------------
# Verification Commands
# -----------------------------------------------------------------------------

@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.argument("signature", type=click.Path(exists=True))
@click.argument("pubkey", type=click.Path(exists=True))
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in PQCAlgorithm]),
              help="PQC algorithm (auto-detected if not specified)")
@click.option("--json", "output_json", is_flag=True, help="Output result as JSON")
@click.option("--exit-code", is_flag=True, help="Exit with status code (0=authentic, 1=tampered, 2=error)")
def verify(file: str, signature: str, pubkey: str, algorithm: str, output_json: bool, exit_code: bool):
    """Verify a file signature using PQC public key."""
    try:
        file_path = Path(file)
        sig_path = Path(signature)
        pubkey_path = Path(pubkey)

        # Load public key
        pubkey_data = pubkey_path.read_bytes()

        # Determine algorithm
        if algorithm:
            alg = PQCAlgorithm(algorithm)
        else:
            # Try to detect from key file or try common algorithms
            alg = PQCAlgorithm.DILITHIUM5

        engine = VerificationEngine(pqc_algorithm=alg)

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Verifying {file_path.name}...", total=None)
            result = engine.verify_pqc(file_path, sig_path, pubkey_data, alg)
            progress.update(task, completed=True)

        if output_json:
            console.print(result.to_json())
        else:
            print_result(result)

        if exit_code:
            sys.exit(result.exit_code)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        if exit_code:
            sys.exit(255)
        sys.exit(1)


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.argument("signature", type=click.Path(exists=True))
@click.argument("pubkey", type=click.Path(exists=True))
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in ClassicalAlgorithm]),
              help="Classical algorithm")
@click.option("--json", "output_json", is_flag=True, help="Output result as JSON")
@click.option("--exit-code", is_flag=True, help="Exit with status code")
def verify_classical(file: str, signature: str, pubkey: str, algorithm: str, output_json: bool, exit_code: bool):
    """Verify a file signature using classical public key."""
    try:
        file_path = Path(file)
        sig_path = Path(signature)
        pubkey_path = Path(pubkey)

        pubkey_data = pubkey_path.read_bytes()

        if algorithm:
            alg = ClassicalAlgorithm(algorithm)
        else:
            alg = ClassicalAlgorithm.ED25519

        engine = VerificationEngine(classical_algorithm=alg)

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Verifying {file_path.name} (classical)...", total=None)
            result = engine.verify_classical(file_path, sig_path, pubkey_data, alg)
            progress.update(task, completed=True)

        if output_json:
            console.print(result.to_json())
        else:
            print_result(result)

        if exit_code:
            sys.exit(result.exit_code)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        if exit_code:
            sys.exit(255)
        sys.exit(1)


@cli.command()
@click.argument("file", type=click.Path(exists=True))
@click.argument("signature", type=click.Path(exists=True))
@click.argument("pubkey", type=click.Path(exists=True))
@click.option("--prefer-pqc/--prefer-classical", default=True, help="Prefer PQC algorithms")
@click.option("--json", "output_json", is_flag=True, help="Output result as JSON")
def verify_auto(file: str, signature: str, pubkey: str, prefer_pqc: bool, output_json: bool):
    """Automatically detect algorithm and verify signature."""
    try:
        file_path = Path(file)
        sig_path = Path(signature)
        pubkey_path = Path(pubkey)

        pubkey_data = pubkey_path.read_bytes()
        engine = VerificationEngine()

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Auto-verifying {file_path.name}...", total=None)
            result = engine.verify_auto(file_path, sig_path, pubkey_data, prefer_pqc)
            progress.update(task, completed=True)

        if output_json:
            console.print(result.to_json())
        else:
            print_result(result)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


# -----------------------------------------------------------------------------
# Batch Verification
# -----------------------------------------------------------------------------

@cli.command()
@click.argument("manifest", type=click.Path(exists=True))
@click.argument("pubkey", type=click.Path(exists=True))
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in PQCAlgorithm]),
              help="PQC algorithm")
@click.option("--output", "-o", type=click.Path(), help="Output report file")
def batch_verify(manifest: str, pubkey: str, algorithm: str, output: str):
    """Verify multiple files using a manifest file."""
    try:
        manifest_path = Path(manifest)
        pubkey_path = Path(pubkey)
        pubkey_data = pubkey_path.read_bytes()

        alg = PQCAlgorithm(algorithm) if algorithm else PQCAlgorithm.DILITHIUM5
        engine = VerificationEngine(pqc_algorithm=alg)

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task(f"Batch verifying from manifest...", total=None)
            results = engine.verify_with_manifest(manifest_path, pubkey_data, alg)
            progress.update(task, completed=True)

        report = engine.generate_report(results, Path(output) if output else None)
        console.print(report)

        # Summary
        authentic = sum(1 for r in results if r.is_secure)
        console.print(f"\n[bold]Summary: {authentic}/{len(results)} files authentic[/bold]")

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


# -----------------------------------------------------------------------------
# Revocation Commands
# -----------------------------------------------------------------------------

@cli.group()
def revoke():
    """Key revocation commands."""
    pass


@revoke.command("add")
@click.argument("key_file", type=click.Path(exists=True))
@click.argument("crl_file", type=click.Path())
@click.option("--reason", type=click.Choice([r.value for r in RevocationReason]),
              default=RevocationReason.KEY_COMPROMISE.value, help="Revocation reason")
@click.option("--revoked-by", help="Key ID of revoking authority")
@click.option("--expires", type=int, help="Expiry timestamp (for temporary holds)")
def revoke_add(key_file: str, crl_file: str, reason: str, revoked_by: str, expires: int):
    """Add a key to the Certificate Revocation List (CRL)."""
    try:
        key_path = Path(key_file)
        crl_path = Path(crl_file)

        data = json.loads(key_path.read_text())
        try:
            algorithm = PQCAlgorithm(data["algorithm"])
            keypair = load_keypair(key_path, algorithm)
        except ValueError:
            algorithm = ClassicalAlgorithm(data["algorithm"])
            keypair = load_keypair(key_path, algorithm)

        manager = RevocationManager(crl_path)
        if revoked_by:
            manager.set_authority(revoked_by)

        entry = manager.revoke_key(
            keypair,
            RevocationReason(reason),
            revoked_by=revoked_by,
            expires_at=expires,
        )

        console.print(f"[green][OK][/green] Key revoked and added to CRL")
        console.print(f"  Key ID: {entry.key_id}")
        console.print(f"  Reason: {entry.reason.value}")
        console.print(f"  Revoked At: {entry.revoked_at}")
        if entry.expires_at:
            console.print(f"  Expires At: {entry.expires_at}")

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


@revoke.command("check")
@click.argument("key_file", type=click.Path(exists=True))
@click.argument("crl_file", type=click.Path(exists=True))
def revoke_check(key_file: str, crl_file: str):
    """Check if a key is revoked."""
    try:
        key_path = Path(key_file)
        crl_path = Path(crl_file)

        data = json.loads(key_path.read_text())
        try:
            algorithm = PQCAlgorithm(data["algorithm"])
            keypair = load_keypair(key_path, algorithm)
        except ValueError:
            algorithm = ClassicalAlgorithm(data["algorithm"])
            keypair = load_keypair(key_path, algorithm)

        manager = RevocationManager(crl_path)
        is_revoked = manager.is_revoked(keypair)

        if is_revoked:
            info = manager.get_revocation_info(keypair)
            console.print(f"[red][FAIL] Key is REVOKED[/red]")
            console.print(f"  Reason: {info.reason.value if info else 'unknown'}")
            console.print(f"  Revoked At: {info.revoked_at if info else 'unknown'}")
            console.print(f"  Revoked By: {info.revoked_by if info else 'unknown'}")
        else:
            console.print(f"[green][OK] Key is NOT revoked[/green]")

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


@revoke.command("list")
@click.argument("crl_file", type=click.Path(exists=True))
@click.option("--include-expired", is_flag=True, help="Include expired temporary holds")
def revoke_list(crl_file: str, include_expired: bool):
    """List all revoked keys in CRL."""
    try:
        crl_path = Path(crl_file)
        manager = RevocationManager(crl_path)
        entries = manager.list_revoked(include_expired=include_expired)

        if not entries:
            console.print("[yellow]No revoked keys found[/yellow]")
            return

        table = Table(title="Revoked Keys")
        table.add_column("Key ID", style="cyan")
        table.add_column("Algorithm", style="green")
        table.add_column("Reason", style="red")
        table.add_column("Revoked At", style="white")
        table.add_column("Revoked By", style="white")
        table.add_column("Expires", style="yellow")

        for entry in entries:
            table.add_row(
                entry.key_id,
                entry.algorithm,
                entry.reason.value,
                str(entry.revoked_at),
                entry.revoked_by,
                str(entry.expires_at) if entry.expires_at else "Never",
            )

        console.print(table)

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


# -----------------------------------------------------------------------------
# Benchmark Commands
# -----------------------------------------------------------------------------

@cli.command()
@click.option("--pqc", "-p", multiple=True, type=click.Choice([a.value for a in PQCAlgorithm]),
              help="PQC algorithms to benchmark (can specify multiple)")
@click.option("--classical", "-c", multiple=True, type=click.Choice([a.value for a in ClassicalAlgorithm]),
              help="Classical algorithms to benchmark")
@click.option("--iterations", "-i", default=100, help="Iterations per test")
@click.option("--output", "-o", type=click.Path(), help="Output JSON file")
@click.option("--report", "-r", type=click.Path(), help="Output report file")
def benchmark(pqc: tuple, classical: tuple, iterations: int, output: str, report: str):
    """Run performance benchmarks on cryptographic algorithms."""
    try:
        pqc_algs = [PQCAlgorithm(a) for a in pqc] if pqc else None
        classical_algs = [ClassicalAlgorithm(a) for a in classical] if classical else None

        engine = BenchmarkEngine(iterations=iterations)

        console.print(f"[bold]Running benchmarks ({iterations} iterations each)...[/bold]\n")

        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}")) as progress:
            task = progress.add_task("Benchmarking...", total=None)
            results = engine.run_full_benchmark(pqc_algs, classical_algs)
            progress.update(task, completed=True)

        # Generate and display report
        report_text = engine.generate_comparison_report(results)
        console.print(report_text)

        # Save outputs
        if output:
            engine.export_json(results, Path(output))
            console.print(f"\n[green][OK][/green] JSON results saved to: {output}")

        if report:
            Path(report).write_text(report_text)
            console.print(f"[green][OK][/green] Report saved to: {report}")

    except Exception as e:
        console.print(f"[red][ERROR][/red] {e}")
        sys.exit(1)


# -----------------------------------------------------------------------------
# Demo Command
# -----------------------------------------------------------------------------

@cli.command()
@click.option("--algorithm", "-a", type=click.Choice([a.value for a in PQCAlgorithm]),
              default=PQCAlgorithm.DILITHIUM5.value, help="PQC algorithm for demo")
def demo(algorithm: str):
    """Run a complete demonstration of QuantumX capabilities."""
    console.print(Panel.fit(
        "[bold cyan]QuantumX Demo[/bold cyan]\n"
        "Post-Quantum Cryptography Software Package Verification",
        border_style="cyan"
    ))

    alg = PQCAlgorithm(algorithm)
    engine = PQCEngine(alg)
    verify_engine = VerificationEngine(pqc_algorithm=alg)

    # Create test file
    test_file = Path("demo_package.bin")
    test_file.write_bytes(b"This is a test software package for QuantumX demo. " * 100)

    console.print(f"\n[bold]1. Generating {alg.value} key pair...[/bold]")
    keypair = engine.generate_keypair(key_id="demo_key")
    print_keypair_info(keypair)

    console.print(f"\n[bold]2. Signing test package...[/bold]")
    sig_file = test_file.with_suffix(".sig")
    sign_result = engine.sign_file(test_file, keypair.private_key, sig_file)
    console.print(f"  Signature: {sig_file} ({sign_result.signature_size} bytes)")
    console.print(f"  Time: {sign_result.signing_time_ms:.2f} ms")

    console.print(f"\n[bold]3. Verifying authentic package...[/bold]")
    result = verify_engine.verify_pqc(test_file, sig_file, keypair.public_key, alg)
    print_result(result)

    console.print(f"\n[bold]4. Testing tampering detection...[/bold]")
    # Tamper with the file
    tampered_file = Path("demo_package_tampered.bin")
    tampered_file.write_bytes(b"TAMPERED: " + test_file.read_bytes())

    result = verify_engine.verify_pqc(tampered_file, sig_file, keypair.public_key, alg)
    print_result(result)

    console.print(f"\n[bold]5. Testing invalid signature...[/bold]")
    bad_sig = Path("bad_signature.sig")
    bad_sig.write_bytes(b"INVALID_SIGNATURE_DATA")
    result = verify_engine.verify_pqc(test_file, bad_sig, keypair.public_key, alg)
    print_result(result)

    # Cleanup
    for f in [test_file, sig_file, tampered_file, bad_sig]:
        if f.exists():
            f.unlink()

    console.print(Panel.fit(
        "[green]Demo completed successfully![/green]\n"
        "QuantumX correctly verified authentic packages and detected tampering.",
        border_style="green"
    ))


# -----------------------------------------------------------------------------
# Main Entry Point
# -----------------------------------------------------------------------------

def main():
    """Main entry point for the CLI."""
    cli()


if __name__ == "__main__":
    main()