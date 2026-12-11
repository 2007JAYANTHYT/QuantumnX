#!/usr/bin/env python3
"""
Algorithm Comparison Example

Compares PQC vs Classical algorithms for key sizes, signature sizes, and performance.
"""

from quantumnx import PQCEngine, ClassicalEngine, BenchmarkEngine
from quantumnx.core.pqc_engine import PQCAlgorithm
from quantumnx.core.classical_engine import ClassicalAlgorithm
from rich.console import Console
from rich.table import Table

console = Console()


def compare_key_signature_sizes():
    """Compare key and signature sizes across algorithms."""
    print("\n" + "=" * 70)
    print("KEY & SIGNATURE SIZE COMPARISON")
    print("=" * 70)

    table = Table(title="Algorithm Key/Signature Sizes")
    table.add_column("Algorithm", style="cyan")
    table.add_column("Type", style="green")
    table.add_column("NIST Level", justify="center")
    table.add_column("Public Key", justify="right")
    table.add_column("Private Key", justify="right")
    table.add_column("Signature", justify="right")

    # PQC Algorithms
    pqc_algorithms = [
        PQCAlgorithm.DILITHIUM2,
        PQCAlgorithm.DILITHIUM3,
        PQCAlgorithm.DILITHIUM5,
        PQCAlgorithm.FALCON512,
        PQCAlgorithm.FALCON1024,
    ]

    for alg in pqc_algorithms:
        try:
            engine = PQCEngine(alg)
            spec = PQCEngine.get_algorithm_spec(alg)
            keypair = engine.generate_keypair()

            table.add_row(
                alg.value,
                "PQC (Dilithium)" if alg.is_dilithium else "PQC (FALCON)",
                str(alg.nist_level),
                f"{spec.get('pk', len(keypair.public_key))} B",
                f"{spec.get('sk', len(keypair.private_key))} B",
                f"{spec.get('sig', 0)} B",
            )
        except Exception as e:
            table.add_row(alg.value, "PQC", str(alg.nist_level), "N/A", "N/A", "N/A")

    # Classical Algorithms
    classical_algorithms = [
        ClassicalAlgorithm.RSA_2048,
        ClassicalAlgorithm.RSA_3072,
        ClassicalAlgorithm.ECDSA_P256,
        ClassicalAlgorithm.ED25519,
        ClassicalAlgorithm.ED448,
    ]

    for alg in classical_algorithms:
        try:
            engine = ClassicalEngine(alg)
            spec = ClassicalEngine.get_algorithm_spec(alg)
            keypair = engine.generate_keypair()

            table.add_row(
                alg.value,
                "Classical",
                str(alg.nist_level),
                f"{len(keypair.public_key)} B",
                f"{len(keypair.private_key)} B",
                f"{spec.get('sig', spec.get('sig_max', 0))} B",
            )
        except Exception as e:
            table.add_row(alg.value, "Classical", str(alg.nist_level), "N/A", "N/A", "N/A")

    console.print(table)


def run_performance_benchmark():
    """Run performance benchmark comparison."""
    print("\n" + "=" * 70)
    print("PERFORMANCE BENCHMARK")
    print("=" * 70)

    engine = BenchmarkEngine(iterations=50, warmup_iterations=5)

    pqc_algs = [PQCAlgorithm.DILITHIUM2, PQCAlgorithm.DILITHIUM3, PQCAlgorithm.DILITHIUM5]
    classical_algs = [ClassicalAlgorithm.ED25519, ClassicalAlgorithm.RSA_2048, ClassicalAlgorithm.ECDSA_P256]

    print("Running benchmarks (this may take a minute)...")
    results = engine.run_full_benchmark(pqc_algs, classical_algs)

    # Print comparison report
    report = engine.generate_comparison_report(results)
    console.print(report)

    return results


def demonstrate_signing_performance():
    """Show signing performance for different data sizes."""
    print("\n" + "=" * 70)
    print("SIGNING PERFORMANCE BY DATA SIZE")
    print("=" * 70)

    from quantumnx import PQCEngine, ClassicalEngine
    from quantumnx.core.pqc_engine import PQCAlgorithm
    from quantumnx.core.classical_engine import ClassicalAlgorithm
    import time

    pqc_engine = PQCEngine(PQCAlgorithm.DILITHIUM5)
    classical_engine = ClassicalEngine(ClassicalAlgorithm.ED25519)

    pqc_kp = pqc_engine.generate_keypair()
    classical_kp = classical_engine.generate_keypair()

    sizes = [32, 256, 1024, 4096, 16384, 65536]

    table = Table(title="Signing Time vs Data Size (ms)")
    table.add_column("Data Size", justify="right")
    table.add_column("Dilithium5 (PQC)", justify="right")
    table.add_column("Ed25519 (Classical)", justify="right")
    table.add_column("Overhead", justify="right")

    for size in sizes:
        data = b"x" * size

        # PQC
        start = time.perf_counter()
        pqc_engine.sign(data, pqc_kp.private_key)
        pqc_time = (time.perf_counter() - start) * 1000

        # Classical
        start = time.perf_counter()
        classical_engine.sign(data, classical_kp.private_key)
        classical_time = (time.perf_counter() - start) * 1000

        overhead = pqc_time / classical_time if classical_time > 0 else 0

        table.add_row(
            f"{size:,} B",
            f"{pqc_time:.2f} ms",
            f"{classical_time:.2f} ms",
            f"{overhead:.1f}x",
        )

    console.print(table)


def main():
    console.print("[bold cyan]QuantumX - Algorithm Comparison[/bold cyan]")
    console.print("Comparing Post-Quantum vs Classical Cryptographic Algorithms\n")

    # Compare sizes
    compare_key_signature_sizes()

    # Performance benchmark
    try:
        run_performance_benchmark()
    except Exception as e:
        console.print(f"[yellow]Benchmark skipped: {e}[/yellow]")

    # Signing performance by size
    demonstrate_signing_performance()

    print("\n" + "=" * 70)
    print("SUMMARY")
    print("=" * 70)
    print("""
Key Observations:
1. PQC signatures are significantly larger (2-70x) than classical
2. PQC key generation is slower but still practical (<20ms)
3. PQC signing/verification is fast enough for most applications
4. Dilithium5 offers AES-256 equivalent security
5. Ed25519 remains the fastest for classical operations

Recommendations:
- Use Dilithium5 for maximum quantum resistance
- Use Dilithium2 for constrained environments (AES-128 equivalent)
- Consider Falcon1024 when signature size is critical
- Classical algorithms still faster but not quantum-resistant
""")


if __name__ == "__main__":
    main()