"""
Benchmark Engine for QuantumX

Provides comprehensive performance benchmarking for PQC and classical algorithms:
- Key generation timing
- Signing/verification timing
- Signature size analysis
- Memory usage tracking
- Statistical analysis (mean, median, percentiles)
- Comparison reports
"""

from __future__ import annotations

import gc
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from quantumnx.core.pqc_engine import PQCEngine, PQCAlgorithm, PQCKeyPair, SignatureResult
from quantumnx.core.classical_engine import ClassicalEngine, ClassicalAlgorithm, ClassicalKeyPair, ClassicalSignatureResult
from quantumnx.utils.exceptions import BenchmarkError


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    """Result of a single benchmark operation."""

    operation: str              # "keygen", "sign", "verify"
    algorithm: str
    algorithm_type: str         # "PQC" or "Classical"
    iterations: int
    times_ms: list[float]       # Individual iteration times
    mean_ms: float
    median_ms: float
    stdev_ms: float
    min_ms: float
    max_ms: float
    p95_ms: float
    p99_ms: float
    throughput_ops_sec: float   # Operations per second
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "algorithm": self.algorithm,
            "algorithm_type": self.algorithm_type,
            "iterations": self.iterations,
            "times_ms": self.times_ms,
            "mean_ms": self.mean_ms,
            "median_ms": self.median_ms,
            "stdev_ms": self.stdev_ms,
            "min_ms": self.min_ms,
            "max_ms": self.max_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "throughput_ops_sec": self.throughput_ops_sec,
            "metadata": self.metadata,
        }


@dataclass(frozen=True, slots=True)
class AlgorithmBenchmark:
    """Complete benchmark results for an algorithm."""

    algorithm: str
    algorithm_type: str
    keygen: BenchmarkResult | None = None
    sign: BenchmarkResult | None = None
    verify: BenchmarkResult | None = None
    key_sizes: dict[str, int] = field(default_factory=dict)
    signature_size: int = 0
    security_level: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "algorithm_type": self.algorithm_type,
            "keygen": self.keygen.to_dict() if self.keygen else None,
            "sign": self.sign.to_dict() if self.sign else None,
            "verify": self.verify.to_dict() if self.verify else None,
            "key_sizes": self.key_sizes,
            "signature_size": self.signature_size,
            "security_level": self.security_level,
        }


class BenchmarkEngine:
    """
    Comprehensive benchmarking engine for cryptographic algorithms.

    Measures:
    - Key generation time
    - Signing time (various data sizes)
    - Verification time
    - Key and signature sizes
    - Statistical analysis
    """

    def __init__(
        self,
        iterations: int = 100,
        warmup_iterations: int = 10,
        data_sizes: list[int] | None = None,
    ):
        """
        Initialize benchmark engine.

        Args:
            iterations: Number of benchmark iterations per operation
            warmup_iterations: Number of warmup iterations (discarded)
            data_sizes: List of data sizes to test (bytes)
        """
        self.iterations = iterations
        self.warmup_iterations = warmup_iterations
        self.data_sizes = data_sizes or [32, 256, 1024, 4096, 16384, 65536]

    def _run_iterations(
        self,
        func: Callable,
        *args,
        **kwargs
    ) -> list[float]:
        """Run function multiple times and return list of times in milliseconds."""
        times = []

        # Warmup
        for _ in range(self.warmup_iterations):
            func(*args, **kwargs)

        # Actual benchmark
        gc.disable()
        try:
            for _ in range(self.iterations):
                start = time.perf_counter()
                func(*args, **kwargs)
                elapsed = (time.perf_counter() - start) * 1000
                times.append(elapsed)
        finally:
            gc.enable()

        return times

    def _compute_stats(self, times: list[float]) -> dict[str, float]:
        """Compute statistical measures from timing data."""
        if not times:
            return {k: 0.0 for k in ["mean", "median", "stdev", "min", "max", "p95", "p99", "throughput"]}

        sorted_times = sorted(times)
        n = len(sorted_times)

        return {
            "mean": statistics.mean(times),
            "median": statistics.median(times),
            "stdev": statistics.stdev(times) if n > 1 else 0.0,
            "min": min(times),
            "max": max(times),
            "p95": sorted_times[int(n * 0.95)] if n > 1 else times[0],
            "p99": sorted_times[int(n * 0.99)] if n > 1 else times[0],
            "throughput": 1000 / statistics.mean(times) if statistics.mean(times) > 0 else 0,
        }

    def benchmark_pqc_algorithm(self, algorithm: PQCAlgorithm) -> AlgorithmBenchmark:
        """Benchmark a single PQC algorithm."""
        engine = PQCEngine(algorithm)

        # Key generation benchmark
        keygen_times = self._run_iterations(engine.generate_keypair)
        keygen_stats = self._compute_stats(keygen_times)

        # Generate a test keypair for signing/verification
        keypair = engine.generate_keypair()

        # Sign benchmark (test with different data sizes)
        sign_results = {}
        verify_results = {}

        for size in self.data_sizes:
            test_data = b"x" * size

            # Sign
            sign_times = self._run_iterations(engine.sign, test_data, keypair.private_key)
            sign_stats = self._compute_stats(sign_times)
            sign_results[size] = sign_stats

            # Get a signature for verification benchmark
            sig_result = engine.sign(test_data, keypair.private_key)

            # Verify
            verify_times = self._run_iterations(engine.verify, test_data, sig_result.signature, keypair.public_key)
            verify_stats = self._compute_stats(verify_times)
            verify_results[size] = verify_stats

        # Aggregate results (use 1KB data as representative)
        rep_size = 1024
        sign_rep = sign_results.get(rep_size, list(sign_results.values())[0])
        verify_rep = verify_results.get(rep_size, list(verify_results.values())[0])

        # Get key sizes from spec
        spec = PQCEngine.get_algorithm_spec(algorithm)

        return AlgorithmBenchmark(
            algorithm=algorithm.value,
            algorithm_type="PQC",
            keygen=BenchmarkResult(
                operation="keygen",
                algorithm=algorithm.value,
                algorithm_type="PQC",
                iterations=self.iterations,
                times_ms=keygen_times,
                **keygen_stats,
                metadata={"security_level": algorithm.nist_level},
            ),
            sign=BenchmarkResult(
                operation="sign",
                algorithm=algorithm.value,
                algorithm_type="PQC",
                iterations=self.iterations,
                times_ms=self._run_iterations(engine.sign, b"x" * rep_size, keypair.private_key),
                **sign_rep,
                metadata={"data_size": rep_size, "all_sizes": sign_results},
            ),
            verify=BenchmarkResult(
                operation="verify",
                algorithm=algorithm.value,
                algorithm_type="PQC",
                iterations=self.iterations,
                times_ms=self._run_iterations(engine.verify, b"x" * rep_size,
                                              engine.sign(b"x" * rep_size, keypair.private_key).signature,
                                              keypair.public_key),
                **verify_rep,
                metadata={"data_size": rep_size, "all_sizes": verify_results},
            ),
            key_sizes={
                "public_key": spec.get("pk", len(keypair.public_key)),
                "private_key": spec.get("sk", len(keypair.private_key)),
            },
            signature_size=spec.get("sig", 0),
            security_level=algorithm.nist_level,
        )

    def benchmark_classical_algorithm(self, algorithm: ClassicalAlgorithm) -> AlgorithmBenchmark:
        """Benchmark a single classical algorithm."""
        engine = ClassicalEngine(algorithm)

        # Key generation
        keygen_times = self._run_iterations(engine.generate_keypair)
        keygen_stats = self._compute_stats(keygen_times)

        # Test keypair
        keypair = engine.generate_keypair()

        # Sign/verify benchmarks
        sign_results = {}
        verify_results = {}

        for size in self.data_sizes:
            test_data = b"x" * size

            sign_times = self._run_iterations(engine.sign, test_data, keypair.private_key)
            sign_stats = self._compute_stats(sign_times)
            sign_results[size] = sign_stats

            sig_result = engine.sign(test_data, keypair.private_key)

            verify_times = self._run_iterations(engine.verify, test_data, sig_result.signature, keypair.public_key)
            verify_stats = self._compute_stats(verify_times)
            verify_results[size] = verify_stats

        rep_size = 1024
        sign_rep = sign_results.get(rep_size, list(sign_results.values())[0])
        verify_rep = verify_results.get(rep_size, list(verify_results.values())[0])

        spec = ClassicalEngine.get_algorithm_spec(algorithm)

        return AlgorithmBenchmark(
            algorithm=algorithm.value,
            algorithm_type="Classical",
            keygen=BenchmarkResult(
                operation="keygen",
                algorithm=algorithm.value,
                algorithm_type="Classical",
                iterations=self.iterations,
                times_ms=keygen_times,
                **keygen_stats,
                metadata={"security_level": algorithm.nist_level},
            ),
            sign=BenchmarkResult(
                operation="sign",
                algorithm=algorithm.value,
                algorithm_type="Classical",
                iterations=self.iterations,
                times_ms=self._run_iterations(engine.sign, b"x" * rep_size, keypair.private_key),
                **sign_rep,
                metadata={"data_size": rep_size, "all_sizes": sign_results},
            ),
            verify=BenchmarkResult(
                operation="verify",
                algorithm=algorithm.value,
                algorithm_type="Classical",
                iterations=self.iterations,
                times_ms=self._run_iterations(engine.verify, b"x" * rep_size,
                                              engine.sign(b"x" * rep_size, keypair.private_key).signature,
                                              keypair.public_key),
                **verify_rep,
                metadata={"data_size": rep_size, "all_sizes": verify_results},
            ),
            key_sizes={
                "public_key": len(keypair.public_key),
                "private_key": len(keypair.private_key),
            },
            signature_size=spec.get("sig", spec.get("sig_max", 0)),
            security_level=algorithm.nist_level,
        )

    def run_full_benchmark(
        self,
        pqc_algorithms: list[PQCAlgorithm] | None = None,
        classical_algorithms: list[ClassicalAlgorithm] | None = None,
    ) -> dict[str, AlgorithmBenchmark]:
        """
        Run full benchmark suite across all specified algorithms.

        Args:
            pqc_algorithms: PQC algorithms to benchmark (default: all recommended)
            classical_algorithms: Classical algorithms to benchmark (default: common ones)

        Returns:
            Dict mapping algorithm name to AlgorithmBenchmark
        """
        if pqc_algorithms is None:
            pqc_algorithms = [
                PQCAlgorithm.DILITHIUM2,
                PQCAlgorithm.DILITHIUM3,
                PQCAlgorithm.DILITHIUM5,
                PQCAlgorithm.FALCON512,
                PQCAlgorithm.FALCON1024,
            ]

        if classical_algorithms is None:
            classical_algorithms = [
                ClassicalAlgorithm.RSA_2048,
                ClassicalAlgorithm.RSA_3072,
                ClassicalAlgorithm.ECDSA_P256,
                ClassicalAlgorithm.ECDSA_P384,
                ClassicalAlgorithm.ED25519,
                ClassicalAlgorithm.ED448,
            ]

        results = {}

        # Benchmark PQC
        for alg in pqc_algorithms:
            try:
                print(f"Benchmarking {alg.value}...")
                results[alg.value] = self.benchmark_pqc_algorithm(alg)
            except Exception as e:
                print(f"Failed to benchmark {alg.value}: {e}")

        # Benchmark Classical
        for alg in classical_algorithms:
            try:
                print(f"Benchmarking {alg.value}...")
                results[alg.value] = self.benchmark_classical_algorithm(alg)
            except Exception as e:
                print(f"Failed to benchmark {alg.value}: {e}")

        return results

    def generate_comparison_report(self, results: dict[str, AlgorithmBenchmark]) -> str:
        """Generate a human-readable comparison report."""
        from tabulate import tabulate

        lines = [
            "=" * 100,
            "QUANTUMX CRYPTOGRAPHIC ALGORITHM BENCHMARK REPORT",
            "=" * 100,
            f"Iterations per test: {self.iterations}",
            f"Warmup iterations: {self.warmup_iterations}",
            "",
        ]

        # Key Generation Comparison
        lines.append("\n### KEY GENERATION TIME (ms) ###")
        keygen_data = []
        for name, bench in results.items():
            if bench.keygen:
                keygen_data.append([
                    name,
                    bench.algorithm_type,
                    bench.security_level,
                    f"{bench.keygen.mean_ms:.2f}",
                    f"{bench.keygen.median_ms:.2f}",
                    f"{bench.keygen.p95_ms:.2f}",
                    f"{bench.keygen.throughput_ops_sec:.1f}",
                ])
        lines.append(tabulate(
            keygen_data,
            headers=["Algorithm", "Type", "Level", "Mean", "Median", "P95", "Ops/sec"],
            tablefmt="grid"
        ))

        # Signing Comparison (1KB data)
        lines.append("\n### SIGNING TIME - 1KB DATA (ms) ###")
        sign_data = []
        for name, bench in results.items():
            if bench.sign:
                sign_data.append([
                    name,
                    bench.algorithm_type,
                    bench.security_level,
                    f"{bench.sign.mean_ms:.2f}",
                    f"{bench.sign.median_ms:.2f}",
                    f"{bench.sign.p95_ms:.2f}",
                    f"{bench.sign.throughput_ops_sec:.1f}",
                ])
        lines.append(tabulate(
            sign_data,
            headers=["Algorithm", "Type", "Level", "Mean", "Median", "P95", "Ops/sec"],
            tablefmt="grid"
        ))

        # Verification Comparison (1KB data)
        lines.append("\n### VERIFICATION TIME - 1KB DATA (ms) ###")
        verify_data = []
        for name, bench in results.items():
            if bench.verify:
                verify_data.append([
                    name,
                    bench.algorithm_type,
                    bench.security_level,
                    f"{bench.verify.mean_ms:.2f}",
                    f"{bench.verify.median_ms:.2f}",
                    f"{bench.verify.p95_ms:.2f}",
                    f"{bench.verify.throughput_ops_sec:.1f}",
                ])
        lines.append(tabulate(
            verify_data,
            headers=["Algorithm", "Type", "Level", "Mean", "Median", "P95", "Ops/sec"],
            tablefmt="grid"
        ))

        # Key and Signature Sizes
        lines.append("\n### KEY & SIGNATURE SIZES (bytes) ###")
        size_data = []
        for name, bench in results.items():
            size_data.append([
                name,
                bench.algorithm_type,
                bench.security_level,
                bench.key_sizes.get("public_key", "N/A"),
                bench.key_sizes.get("private_key", "N/A"),
                bench.signature_size,
            ])
        lines.append(tabulate(
            size_data,
            headers=["Algorithm", "Type", "Level", "PubKey", "PrivKey", "Signature"],
            tablefmt="grid"
        ))

        # Summary: PQC vs Classical at equivalent security levels
        lines.append("\n### PQC vs CLASSICAL COMPARISON (Equivalent Security) ###")
        lines.append("\n| Security Level | Classical (Best) | PQC (Best) | Overhead Factor |")
        lines.append("|----------------|------------------|------------|-----------------|")

        for level in [1, 2, 3, 5]:
            classical_best = None
            pqc_best = None

            for name, bench in results.items():
                if bench.security_level == level:
                    if bench.algorithm_type == "Classical":
                        if classical_best is None or (bench.sign and bench.sign.mean_ms < classical_best.sign.mean_ms):
                            classical_best = bench
                    else:
                        if pqc_best is None or (bench.sign and bench.sign.mean_ms < pqc_best.sign.mean_ms):
                            pqc_best = bench

            if classical_best and pqc_best and classical_best.sign and pqc_best.sign:
                overhead = pqc_best.sign.mean_ms / classical_best.sign.mean_ms
                lines.append(f"| Level {level}        | {classical_best.algorithm:16s} | {pqc_best.algorithm:10s} | {overhead:.1f}x            |")

        return "\n".join(lines)

    def export_json(self, results: dict[str, AlgorithmBenchmark], output_path: Path | str) -> None:
        """Export benchmark results to JSON."""
        import json
        output_path = Path(output_path)
        data = {name: bench.to_dict() for name, bench in results.items()}
        output_path.write_text(json.dumps(data, indent=2))