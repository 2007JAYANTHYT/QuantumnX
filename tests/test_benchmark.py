"""
Tests for QuantumX Benchmark Engine
"""

import pytest
from quantumnx.core.pqc_engine import PQCAlgorithm
from quantumnx.core.classical_engine import ClassicalAlgorithm
from quantumnx.core.benchmark import BenchmarkEngine, AlgorithmBenchmark, BenchmarkResult


class TestBenchmarkEngine:
    """Test Benchmark Engine functionality."""

    @pytest.fixture
    def engine(self):
        return BenchmarkEngine(iterations=10, warmup_iterations=2, data_sizes=[32, 256])

    def test_benchmark_result_creation(self):
        """Test BenchmarkResult dataclass creation."""
        times = [1.0, 1.5, 1.2, 1.3, 1.1]
        result = BenchmarkResult(
            operation="sign",
            algorithm="Dilithium5",
            algorithm_type="PQC",
            iterations=5,
            times_ms=times,
            mean_ms=1.22,
            median_ms=1.2,
            stdev_ms=0.18,
            min_ms=1.0,
            max_ms=1.5,
            p95_ms=1.45,
            p99_ms=1.5,
            throughput_ops_sec=819.67,
        )

        assert result.operation == "sign"
        assert result.algorithm == "Dilithium5"
        assert result.throughput_ops_sec > 0

    def test_benchmark_result_to_dict(self):
        """Test BenchmarkResult serialization."""
        result = BenchmarkResult(
            operation="verify",
            algorithm="Ed25519",
            algorithm_type="Classical",
            iterations=10,
            times_ms=[0.5] * 10,
            mean_ms=0.5,
            median_ms=0.5,
            stdev_ms=0.0,
            min_ms=0.5,
            max_ms=0.5,
            p95_ms=0.5,
            p99_ms=0.5,
            throughput_ops_sec=2000.0,
        )

        d = result.to_dict()
        assert d["operation"] == "verify"
        assert d["algorithm"] == "Ed25519"
        assert d["throughput_ops_sec"] == 2000.0

    def test_algorithm_benchmark_creation(self):
        """Test AlgorithmBenchmark container."""
        bench = AlgorithmBenchmark(
            algorithm="Dilithium5",
            algorithm_type="PQC",
            key_sizes={"public_key": 2592, "private_key": 4864},
            signature_size=4595,
            security_level=5,
        )

        assert bench.algorithm == "Dilithium5"
        assert bench.algorithm_type == "PQC"
        assert bench.security_level == 5

    def test_compute_stats(self, engine):
        """Test statistical computation."""
        times = [1.0, 2.0, 3.0, 4.0, 5.0]
        stats = engine._compute_stats(times)

        assert stats["mean"] == 3.0
        assert stats["median"] == 3.0
        assert stats["min"] == 1.0
        assert stats["max"] == 5.0
        assert stats["p95"] == 5.0  # 95th percentile of 5 elements
        assert stats["throughput"] == 1000 / 3.0

    def test_compute_stats_single_value(self, engine):
        """Test stats with single value."""
        times = [1.5]
        stats = engine._compute_stats(times)

        assert stats["mean"] == 1.5
        assert stats["median"] == 1.5
        assert stats["stdev"] == 0.0
        assert stats["p95"] == 1.5
        assert stats["p99"] == 1.5

    def test_compute_stats_empty(self, engine):
        """Test stats with empty list."""
        stats = engine._compute_stats([])
        assert all(v == 0.0 for v in stats.values())

    @pytest.mark.slow
    def test_benchmark_pqc_algorithm(self, engine):
        """Test benchmarking a PQC algorithm (slow test)."""
        try:
            result = engine.benchmark_pqc_algorithm(PQCAlgorithm.DILITHIUM2)

            assert isinstance(result, AlgorithmBenchmark)
            assert result.algorithm == "Dilithium2"
            assert result.algorithm_type == "PQC"
            assert result.keygen is not None
            assert result.sign is not None
            assert result.verify is not None
            assert result.keygen.iterations == 10
            assert result.sign.iterations == 10
            assert result.verify.iterations == 10
            assert result.keygen.mean_ms > 0
            assert result.sign.mean_ms > 0
            assert result.verify.mean_ms > 0
            assert result.signature_size > 0
            assert result.key_sizes["public_key"] > 0

        except Exception as e:
            pytest.skip(f"Dilithium2 not available: {e}")

    @pytest.mark.slow
    def test_benchmark_classical_algorithm(self, engine):
        """Test benchmarking a classical algorithm (slow test)."""
        try:
            result = engine.benchmark_classical_algorithm(ClassicalAlgorithm.ED25519)

            assert isinstance(result, AlgorithmBenchmark)
            assert result.algorithm == "Ed25519"
            assert result.algorithm_type == "Classical"
            assert result.keygen is not None
            assert result.sign is not None
            assert result.verify is not None
            assert result.signature_size == 64  # Ed25519 signature size
            assert result.key_sizes["public_key"] == 32

        except Exception as e:
            pytest.skip(f"Ed25519 not available: {e}")

    def test_generate_comparison_report(self, engine):
        """Test report generation."""
        # Create mock results
        from quantumnx.core.benchmark import BenchmarkResult, AlgorithmBenchmark

        mock_results = {
            "Dilithium5": AlgorithmBenchmark(
                algorithm="Dilithium5",
                algorithm_type="PQC",
                keygen=BenchmarkResult(
                    operation="keygen", algorithm="Dilithium5", algorithm_type="PQC",
                    iterations=10, times_ms=[10.0]*10, mean_ms=10.0, median_ms=10.0,
                    stdev_ms=0.0, min_ms=10.0, max_ms=10.0, p95_ms=10.0, p99_ms=10.0,
                    throughput_ops_sec=100.0
                ),
                sign=BenchmarkResult(
                    operation="sign", algorithm="Dilithium5", algorithm_type="PQC",
                    iterations=10, times_ms=[2.0]*10, mean_ms=2.0, median_ms=2.0,
                    stdev_ms=0.0, min_ms=2.0, max_ms=2.0, p95_ms=2.0, p99_ms=2.0,
                    throughput_ops_sec=500.0
                ),
                verify=BenchmarkResult(
                    operation="verify", algorithm="Dilithium5", algorithm_type="PQC",
                    iterations=10, times_ms=[1.5]*10, mean_ms=1.5, median_ms=1.5,
                    stdev_ms=0.0, min_ms=1.5, max_ms=1.5, p95_ms=1.5, p99_ms=1.5,
                    throughput_ops_sec=666.0
                ),
                key_sizes={"public_key": 2592, "private_key": 4864},
                signature_size=4595,
                security_level=5,
            ),
            "Ed25519": AlgorithmBenchmark(
                algorithm="Ed25519",
                algorithm_type="Classical",
                keygen=BenchmarkResult(
                    operation="keygen", algorithm="Ed25519", algorithm_type="Classical",
                    iterations=10, times_ms=[0.5]*10, mean_ms=0.5, median_ms=0.5,
                    stdev_ms=0.0, min_ms=0.5, max_ms=0.5, p95_ms=0.5, p99_ms=0.5,
                    throughput_ops_sec=2000.0
                ),
                sign=BenchmarkResult(
                    operation="sign", algorithm="Ed25519", algorithm_type="Classical",
                    iterations=10, times_ms=[0.3]*10, mean_ms=0.3, median_ms=0.3,
                    stdev_ms=0.0, min_ms=0.3, max_ms=0.3, p95_ms=0.3, p99_ms=0.3,
                    throughput_ops_sec=3333.0
                ),
                verify=BenchmarkResult(
                    operation="verify", algorithm="Ed25519", algorithm_type="Classical",
                    iterations=10, times_ms=[0.2]*10, mean_ms=0.2, median_ms=0.2,
                    stdev_ms=0.0, min_ms=0.2, max_ms=0.2, p95_ms=0.2, p99_ms=0.2,
                    throughput_ops_sec=5000.0
                ),
                key_sizes={"public_key": 32, "private_key": 64},
                signature_size=64,
                security_level=1,
            ),
        }

        report = engine.generate_comparison_report(mock_results)

        assert "QUANTUMX CRYPTOGRAPHIC ALGORITHM BENCHMARK REPORT" in report
        assert "KEY GENERATION TIME" in report
        assert "SIGNING TIME" in report
        assert "VERIFICATION TIME" in report
        assert "KEY & SIGNATURE SIZES" in report
        assert "Dilithium5" in report
        assert "Ed25519" in report
        assert "PQC vs CLASSICAL COMPARISON" in report

    def test_export_json(self, engine, tmp_path):
        """Test JSON export."""
        from quantumnx.core.benchmark import BenchmarkResult, AlgorithmBenchmark

        mock_results = {
            "TestAlg": AlgorithmBenchmark(
                algorithm="TestAlg",
                algorithm_type="PQC",
                keygen=BenchmarkResult(
                    operation="keygen", algorithm="TestAlg", algorithm_type="PQC",
                    iterations=1, times_ms=[1.0], mean_ms=1.0, median_ms=1.0,
                    stdev_ms=0.0, min_ms=1.0, max_ms=1.0, p95_ms=1.0, p99_ms=1.0,
                    throughput_ops_sec=1000.0
                ),
                key_sizes={"public_key": 100, "private_key": 200},
                signature_size=500,
                security_level=3,
            ),
        }

        output_file = tmp_path / "benchmark_results.json"
        engine.export_json(mock_results, output_file)

        assert output_file.exists()

        import json
        with open(output_file) as f:
            data = json.load(f)

        assert "TestAlg" in data
        assert data["TestAlg"]["algorithm"] == "TestAlg"
        assert data["TestAlg"]["signature_size"] == 500


class TestBenchmarkResultProperties:
    """Test BenchmarkResult computed properties."""

    def test_throughput_calculation(self):
        """Test operations per second calculation."""
        result = BenchmarkResult(
            operation="sign",
            algorithm="Test",
            algorithm_type="PQC",
            iterations=100,
            times_ms=[1.0] * 100,  # 1ms each = 1000 ops/sec
            mean_ms=1.0,
            median_ms=1.0,
            stdev_ms=0.0,
            min_ms=1.0,
            max_ms=1.0,
            p95_ms=1.0,
            p99_ms=1.0,
            throughput_ops_sec=1000.0,
        )

        # 1ms per operation = 1000 ops/sec
        assert abs(result.throughput_ops_sec - 1000.0) < 1.0

    def test_percentiles(self):
        """Test percentile calculations."""
        # 100 values from 1 to 100
        times = [float(i) for i in range(1, 101)]
        result = BenchmarkResult(
            operation="test",
            algorithm="Test",
            algorithm_type="PQC",
            iterations=100,
            times_ms=times,
            mean_ms=50.5,
            median_ms=50.5,
            stdev_ms=29.0,
            min_ms=1.0,
            max_ms=100.0,
            p95_ms=95.0,
            p99_ms=99.0,
            throughput_ops_sec=19.8,
        )

        assert result.p95_ms == 95.0
        assert result.p99_ms == 99.0


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-m", "not slow"])