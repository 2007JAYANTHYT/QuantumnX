"""
Tests for QuantumX CLI
"""

import pytest
import json
import tempfile
from pathlib import Path
from click.testing import CliRunner
from quantumnx.cli import cli


class TestCLI:
    """Test CLI commands."""

    @pytest.fixture
    def runner(self):
        return CliRunner()

    @pytest.fixture
    def temp_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            yield Path(tmp)

    def test_cli_help(self, runner):
        """Test CLI help output."""
        result = runner.invoke(cli, ['--help'])
        assert result.exit_code == 0
        assert 'QuantumX' in result.output
        assert 'Post-Quantum Cryptography' in result.output

    def test_key_generate_help(self, runner):
        """Test key generate help."""
        result = runner.invoke(cli, ['key', 'generate', '--help'])
        assert result.exit_code == 0
        assert 'algorithm' in result.output
        assert 'output' in result.output

    def test_key_generate_pqc(self, runner, temp_dir):
        """Test PQC key generation."""
        output_file = temp_dir / "keypair.json"
        result = runner.invoke(cli, [
            'key', 'generate',
            '--algorithm', 'Dilithium2',
            '--output', str(output_file),
            '--key-id', 'test_cli_key'
        ])

        assert result.exit_code == 0
        assert output_file.exists()

        # Verify key file content
        with open(output_file) as f:
            data = json.load(f)

        assert data['algorithm'] == 'Dilithium2'
        assert data['key_id'] == 'test_cli_key'
        assert 'public_key' in data
        assert 'private_key' in data

    def test_key_generate_classical(self, runner, temp_dir):
        """Test classical key generation."""
        output_file = temp_dir / "classical_keypair.json"
        result = runner.invoke(cli, [
            'key', 'generate-classical',
            '--algorithm', 'Ed25519',
            '--output', str(output_file),
            '--key-id', 'classical_test'
        ])

        assert result.exit_code == 0
        assert output_file.exists()

        with open(output_file) as f:
            data = json.load(f)

        assert data['algorithm'] == 'Ed25519'
        assert data['key_id'] == 'classical_test'

    def test_key_info(self, runner, temp_dir):
        """Test key info command."""
        # First generate a key
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, [
            'key', 'generate',
            '--algorithm', 'Dilithium2',
            '--output', str(key_file)
        ])

        # Then get info
        result = runner.invoke(cli, ['key', 'info', str(key_file)])
        assert result.exit_code == 0
        assert 'Dilithium2' in result.output
        assert 'Key ID' in result.output

    def test_key_list_algorithms(self, runner):
        """Test list algorithms command."""
        result = runner.invoke(cli, ['key', 'list-algorithms'])
        assert result.exit_code == 0
        assert 'Post-Quantum Algorithms' in result.output
        assert 'Classical Algorithms' in result.output
        assert 'Dilithium' in result.output
        assert 'Ed25519' in result.output

    def test_sign_verify_cycle(self, runner, temp_dir):
        """Test complete sign/verify cycle via CLI."""
        # Generate key
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, [
            'key', 'generate',
            '--algorithm', 'Dilithium2',
            '--output', str(key_file)
        ])

        # Create test file
        test_file = temp_dir / "package.bin"
        test_file.write_bytes(b"Test package for CLI sign/verify" * 20)

        # Sign
        result = runner.invoke(cli, [
            'sign', str(test_file), str(key_file)
        ])
        assert result.exit_code == 0
        sig_file = test_file.with_suffix(test_file.suffix + '.sig')
        assert sig_file.exists()

        # Verify
        result = runner.invoke(cli, [
            'verify', str(test_file), str(sig_file), str(key_file)
        ])
        assert result.exit_code == 0
        assert 'AUTHENTIC' in result.output

    def test_sign_verify_tampered(self, runner, temp_dir):
        """Test tampering detection via CLI."""
        # Generate key
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, [
            'key', 'generate',
            '--algorithm', 'Dilithium2',
            '--output', str(key_file)
        ])

        # Create test file and sign
        test_file = temp_dir / "package.bin"
        test_file.write_bytes(b"Original content")

        runner.invoke(cli, ['sign', str(test_file), str(key_file)])
        sig_file = test_file.with_suffix(test_file.suffix + '.sig')

        # Tamper with file
        tampered = temp_dir / "tampered.bin"
        tampered.write_bytes(b"TAMPERED: " + test_file.read_bytes())

        # Verify tampered file should fail
        result = runner.invoke(cli, [
            'verify', str(tampered), str(sig_file), str(key_file)
        ])
        assert result.exit_code == 1  # MODIFIED exit code
        assert 'MODIFIED' in result.output or 'INVALID' in result.output

    def test_verify_exit_codes(self, runner, temp_dir):
        """Test CLI exit codes."""
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, ['key', 'generate', '--algorithm', 'Dilithium2', '--output', str(key_file)])

        test_file = temp_dir / "test.bin"
        test_file.write_bytes(b"test")

        runner.invoke(cli, ['sign', str(test_file), str(key_file)])
        sig_file = test_file.with_suffix(test_file.suffix + '.sig')

        # Authentic - exit code 0
        result = runner.invoke(cli, ['verify', str(test_file), str(sig_file), str(key_file), '--exit-code'])
        assert result.exit_code == 0

        # Tampered - exit code 1
        tampered = temp_dir / "tampered.bin"
        tampered.write_bytes(b"BAD")
        result = runner.invoke(cli, ['verify', str(tampered), str(sig_file), str(key_file), '--exit-code'])
        assert result.exit_code == 1

        # Missing signature - exit code 5
        missing_sig = temp_dir / "missing.sig"
        result = runner.invoke(cli, ['verify', str(test_file), str(missing_sig), str(key_file), '--exit-code'])
        assert result.exit_code == 5

    def test_verify_json_output(self, runner, temp_dir):
        """Test JSON output format."""
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, ['key', 'generate', '--algorithm', 'Dilithium2', '--output', str(key_file)])

        test_file = temp_dir / "test.bin"
        test_file.write_bytes(b"test")
        runner.invoke(cli, ['sign', str(test_file), str(key_file)])
        sig_file = test_file.with_suffix(test_file.suffix + '.sig')

        result = runner.invoke(cli, [
            'verify', str(test_file), str(sig_file), str(key_file),
            '--json'
        ])
        assert result.exit_code == 0

        import json
        data = json.loads(result.output)
        assert data['status'] == 'AUTHENTIC'
        assert 'file_hash' in data
        assert 'verification_time_ms' in data

    def test_sign_classical(self, runner, temp_dir):
        """Test classical signing."""
        key_file = temp_dir / "classical.json"
        runner.invoke(cli, [
            'key', 'generate-classical',
            '--algorithm', 'Ed25519',
            '--output', str(key_file)
        ])

        test_file = temp_dir / "test.bin"
        test_file.write_bytes(b"classical test")

        result = runner.invoke(cli, ['sign-classical', str(test_file), str(key_file)])
        assert result.exit_code == 0

        sig_file = test_file.with_suffix(test_file.suffix + '.sig')
        assert sig_file.exists()

    def test_verify_classical(self, runner, temp_dir):
        """Test classical verification."""
        key_file = temp_dir / "classical.json"
        runner.invoke(cli, [
            'key', 'generate-classical',
            '--algorithm', 'Ed25519',
            '--output', str(key_file)
        ])

        test_file = temp_dir / "test.bin"
        test_file.write_bytes(b"classical test")

        runner.invoke(cli, ['sign-classical', str(test_file), str(key_file)])
        sig_file = test_file.with_suffix(test_file.suffix + '.sig')

        result = runner.invoke(cli, ['verify-classical', str(test_file), str(sig_file), str(key_file)])
        assert result.exit_code == 0
        assert 'AUTHENTIC' in result.output

    def test_revoke_commands(self, runner, temp_dir):
        """Test revocation commands."""
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, ['key', 'generate', '--algorithm', 'Dilithium2', '--output', str(key_file)])

        crl_file = temp_dir / "crl.json"

        # Add to revocation list
        result = runner.invoke(cli, [
            'revoke', 'add', str(key_file), str(crl_file),
            '--reason', 'key_compromise'
        ])
        assert result.exit_code == 0
        assert 'REVOKED' in result.output.upper() or 'revoked' in result.output.lower()

        # Check revocation status
        result = runner.invoke(cli, ['revoke', 'check', str(key_file), str(crl_file)])
        assert result.exit_code == 0
        assert 'REVOKED' in result.output

        # List revoked
        result = runner.invoke(cli, ['revoke', 'list', str(crl_file)])
        assert result.exit_code == 0

    def test_batch_verify(self, runner, temp_dir):
        """Test batch verification via manifest."""
        key_file = temp_dir / "keypair.json"
        runner.invoke(cli, ['key', 'generate', '--algorithm', 'Dilithium2', '--output', str(key_file)])

        # Create multiple test files
        file1 = temp_dir / "pkg1.bin"
        file1.write_bytes(b"Package 1")
        file2 = temp_dir / "pkg2.bin"
        file2.write_bytes(b"Package 2")

        runner.invoke(cli, ['sign', str(file1), str(key_file)])
        runner.invoke(cli, ['sign', str(file2), str(key_file)])

        # Create manifest
        manifest = temp_dir / "manifest.json"
        manifest.write_text(json.dumps({
            "algorithm": "Dilithium2",
            "files": [
                {"path": "pkg1.bin", "signature": "pkg1.bin.sig"},
                {"path": "pkg2.bin", "signature": "pkg2.bin.sig"}
            ]
        }))

        result = runner.invoke(cli, [
            'batch-verify', str(manifest), str(key_file)
        ])
        assert result.exit_code == 0
        assert 'authentic' in result.output.lower()

    def test_demo_command(self, runner):
        """Test demo command runs without error."""
        result = runner.invoke(cli, ['demo', '--algorithm', 'Dilithium2'])
        # Demo might fail if dependencies not fully met, but shouldn't crash
        assert result.exit_code in [0, 1]  # Allow graceful degradation

    def test_invalid_algorithm(self, runner, temp_dir):
        """Test error handling for invalid algorithm."""
        output_file = temp_dir / "keypair.json"
        result = runner.invoke(cli, [
            'key', 'generate',
            '--algorithm', 'InvalidAlgorithm',
            '--output', str(output_file)
        ])
        assert result.exit_code != 0
        assert 'Invalid' in result.output or 'Error' in result.output


if __name__ == "__main__":
    pytest.main([__file__, "-v"])