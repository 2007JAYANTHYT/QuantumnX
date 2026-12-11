"""
Pytest configuration for QuantumX tests.
"""

import pytest
import sys
from pathlib import Path

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))


def pytest_configure(config):
    """Configure pytest with custom markers."""
    config.addinivalue_line("markers", "slow: marks tests as slow (deselect with '-m \"not slow\"')")
    config.addinivalue_line("markers", "integration: marks tests as integration tests")
    config.addinivalue_line("markers", "web: marks tests as web interface tests")


@pytest.fixture(scope="session")
def event_loop():
    """Create event loop for async tests."""
    import asyncio
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


# Skip tests if liboqs not available
def pytest_collection_modifyitems(config, items):
    """Modify test collection to handle missing dependencies."""
    try:
        import oqs
        available = oqs.get_enabled_sig_mechanisms()
    except Exception:
        available = []

    # Skip PQC tests if no algorithms available
    if not available:
        skip_pqc = pytest.mark.skip(reason="liboqs not available or no PQC algorithms")
        for item in items:
            if "pqc" in item.nodeid.lower() or "dilithium" in item.nodeid.lower() or "falcon" in item.nodeid.lower():
                item.add_marker(skip_pqc)