"""
QuantumX Web Interface

FastAPI-based web interface for file signing and verification.
"""

from quantumnx.web.app import create_app

__all__ = ["create_app"]