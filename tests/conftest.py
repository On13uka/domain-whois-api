"""Pytest config: make the repo root importable so `from app.main import ...` works."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))