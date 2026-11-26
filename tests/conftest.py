"""Shared test fixtures."""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


@pytest.fixture
def make_store():
    """Build a store with every section used by the package."""

    def _make(name, records=None, index=None, backups=None, keys=None, audit_log=None):
        return {
            "name": name,
            "records": dict(records or {}),
            "index": dict(index or {}),
            "backups": dict(backups or {}),
            "keys": dict(keys or {}),
            "audit": list(audit_log or []),
        }

    return _make