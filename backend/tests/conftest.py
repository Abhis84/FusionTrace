"""Shared pytest isolation fixtures."""
from __future__ import annotations

import pytest

from app.main import reset_rate_limits


@pytest.fixture(autouse=True)
def _clear_rate_limits_between_tests():
    reset_rate_limits()
    yield
    reset_rate_limits()
