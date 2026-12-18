"""Shared scoped pytest fixtures for offline/isolated test execution."""

from __future__ import annotations

import pytest


@pytest.fixture
def offline_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Enables offline mode for arXiv/GitHub requests without breaking loopback HTTP tests."""
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    monkeypatch.setenv("ARXIV_TO_CODE_DISABLE_AUTOPROVISION", "1")
    monkeypatch.setenv("ARXIV_TO_CODE_DISABLE_LEAN_AUTOPROVISION", "1")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "requires_lean: test requires an installed Lean 4 toolchain")
