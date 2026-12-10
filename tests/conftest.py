import time

import httpx
import pytest


@pytest.fixture(autouse=True)
def no_real_network_or_sleep(monkeypatch):
    """Tests must never hit the network or wait for retry back-off."""

    def _blocked(self, request):
        raise AssertionError(f"Real network access attempted: {request.url}")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _blocked)
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
