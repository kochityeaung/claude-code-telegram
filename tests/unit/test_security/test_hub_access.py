"""Tests for hub access API client."""

import json
from unittest.mock import MagicMock, patch

import pytest

from src.security.hub_access import AccessResult, _fetch_access_sync, api_secret


@pytest.fixture(autouse=True)
def env_secret(monkeypatch):
    monkeypatch.setenv("ZARTI_BOT_API_SECRET", "test-secret-key-32chars!!!!!!")
    monkeypatch.setenv("HUB_API_URL", "http://hub.test")


def test_api_secret_prefers_explicit_env():
    assert api_secret() == "test-secret-key-32chars!!!!!!"


def test_fetch_access_allowed():
    payload = json.dumps({"allowed": True, "role": "admin"}).encode()
    resp = MagicMock()
    resp.read.return_value = payload
    resp.__enter__ = MagicMock(return_value=resp)
    resp.__exit__ = MagicMock(return_value=False)

    with patch("urllib.request.urlopen", return_value=resp) as mock_open:
        result = _fetch_access_sync(42, "command", "status")

    assert result == AccessResult(allowed=True, role="admin", message=None)
    req = mock_open.call_args[0][0]
    assert req.get_header("X-zarti-secret") == "test-secret-key-32chars!!!!!!"


def test_fetch_access_denied_with_message():
    payload = json.dumps(
        {"allowed": False, "role": "viewer", "message": "nope"}
    ).encode()
    resp = MagicMock()
    resp.read.return_value = payload
    resp.__enter__ = MagicMock(return_value=resp)
    resp.__exit__ = MagicMock(return_value=False)

    with patch("urllib.request.urlopen", return_value=resp):
        result = _fetch_access_sync(99, "claude")

    assert result.allowed is False
    assert result.message == "nope"
