"""A10-05: only failed credentials count towards the auth rate limit; a valid token holder is never locked out."""

from __future__ import annotations

from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import load_api_token

PREFIX = "/api/v1"


def test_bad_token_spam_does_not_lock_out_the_real_token_holder() -> None:
    client = TestClient(api_main.app)
    good = {"X-API-Token": load_api_token(api_main.settings)}
    bad = {"X-API-Token": "wrong-token"}

    codes = [client.post(f"{PREFIX}/auth/launch-ticket", headers=bad).status_code for _ in range(45)]
    assert 401 in codes and 429 in codes, "failed attempts must still be throttled"

    assert client.post(f"{PREFIX}/auth/launch-ticket", headers=good).status_code == 200
    assert client.post(f"{PREFIX}/auth/session", headers=good).status_code == 200


def test_valid_requests_are_not_counted() -> None:
    client = TestClient(api_main.app)
    good = {"X-API-Token": load_api_token(api_main.settings)}
    codes = {client.post(f"{PREFIX}/auth/launch-ticket", headers=good).status_code for _ in range(45)}
    assert codes == {200}
