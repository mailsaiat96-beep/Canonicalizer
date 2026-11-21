"""Tests for Demo App and Middleware end-to-end integration."""

import pytest
from fastapi.testclient import TestClient
from demo_app.main import app
from guard.middleware import HomoglyphGuardMiddleware


def test_guard_enabled_blocks_homoglyph_registration():
    client = TestClient(app)
    # Cyrillic 'а' inside 'admin'
    cyrillic_admin = "\u0430dmin"
    resp = client.post(
        "/register",
        json={"username": cyrillic_admin, "email": "attacker@evil.com", "full_name": "Attacker"},
    )
    assert resp.status_code == 400
    data = resp.json()
    assert "findings" in data
    assert any(f["type"] == "confusable_homoglyph" for f in data["findings"])


def test_guard_enabled_blocks_zero_width_registration():
    client = TestClient(app)
    # Zero-width space inside username
    zw_user = "user\u200Bname"
    resp = client.post(
        "/register",
        json={"username": zw_user, "email": "test@evil.com"},
    )
    assert resp.status_code == 400
    data = resp.json()
    assert any(f["type"] == "invisible_char" for f in data["findings"])


def test_guard_enabled_blocks_mixed_script_registration():
    client = TestClient(app)
    # Cyrillic 'а' inside 'pаypal'
    mixed_paypal = "p\u0430ypal"
    resp = client.post(
        "/register",
        json={"username": mixed_paypal, "email": "phish@evil.com"},
    )
    assert resp.status_code == 400
    data = resp.json()
    assert any(f["type"] in ("mixed_script", "confusable_homoglyph") for f in data["findings"])


def test_guard_allows_legitimate_registration():
    client = TestClient(app)
    resp = client.post(
        "/register",
        json={"username": "clean_user_99", "email": "clean@example.com", "full_name": "Clean User"},
    )
    assert resp.status_code == 201
    assert resp.json()["username"] == "clean_user_99"


def test_guard_allows_multilingual_search():
    client = TestClient(app)
    # Hindi
    resp_hi = client.get("/search", params={"q": "नमस्ते भारत"})
    assert resp_hi.status_code == 200
    assert resp_hi.json()["query"] == "नमस्ते भारत"

    # Tamil
    resp_ta = client.get("/search", params={"q": "வணக்கம் உலகம்"})
    assert resp_ta.status_code == 200

    # Arabic
    resp_ar = client.get("/search", params={"q": "مرحبا بك"})
    assert resp_ar.status_code == 200

    # Accented European
    resp_eu = client.get("/search", params={"q": "François Müller"})
    assert resp_eu.status_code == 200


def test_guard_blocks_bidi_override_in_search():
    client = TestClient(app)
    # Trojan Source U+202E
    resp = client.get("/search", params={"q": "search term\u202Eexe.doc"})
    assert resp.status_code == 400
    data = resp.json()
    assert any(f["type"] == "bidi_control" for f in data["findings"])


def test_guard_blocks_nested_encoding_in_redirect():
    client = TestClient(app)
    # %252F is double-encoded /
    resp = client.get("/redirect", params={"target_url": "https://example.com/%252Fadmin"})
    assert resp.status_code == 400
    data = resp.json()
    assert any(f["type"] == "nested_encoding" for f in data["findings"])


def test_guard_blocks_overlong_utf8_in_redirect():
    client = TestClient(app)
    # %C0%AF is overlong /
    resp = client.get("/redirect", params={"target_url": "https://example.com/..%C0%AFsecret"})
    assert resp.status_code == 400
    data = resp.json()
    assert any(f["type"] == "overlong_utf8" for f in data["findings"])


def test_guard_allows_clean_redirect():
    client = TestClient(app)
    resp = client.get("/redirect", params={"target_url": "https://example.com/dashboard?view=home"})
    assert resp.status_code == 200


def test_guard_disabled_behavior(monkeypatch):
    """Demonstrates that when GUARD_ENABLED is false, attacks pass through successfully."""
    # Create isolated app with middleware disabled
    from fastapi import FastAPI
    test_app = FastAPI()
    test_app.add_middleware(HomoglyphGuardMiddleware, enabled=False)

    @test_app.post("/register")
    async def reg(payload: dict):
        return {"status": "registered", "username": payload.get("username")}

    client = TestClient(test_app)
    # Cyrillic 'а' inside 'admin'
    cyrillic_admin = "\u0430dmin"
    resp = client.post("/register", json={"username": cyrillic_admin})
    # Attack SUCCEEDS without the guard
    assert resp.status_code == 200
    assert resp.json()["username"] == cyrillic_admin
