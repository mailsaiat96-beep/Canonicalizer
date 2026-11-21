"""Unit tests for policy engine."""

import pytest
from guard.models import Action, FieldType, FindingType
from guard.policy import evaluate_field


def test_clean_username_allowed():
    decision = evaluate_field("username", "alice_smith_99", field_type=FieldType.USERNAME)
    assert decision.action == Action.ALLOW
    assert not decision.is_blocked
    assert len(decision.findings) == 0


def test_mixed_script_in_username_blocked():
    # Cyrillic 'а' inside 'pаypal'
    cyrillic_a = "\u0430"
    decision = evaluate_field("username", f"p{cyrillic_a}ypal", field_type=FieldType.USERNAME)
    assert decision.action == Action.BLOCK
    assert decision.is_blocked
    assert any(f.type == FindingType.MIXED_SCRIPT for f in decision.findings)


def test_homoglyph_admin_username_blocked():
    # Cyrillic 'а' inside 'admin'
    decision = evaluate_field("username", "\u0430dmin", field_type=FieldType.USERNAME)
    assert decision.action == Action.BLOCK
    assert decision.is_blocked
    assert any(f.type == FindingType.CONFUSABLE_HOMOGLYPH for f in decision.findings)


def test_invisible_char_in_username_blocked():
    # Zero-width space inside username
    decision = evaluate_field("username", "super\u200Buser", field_type=FieldType.USERNAME)
    assert decision.action == Action.BLOCK
    assert decision.is_blocked
    assert any(f.type == FindingType.INVISIBLE_CHAR for f in decision.findings)


def test_multilingual_free_text_allowed():
    # Hindi Devanagari
    res_hi = evaluate_field("query", "नमस्ते दुनिया, मैं खोज रहा हूँ", field_type=FieldType.FREE_TEXT)
    assert res_hi.action == Action.ALLOW
    assert not res_hi.is_blocked

    # Tamil
    res_ta = evaluate_field("query", "வணக்கம் நண்பா", field_type=FieldType.FREE_TEXT)
    assert res_ta.action == Action.ALLOW

    # Arabic
    res_ar = evaluate_field("query", "مرحبا بكم في هذا الموقع", field_type=FieldType.FREE_TEXT)
    assert res_ar.action == Action.ALLOW

    # European accented names
    res_fr = evaluate_field("query", "François Renée Müller", field_type=FieldType.FREE_TEXT)
    assert res_fr.action == Action.ALLOW


def test_free_text_indic_joiner_allowed():
    # Hindi word with ZWNJ (U+200C)
    hindi_with_zwnj = "\u0915\u094D\u200C\u0937"
    decision = evaluate_field("comment", hindi_with_zwnj, field_type=FieldType.FREE_TEXT)
    assert decision.action == Action.ALLOW


def test_free_text_bidi_override_attack_blocked():
    # Trojan source in free text
    bidi_attack = "Check this file: invoice\u202Efdp.exe"
    decision = evaluate_field("comment", bidi_attack, field_type=FieldType.FREE_TEXT)
    assert decision.action == Action.BLOCK
    assert any(f.type == FindingType.BIDI_CONTROL for f in decision.findings)


def test_url_overlong_utf8_blocked():
    # Overlong traversal in URL
    decision = evaluate_field("redirect_url", "https://example.com/..%C0%AFadmin", field_type=FieldType.URL)
    assert decision.action == Action.BLOCK
    assert any(f.type == FindingType.OVERLONG_UTF8 for f in decision.findings)


def test_url_nested_encoding_blocked():
    # Double encoded path traversal
    decision = evaluate_field("redirect_url", "https://example.com/%252Fadmin", field_type=FieldType.URL)
    assert decision.action == Action.BLOCK
    assert any(f.type == FindingType.NESTED_ENCODING for f in decision.findings)


def test_clean_url_allowed():
    decision = evaluate_field("redirect_url", "https://example.com/dashboard?tab=overview", field_type=FieldType.URL)
    assert decision.action == Action.ALLOW
