"""Unit tests for invisible and bidi detector."""

import pytest
from guard.detectors.invisible import detect_invisible_and_bidi
from guard.models import FindingType, Severity


def test_clean_text_no_invisible_chars():
    findings = detect_invisible_and_bidi("standard_username_42")
    assert len(findings) == 0


def test_zero_width_space_in_word():
    # 'ad\u200Bmin' -> zero width space inside 'admin'
    findings = detect_invisible_and_bidi("ad\u200Bmin")
    assert len(findings) == 1
    assert findings[0].type == FindingType.INVISIBLE_CHAR
    assert findings[0].codepoint == "U+200B"
    assert findings[0].position == 2


def test_bidi_right_to_left_override_trojan_source():
    # U+202E Right-to-Left Override
    payload = "image\u202Egnp.exe"
    findings = detect_invisible_and_bidi(payload)
    assert len(findings) == 1
    assert findings[0].type == FindingType.BIDI_CONTROL
    assert findings[0].severity == Severity.CRITICAL
    assert findings[0].codepoint == "U+202E"


def test_byte_order_mark_bom():
    # U+FEFF inside text
    findings = detect_invisible_and_bidi("user\uFEFFname")
    assert len(findings) == 1
    assert findings[0].type == FindingType.INVISIBLE_CHAR
    assert findings[0].codepoint == "U+FEFF"


def test_line_separator_zl():
    # U+2028 LINE SEPARATOR
    findings = detect_invisible_and_bidi("line1\u2028line2")
    assert len(findings) == 1
    assert findings[0].type == FindingType.INVISIBLE_CHAR
    assert findings[0].codepoint == "U+2028"
