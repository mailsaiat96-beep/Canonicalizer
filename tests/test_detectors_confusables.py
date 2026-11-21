"""Unit tests for confusables detector."""

import pytest
from guard.detectors.confusables import compute_skeleton, detect_confusables
from guard.models import FindingType, Severity


def test_clean_ascii_no_findings():
    findings = detect_confusables("regular_user_123")
    assert len(findings) == 0


def test_exact_legitimate_protected_term():
    # If the user is legitimately named or queries 'admin', it's plain ASCII, so not a homoglyph spoof
    findings = detect_confusables("admin")
    assert len(findings) == 0


def test_cyrillic_homoglyph_admin():
    # 'а' is Cyrillic U+0430 inside 'admin'
    spoofed = "\u0430dmin"
    skel = compute_skeleton(spoofed)
    assert skel == "admin"
    findings = detect_confusables(spoofed)
    assert len(findings) >= 1
    assert findings[0].type == FindingType.CONFUSABLE_HOMOGLYPH
    assert findings[0].severity == Severity.CRITICAL
    assert "admin" in findings[0].detail


def test_whole_script_cyrillic_root():
    # 'rооt' where both 'о's are Cyrillic U+043E
    spoofed_root = "r\u043e\u043et"
    findings = detect_confusables(spoofed_root)
    assert len(findings) >= 1
    assert findings[0].type == FindingType.CONFUSABLE_HOMOGLYPH
    assert findings[0].severity == Severity.CRITICAL
    assert "root" in findings[0].detail


def test_greek_homoglyph_paypal():
    # 'pαypαl' where 'α' is Greek small alpha U+03B1
    spoofed_paypal = "p\u03b1yp\u03b1l"
    skel = compute_skeleton(spoofed_paypal)
    assert skel == "paypal"
    findings = detect_confusables(spoofed_paypal)
    assert len(findings) >= 1
    assert findings[0].type == FindingType.CONFUSABLE_HOMOGLYPH
    assert findings[0].severity == Severity.CRITICAL
    assert "paypal" in findings[0].detail


def test_fullwidth_homoglyph_google():
    # fullwidth 'ｇｏｏｇｌｅ' (U+FF47, U+FF4F, etc.)
    fullwidth_google = "ｇｏｏｇｌｅ"
    skel = compute_skeleton(fullwidth_google)
    assert skel == "google"
    findings = detect_confusables(fullwidth_google)
    assert len(findings) >= 1
    assert findings[0].type == FindingType.CONFUSABLE_HOMOGLYPH
    assert "google" in findings[0].detail


def test_custom_protected_list():
    custom_list = ["mybank", "vault"]
    # spoof 'mybаnk' with Cyrillic 'а'
    spoofed = "myb\u0430nk"
    findings = detect_confusables(spoofed, protected_terms=custom_list)
    assert len(findings) >= 1
    assert findings[0].severity == Severity.CRITICAL
    assert "mybank" in findings[0].detail
