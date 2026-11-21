"""Unit tests for normalize module."""

import pytest
from guard.models import FindingType, Severity
from guard.normalize import normalize_nfkc


def test_clean_ascii_no_mutation():
    res = normalize_nfkc("normal_user_123")
    assert not res.changed
    assert res.normalized == "normal_user_123"
    assert len(res.mutations) == 0
    assert len(res.findings) == 0


def test_fullwidth_angle_brackets_mutate_to_dangerous_syntax():
    # U+FF1C (FULLWIDTH LESS-THAN SIGN) -> '<'
    # U+FF1E (FULLWIDTH GREATER-THAN SIGN) -> '>'
    res = normalize_nfkc("＜script＞")
    assert res.changed
    assert res.normalized == "<script>"
    assert len(res.mutations) == 2
    assert res.mutations[0].position == 0
    assert res.mutations[0].original_char == "＜"
    assert res.mutations[0].normalized_char == "<"
    assert res.mutations[0].is_syntax_char is True

    # High severity because of dangerous syntax collision (< and >)
    assert any(f.severity == Severity.HIGH for f in res.findings)


def test_circled_letters_mutation():
    # U+24D0 (CIRCLED LATIN SMALL LETTER A) -> 'a'
    res = normalize_nfkc("ⓐdmin")
    assert res.changed
    assert res.normalized == "admin"
    assert len(res.mutations) == 1
    assert res.mutations[0].original_char == "ⓐ"
    assert res.mutations[0].normalized_char == "a"
    assert res.findings[0].type == FindingType.NFKC_MUTATION


def test_ligature_mutation():
    # U+FB01 (LATIN SMALL LIGATURE FI) -> 'fi'
    res = normalize_nfkc("ﬁle")
    assert res.changed
    assert res.normalized == "file"
    assert len(res.mutations) == 1
    assert res.mutations[0].original_char == "ﬁ"
    assert res.mutations[0].normalized_char == "fi"


def test_mathematical_bold_mutation():
    # U+1D41A U+1D41D U+1D426 U+1D422 U+1D427 (MATHEMATICAL BOLD admin)
    bold_admin = "𝐚𝐝𝐦𝐢𝐧"
    res = normalize_nfkc(bold_admin)
    assert res.changed
    assert res.normalized == "admin"
    assert len(res.mutations) == 5


def test_legitimate_multilingual_no_unwanted_mutation():
    # Devanagari 'नमस्ते' (namaste)
    res_hi = normalize_nfkc("नमस्ते")
    assert res_hi.normalized == "नमस्ते"
    assert len(res_hi.findings) == 0

    # Arabic 'مرحبا'
    res_ar = normalize_nfkc("مرحبا")
    assert res_ar.normalized == "مرحبا"
    assert len(res_ar.findings) == 0
