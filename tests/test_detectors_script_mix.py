"""Unit tests for script_mix detector."""

import pytest
from guard.detectors.script_mix import detect_mixed_scripts, get_character_script
from guard.models import FindingType, Severity


def test_script_identification():
    assert get_character_script("a") == "Latin"
    assert get_character_script("\u0430") == "Cyrillic"  # Cyrillic small 'a'
    assert get_character_script("\u03b1") == "Greek"     # Greek small 'alpha'
    assert get_character_script("\u0928") == "Devanagari"
    assert get_character_script("1") == "Common"
    assert get_character_script("_") == "Common"


def test_clean_single_script_words_pass():
    # Pure English
    assert len(detect_mixed_scripts("admin user account")) == 0
    # Pure Russian Cyrillic (привет = hello)
    assert len(detect_mixed_scripts("привет пользователь")) == 0
    # Pure Hindi Devanagari (नमस्ते)
    assert len(detect_mixed_scripts("नमस्ते उपयोगकर्ता")) == 0
    # Pure Tamil (வணக்கம்)
    assert len(detect_mixed_scripts("வணக்கம் நண்பா")) == 0
    # Pure Arabic (مرحبا)
    assert len(detect_mixed_scripts("مرحبا صديقي")) == 0


def test_mixed_latin_cyrillic_attack():
    # 'pаypal' with Cyrillic 'а' (U+0430) at index 1
    cyrillic_a = "\u0430"
    spoofed_paypal = f"p{cyrillic_a}ypal"
    findings = detect_mixed_scripts(spoofed_paypal)
    assert len(findings) == 1
    assert findings[0].type == FindingType.MIXED_SCRIPT
    assert findings[0].severity == Severity.HIGH
    assert "Cyrillic" in findings[0].detail
    assert "Latin" in findings[0].detail


def test_mixed_latin_greek_attack():
    # 'micrοsoft' with Greek 'ο' (U+03BF)
    greek_omicron = "\u03bf"
    spoofed_ms = f"micr{greek_omicron}soft"
    findings = detect_mixed_scripts(spoofed_ms)
    assert len(findings) == 1
    assert findings[0].type == FindingType.MIXED_SCRIPT
    assert "Greek" in findings[0].detail


def test_common_characters_with_script():
    # Digits and symbols don't cause mixed script
    assert len(detect_mixed_scripts("admin_123-super")) == 0
    assert len(detect_mixed_scripts("user.name+test@example.com")) == 0


def test_legitimate_japanese_kanji_kana_mixing():
    # Japanese sentences mixing Kanji (Han) and Hiragana/Katakana
    assert len(detect_mixed_scripts("日本語のテキストです")) == 0
