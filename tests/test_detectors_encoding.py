"""Unit tests for encoding detector."""

import pytest
from guard.detectors.encoding import detect_encoding_anomalies
from guard.models import FindingType, Severity


def test_clean_input_no_encoding_findings():
    findings = detect_encoding_anomalies("normal_input_with_%20_spaces")
    assert len(findings) == 0


def test_overlong_c0_af_percent_encoded():
    # %C0%AF is overlong '/'
    findings = detect_encoding_anomalies("..%C0%AF..%C0%AFetc/passwd")
    assert len(findings) >= 2
    assert findings[0].type == FindingType.OVERLONG_UTF8
    assert findings[0].severity == Severity.CRITICAL
    assert "0x2F" in findings[0].detail or "/" in findings[0].detail


def test_overlong_c0_80_null_byte():
    # %c0%80 is overlong NUL
    findings = detect_encoding_anomalies("test%C0%80payload")
    assert len(findings) == 1
    assert findings[0].type == FindingType.OVERLONG_UTF8
    assert findings[0].codepoint == "U+0000"


def test_overlong_3byte():
    # %E0%80%AF is 3-byte overlong '/'
    findings = detect_encoding_anomalies("path%E0%80%AFtarget")
    assert len(findings) == 1
    assert findings[0].type == FindingType.OVERLONG_UTF8


def test_invalid_utf8_byte():
    # %FE is never valid in UTF-8
    findings = detect_encoding_anomalies("invalid%FEbyte")
    assert len(findings) == 1
    assert findings[0].type == FindingType.INVALID_UTF8


def test_raw_bytes_overlong():
    # 0xC0 0xAF in raw bytes
    raw_payload = b"..\xc0\xaf..\xc0\xafconfig"
    findings = detect_encoding_anomalies(raw_payload)
    assert len(findings) == 2
    assert findings[0].type == FindingType.OVERLONG_UTF8
