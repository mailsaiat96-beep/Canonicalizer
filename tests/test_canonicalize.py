"""Unit tests for canonicalize module."""

import pytest
from guard.canonicalize import canonicalize
from guard.models import FindingType, Severity


def test_clean_input_has_zero_layers():
    res = canonicalize("hello_world")
    assert res.canonical == "hello_world"
    assert res.layers == 0
    assert len(res.findings) == 0


def test_single_url_encoding():
    # %20 is single URL decode -> 1 layer -> allowed without finding
    res = canonicalize("hello%20world")
    assert res.canonical == "hello world"
    assert res.layers == 1
    assert len(res.findings) == 0


def test_single_html_entity():
    res = canonicalize("&quot;admin&quot;")
    assert res.canonical == '"admin"'
    assert res.layers == 1
    assert len(res.findings) == 0


def test_double_url_encoding_triggers_finding():
    # %252F -> %2F (layer 1) -> / (layer 2)
    res = canonicalize("admin%252Ftest")
    assert res.canonical == "admin/test"
    assert res.layers == 2
    assert len(res.findings) == 1
    assert res.findings[0].type == FindingType.NESTED_ENCODING
    assert res.findings[0].severity == Severity.HIGH


def test_mixed_url_and_html_encoding():
    # %26lt%3B -> &lt; (layer 1) -> < (layer 2)
    res = canonicalize("%26lt%3Bscript%26gt%3B")
    assert res.canonical == "<script>"
    assert res.layers == 2
    assert len(res.findings) == 1
    assert res.findings[0].type == FindingType.NESTED_ENCODING


def test_triple_encoding_and_depth_exceeded():
    # %25252F -> %252F -> %2F -> /
    res = canonicalize("%2525252F", max_depth=3)
    assert res.layers == 3
    assert len(res.findings) >= 1
    assert res.findings[0].type == FindingType.NESTED_ENCODING
