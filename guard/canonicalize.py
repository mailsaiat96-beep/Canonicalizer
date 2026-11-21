"""
Iterative canonicalization engine for detecting nested encoding attacks.

Security Context:
Attackers frequently use double-URL-encoding (%252F -> %2F -> /) or mixed
HTML/URL encoding to bypass WAFs and naive regex filters. This module repeatedly
decodes input until fixpoint or max_depth is reached. More than 1 layer of
decoding is flagged as a nested encoding exploit.
"""

import html
import urllib.parse
from dataclasses import dataclass, field
from typing import List

from guard.models import Finding, FindingType, Severity


@dataclass
class CanonicalizationResult:
    """Summary of the iterative canonicalization process."""
    original: str
    canonical: str
    layers: int
    steps: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def canonicalize(text: str, max_depth: int = 3) -> CanonicalizationResult:
    """
    Iteratively decodes URL percent-encoding and HTML entity encoding up to max_depth.
    
    Rule:
    - 0 layers: Clean, raw string.
    - 1 layer: Standard single encoding (often benign for web inputs, e.g. %20 -> space).
    - >1 layers: Nested/double encoding detected -> raises NESTED_ENCODING finding.
    - If text keeps mutating beyond max_depth -> raises HIGH severity finding.
    """
    if not isinstance(text, str):
        text = str(text)

    current = text
    steps = [current]
    findings: List[Finding] = []
    layers = 0

    while layers < max_depth:
        # Check URL decoding
        url_decoded = urllib.parse.unquote(current)
        if url_decoded != current:
            current = url_decoded
            layers += 1
            steps.append(current)
            continue

        # Check HTML entity decoding
        html_decoded = html.unescape(current)
        if html_decoded != current:
            current = html_decoded
            layers += 1
            steps.append(current)
            continue

        # No further decoding changes -> stable fixed-point reached
        break

    # If we stopped because we hit max_depth, check if more layers remained
    if layers >= max_depth:
        has_more_url = urllib.parse.unquote(current) != current
        has_more_html = html.unescape(current) != current
        if has_more_url or has_more_html:
            findings.append(
                Finding(
                    type=FindingType.NESTED_ENCODING,
                    severity=Severity.HIGH,
                    detail=(
                        f"Excessive nested encoding: input exceeds maximum "
                        f"canonicalization depth of {max_depth} layers"
                    ),
                    context=f"final_state: {current[:50]}",
                )
            )

    # Core requirement: More than 1 layer must raise a finding
    if layers > 1 and not findings:
        findings.append(
            Finding(
                type=FindingType.NESTED_ENCODING,
                severity=Severity.HIGH,
                detail=f"Nested encoding detected: resolved across {layers} decode layers",
                context=f"original: {text[:40]} -> canonical: {current[:40]}",
            )
        )

    return CanonicalizationResult(
        original=text,
        canonical=current,
        layers=layers,
        steps=steps,
        findings=findings,
    )
