"""
Unicode Normalization (NFKC) with fine-grained mutation tracking.

Security Context:
Compatibility decomposition (NFKC) folds stylized, circled, or fullwidth
characters into plain ASCII or canonical counterparts. For example:
- Fullwidth '＜' (U+FF1C) -> ASCII '<' (U+003C) (WAF/filter bypass)
- Circled 'ⓐ' (U+24D0) -> 'a' (U+0061) (Authentication bypass)
- Ligature 'ﬁ' (U+FB01) -> 'fi' (Token collision)

This module applies NFKC and tracks exactly where, what, and why characters
mutated, raising findings for security-sensitive transformations.
"""

import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List

from guard.models import Finding, FindingType, Severity

# ASCII syntax characters that are dangerous if produced via normalization
DANGEROUS_ASCII_TARGETS = set("<>\"'/\\;`&|{}()[]$")


@dataclass
class MutationRecord:
    """Detailed record of an individual character mutation under NFKC."""
    position: int
    original_char: str
    original_codepoint: str
    original_name: str
    normalized_char: str
    normalized_codepoints: str
    is_syntax_char: bool


@dataclass
class NormalizationResult:
    """Result of normalization with mutation audit trail."""
    original: str
    normalized: str
    changed: bool
    mutations: List[MutationRecord] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def _char_codepoint(ch: str) -> str:
    """Format single character as U+XXXX."""
    return f"U+{ord(ch):04X}"


def _str_codepoints(s: str) -> str:
    """Format string characters as space-separated U+XXXX."""
    return " ".join(f"U+{ord(c):04X}" for c in s)


def normalize_nfkc(text: str) -> NormalizationResult:
    """
    Applies NFKC normalization to input text, tracking all character mutations.
    
    If the string mutates under NFKC:
    - Flags every mutation with exact character, codepoint, and target.
    - Escalates severity to HIGH if a non-ASCII compatibility character mutates
      into an ASCII syntax character (< > / \\ etc.), indicating filter evasion.
    """
    if not isinstance(text, str):
        text = str(text)

    normalized_full = unicodedata.normalize("NFKC", text)
    changed = normalized_full != text
    mutations: List[MutationRecord] = []
    findings: List[Finding] = []

    if changed:
        for idx, ch in enumerate(text):
            norm_ch = unicodedata.normalize("NFKC", ch)
            if norm_ch != ch:
                orig_cp = _char_codepoint(ch)
                norm_cps = _str_codepoints(norm_ch)
                orig_name = unicodedata.name(ch, "UNKNOWN")
                
                # Check if mutation introduces a dangerous ASCII syntax character
                is_dangerous_syntax = any(c in DANGEROUS_ASCII_TARGETS for c in norm_ch) and ch not in DANGEROUS_ASCII_TARGETS

                mutations.append(
                    MutationRecord(
                        position=idx,
                        original_char=ch,
                        original_codepoint=orig_cp,
                        original_name=orig_name,
                        normalized_char=norm_ch,
                        normalized_codepoints=norm_cps,
                        is_syntax_char=is_dangerous_syntax,
                    )
                )

                severity = Severity.HIGH if is_dangerous_syntax else Severity.MEDIUM
                detail = (
                    f"NFKC mutation at index {idx}: '{ch}' ({orig_cp}, {orig_name}) "
                    f"normalized to '{norm_ch}' ({norm_cps})"
                )
                if is_dangerous_syntax:
                    detail += " [SYNTAX CHARACTER COLLISION]"

                findings.append(
                    Finding(
                        type=FindingType.NFKC_MUTATION,
                        severity=severity,
                        position=idx,
                        character=ch,
                        codepoint=orig_cp,
                        detail=detail,
                        context=f"...{text[max(0, idx - 3):min(len(text), idx + 4)]}...",
                    )
                )

    return NormalizationResult(
        original=text,
        normalized=normalized_full,
        changed=changed,
        mutations=mutations,
        findings=findings,
    )
