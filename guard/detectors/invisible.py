"""
Invisible character and Bidirectional (Bidi) override detector.

Security Context:
1. Trojan Source (CVE-2021-42574):
   Adversaries use Bidi override controls (especially U+202E Right-to-Left Override)
   to visually invert source code tokens or file extensions. For example,
   'payload\u202Etxt.exe' visually appears to the user as 'payloadexe.txt'.

2. Zero-Width Evasion:
   Zero-width characters (e.g., U+200B ZWSP, U+FEFF BOM) are inserted inside
   keywords ('ad\u200Bmin') to bypass simple string equality or regex filters
   while remaining visually indistinguishable.

3. Unicode Categories:
   - Cf (Format control)
   - Zl (Line separator U+2028)
   - Zp (Paragraph separator U+2029)
"""

import unicodedata
from typing import List

from guard.models import Finding, FindingType, Severity

# Explicit set of Bidirectional control code points
BIDI_OVERRIDES = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING (LRE)",
    0x202B: "RIGHT-TO-LEFT EMBEDDING (RLE)",
    0x202C: "POP DIRECTIONAL FORMATTING (PDF)",
    0x202D: "LEFT-TO-RIGHT OVERRIDE (LRO)",
    0x202E: "RIGHT-TO-LEFT OVERRIDE (RLO) [Trojan Source]",
    0x2066: "LEFT-TO-RIGHT ISOLATE (LRI)",
    0x2067: "RIGHT-TO-LEFT ISOLATE (RLI)",
    0x2068: "FIRST STRONG ISOLATE (FSI)",
    0x2069: "POP DIRECTIONAL ISOLATE (PDI)",
}

# Explicit zero-width and invisible control code points
ZERO_WIDTH_CHARS = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER (ZWNJ)",
    0x200D: "ZERO WIDTH JOINER (ZWJ)",
    0x2060: "WORD JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0x00AD: "SOFT HYPHEN",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
}


def detect_invisible_and_bidi(text: str) -> List[Finding]:
    """
    Detects zero-width characters, bidi overrides, and stealth Unicode categories (Cf, Zl, Zp).
    """
    if not isinstance(text, str):
        text = str(text)

    findings: List[Finding] = []

    for idx, ch in enumerate(text):
        cp = ord(ch)
        cat = unicodedata.category(ch)
        cp_hex = f"U+{cp:04X}"
        name = unicodedata.name(ch, "CONTROL / FORMAT")

        # 1. Bidi Overrides (CRITICAL/HIGH severity)
        if cp in BIDI_OVERRIDES:
            desc = BIDI_OVERRIDES[cp]
            findings.append(
                Finding(
                    type=FindingType.BIDI_CONTROL,
                    severity=Severity.CRITICAL if cp == 0x202E else Severity.HIGH,
                    position=idx,
                    character=ch,
                    codepoint=cp_hex,
                    detail=f"Bidi control character detected at index {idx}: {desc} ({cp_hex})",
                    context=f"...{text[max(0, idx - 3):min(len(text), idx + 4)]}...",
                )
            )
            continue

        # 2. Zero-Width characters
        if cp in ZERO_WIDTH_CHARS:
            desc = ZERO_WIDTH_CHARS[cp]
            # ZWNJ (U+200C) and ZWJ (U+200D) have legitimate use in Indic/Arabic scripts
            is_joiner = cp in (0x200C, 0x200D)
            findings.append(
                Finding(
                    type=FindingType.INVISIBLE_CHAR,
                    severity=Severity.MEDIUM if is_joiner else Severity.HIGH,
                    position=idx,
                    character=ch,
                    codepoint=cp_hex,
                    detail=f"Invisible zero-width character detected at index {idx}: {desc} ({cp_hex})",
                    context=f"...{text[max(0, idx - 3):min(len(text), idx + 4)]}...",
                )
            )
            continue

        # 3. Unicode Format (Cf) or Line/Paragraph separators (Zl, Zp)
        if cat in ("Cf", "Zl", "Zp"):
            findings.append(
                Finding(
                    type=FindingType.INVISIBLE_CHAR,
                    severity=Severity.HIGH if cat in ("Zl", "Zp") else Severity.MEDIUM,
                    position=idx,
                    character=ch,
                    codepoint=cp_hex,
                    detail=f"Disallowed Unicode category '{cat}' at index {idx}: {name} ({cp_hex})",
                    context=f"...{text[max(0, idx - 3):min(len(text), idx + 4)]}...",
                )
            )

    return findings
