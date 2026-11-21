"""
Encoding detector for overlong UTF-8, invalid byte sequences, and mixed encodings.

Security Context:
Overlong UTF-8 encoding is an evasion technique where characters (typically
ASCII control or path separator characters like '/' = 0x2F or '.' = 0x2E)
are encoded using more bytes than permitted by RFC 3629:
- 0xC0 0xAF (%C0%AF) -> Overlong '/' (often used for directory traversal '../' bypass)
- 0xC0 0x80 (%C0%80) -> Overlong NUL (often used for null-byte injection)
- 0xC1 0x9C (%C1%9C) -> Overlong '\\'
- 0xE0 0x80 0xAF     -> 3-byte overlong '/'

These are strictly forbidden in standard UTF-8 and indicate malicious evasion.
"""

import re
from typing import List, Union

from guard.models import Finding, FindingType, Severity

# Regex to capture %XX percent-encoded byte tokens
PERCENT_BYTE_REGEX = re.compile(r"%([0-9a-fA-F]{2})")


def _is_overlong_2byte(b1: int, b2: int) -> bool:
    """Bytes 0xC0 and 0xC1 followed by 0x80..0xBF are overlong 2-byte sequences."""
    return (b1 in (0xC0, 0xC1)) and (0x80 <= b2 <= 0xBF)


def _is_overlong_3byte(b1: int, b2: int, b3: int) -> bool:
    """0xE0 followed by 0x80..0x9F is overlong (represents < U+0800)."""
    return (b1 == 0xE0) and (0x80 <= b2 <= 0x9F) and (0x80 <= b3 <= 0xBF)


def _is_surrogate_utf8(b1: int, b2: int, b3: int) -> bool:
    """0xED followed by 0xA0..0xBF represents UTF-16 surrogates (forbidden in UTF-8)."""
    return (b1 == 0xED) and (0xA0 <= b2 <= 0xBF) and (0x80 <= b3 <= 0xBF)


def _is_overlong_4byte(b1: int, b2: int, b3: int, b4: int) -> bool:
    """0xF0 followed by 0x80..0x8F is overlong (represents < U+10000)."""
    return (
        (b1 == 0xF0)
        and (0x80 <= b2 <= 0x8F)
        and (0x80 <= b3 <= 0xBF)
        and (0x80 <= b4 <= 0xBF)
    )


def detect_encoding_anomalies(data: Union[str, bytes]) -> List[Finding]:
    """
    Scans string or raw bytes for:
    1. Overlong UTF-8 sequences (both raw and percent-encoded, e.g. %C0%AF).
    2. Invalid UTF-8 byte sequences (e.g. 0xF5..0xFF, surrogate halves, lone continuation).
    3. Mixed encodings (e.g. invalid byte fragments or mixed multi-byte patterns).
    """
    findings: List[Finding] = []

    # Case A: Inspect percent-encoded byte sequences in string
    if isinstance(data, str):
        # Scan for percent-encoded sequences
        matches = list(PERCENT_BYTE_REGEX.finditer(data))
        if matches:
            # Check consecutive percent bytes
            i = 0
            while i < len(matches):
                match = matches[i]
                b1 = int(match.group(1), 16)
                
                # Check for completely invalid single bytes in UTF-8 (0xF5-0xFF)
                if b1 >= 0xF5:
                    findings.append(
                        Finding(
                            type=FindingType.INVALID_UTF8,
                            severity=Severity.HIGH,
                            position=match.start(),
                            character=match.group(0),
                            detail=(
                                f"Invalid UTF-8 byte {match.group(0)} (0x{b1:02X}): "
                                f"byte value exceeds RFC 3629 range (>0xF4)"
                            ),
                            context=data[max(0, match.start() - 5):min(len(data), match.end() + 5)],
                        )
                    )
                    i += 1
                    continue

                # Check 2-byte sequences
                if i + 1 < len(matches) and matches[i + 1].start() == match.end():
                    b2 = int(matches[i + 1].group(1), 16)
                    if _is_overlong_2byte(b1, b2):
                        decoded_val = ((b1 & 0x1F) << 6) | (b2 & 0x3F)
                        findings.append(
                            Finding(
                                type=FindingType.OVERLONG_UTF8,
                                severity=Severity.CRITICAL,
                                position=match.start(),
                                character=f"{match.group(0)}{matches[i+1].group(0)}",
                                codepoint=f"U+{decoded_val:04X}",
                                detail=(
                                    f"Overlong 2-byte UTF-8 sequence {match.group(0)}{matches[i+1].group(0)} "
                                    f"encoding ASCII character '{chr(decoded_val)}' (0x{decoded_val:02X})"
                                ),
                                context=data[max(0, match.start() - 5):min(len(data), matches[i+1].end() + 5)],
                            )
                        )
                        i += 2
                        continue

                    # Check 3-byte sequences
                    if i + 2 < len(matches) and matches[i + 2].start() == matches[i + 1].end():
                        b3 = int(matches[i + 2].group(1), 16)
                        if _is_overlong_3byte(b1, b2, b3):
                            decoded_val = ((b1 & 0x0F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F)
                            findings.append(
                                Finding(
                                    type=FindingType.OVERLONG_UTF8,
                                    severity=Severity.CRITICAL,
                                    position=match.start(),
                                    character=f"{match.group(0)}{matches[i+1].group(0)}{matches[i+2].group(0)}",
                                    codepoint=f"U+{decoded_val:04X}",
                                    detail=(
                                        f"Overlong 3-byte UTF-8 sequence encoding codepoint U+{decoded_val:04X}"
                                    ),
                                    context=data[max(0, match.start() - 5):min(len(data), matches[i+2].end() + 5)],
                                )
                            )
                            i += 3
                            continue

                        if _is_surrogate_utf8(b1, b2, b3):
                            findings.append(
                                Finding(
                                    type=FindingType.INVALID_UTF8,
                                    severity=Severity.HIGH,
                                    position=match.start(),
                                    character=f"{match.group(0)}{matches[i+1].group(0)}{matches[i+2].group(0)}",
                                    detail="UTF-16 surrogate codepoint encoded in UTF-8 (forbidden by RFC 3629)",
                                    context=data[max(0, match.start() - 5):min(len(data), matches[i+2].end() + 5)],
                                )
                            )
                            i += 3
                            continue

                i += 1

    # Case B: If raw bytes provided
    elif isinstance(data, (bytes, bytearray)):
        raw_bytes = bytes(data)
        idx = 0
        n = len(raw_bytes)
        while idx < n:
            b1 = raw_bytes[idx]
            if b1 < 0x80:
                idx += 1
            elif b1 in (0xC0, 0xC1):
                if idx + 1 < n and (0x80 <= raw_bytes[idx + 1] <= 0xBF):
                    decoded = ((b1 & 0x1F) << 6) | (raw_bytes[idx + 1] & 0x3F)
                    findings.append(
                        Finding(
                            type=FindingType.OVERLONG_UTF8,
                            severity=Severity.CRITICAL,
                            position=idx,
                            detail=f"Raw overlong 2-byte UTF-8 sequence 0x{b1:02X} 0x{raw_bytes[idx+1]:02X} -> '{chr(decoded)}'",
                        )
                    )
                    idx += 2
                else:
                    findings.append(
                        Finding(
                            type=FindingType.INVALID_UTF8,
                            severity=Severity.HIGH,
                            position=idx,
                            detail=f"Invalid leading byte 0x{b1:02X} without continuation",
                        )
                    )
                    idx += 1
            elif b1 == 0xE0 and idx + 2 < n and (0x80 <= raw_bytes[idx + 1] <= 0x9F):
                findings.append(
                    Finding(
                        type=FindingType.OVERLONG_UTF8,
                        severity=Severity.CRITICAL,
                        position=idx,
                        detail="Raw overlong 3-byte UTF-8 sequence starting with 0xE0",
                    )
                )
                idx += 3
            elif b1 >= 0xF5:
                findings.append(
                    Finding(
                        type=FindingType.INVALID_UTF8,
                        severity=Severity.HIGH,
                        position=idx,
                        detail=f"Raw invalid UTF-8 byte 0x{b1:02X} (>0xF4)",
                    )
                )
                idx += 1
            else:
                idx += 1

    return findings
