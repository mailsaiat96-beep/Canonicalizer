"""
Mixed-script detection module for detecting character spoofing within tokens.

Security Context:
Attackers evade string filters or impersonate legitimate entities by mixing
visually identical characters from different alphabets within the same word
(e.g., mixing Cyrillic 'а' U+0430 with Latin 'p', 'y', 'p', 'a', 'l' to create 'pаypal').

Standard Unicode Architecture (UAX #24):
- Scripts: Latin, Cyrillic, Greek, Arabic, Devanagari, Tamil, Kannada, Han, etc.
- Common (digits, punctuation, spaces) and Inherited (accents) do NOT trigger mixed-script.
- Legitimate Japanese typography (Han + Hiragana + Katakana) is recognized.
"""

import functools
import re
from typing import Dict, List, Set, Tuple

import regex

from guard.models import Finding, FindingType, Severity

# Standard scripts list
COMMON_SCRIPTS = [
    "Latin", "Cyrillic", "Greek", "Arabic", "Devanagari", "Tamil", "Kannada",
    "Telugu", "Malayalam", "Bengali", "Gujarati", "Gurmukhi", "Oriya",
    "Han", "Hiragana", "Katakana", "Hangul", "Hebrew", "Thai", "Armenian",
    "Georgian", "Cherokee", "Ethiopic", "Khmer", "Myanmar", "Sinhala",
]

_SCRIPT_PATTERNS = {s: regex.compile(rf"^\p{{Script={s}}}$") for s in COMMON_SCRIPTS}
_COMMON_RE = regex.compile(r"^\p{Script=Common}$")
_INHERITED_RE = regex.compile(r"^\p{Script=Inherited}$")

# Permitted Japanese multi-script combination in natural text
JAPANESE_SCRIPTS = {"Han", "Hiragana", "Katakana"}

# Token separator: splits words on whitespace and typical punctuation delimiters
TOKEN_SPLIT_REGEX = re.compile(r"[\s,;:\/\\?#\[\]{}()<>\"'=+*|]+")


@functools.lru_cache(maxsize=4096)
def get_character_script(ch: str) -> str:
    """Returns the Unicode script for a character, or 'Common' / 'Inherited' / 'Unknown'."""
    if _COMMON_RE.match(ch):
        return "Common"
    if _INHERITED_RE.match(ch):
        return "Inherited"
    for script_name, pattern in _SCRIPT_PATTERNS.items():
        if pattern.match(ch):
            return script_name
    return "Unknown"


def detect_mixed_scripts(text: str, allow_japanese_mix: bool = True) -> List[Finding]:
    """
    Analyzes text token by token to detect mixed-script anomalies.
    
    A token is flagged as MIXED_SCRIPT if it contains characters from 2 or more
    distinct non-Common, non-Inherited scripts (e.g., Latin + Cyrillic).
    """
    if not isinstance(text, str):
        text = str(text)

    findings: List[Finding] = []
    
    # Split text into tokens while tracking start positions
    tokens: List[Tuple[str, int]] = []
    for match in re.finditer(r"\S+", text):
        raw_token = match.group(0)
        start_idx = match.start()
        
        # Further refine sub-tokens if separated by dots, dashes, slashes (e.g. domain labels or user IDs)
        sub_tokens = re.finditer(r"[^\s.:/@?&=#_]+", raw_token)
        found_sub = False
        for sub in sub_tokens:
            tokens.append((sub.group(0), start_idx + sub.start()))
            found_sub = True
        if not found_sub and raw_token:
            tokens.append((raw_token, start_idx))

    for token, token_pos in tokens:
        script_distribution: Dict[str, List[Tuple[int, str]]] = {}

        for rel_pos, ch in enumerate(token):
            script = get_character_script(ch)
            if script not in ("Common", "Inherited", "Unknown"):
                script_distribution.setdefault(script, []).append((token_pos + rel_pos, ch))

        distinct_scripts = set(script_distribution.keys())

        # If more than 1 distinct script is found in the single token
        if len(distinct_scripts) > 1:
            # Exception for legitimate Japanese mixed writing (Kanji + Kana)
            if allow_japanese_mix and distinct_scripts.issubset(JAPANESE_SCRIPTS):
                continue

            script_summary = ", ".join(
                f"{s} ({len(chars)} chars)" for s, chars in script_distribution.items()
            )
            
            # Find the minority/foreign characters within the token
            sorted_scripts = sorted(script_distribution.items(), key=lambda item: len(item[1]))
            minority_script, minority_chars = sorted_scripts[0]
            first_offending_pos, first_offending_ch = minority_chars[0]

            findings.append(
                Finding(
                    type=FindingType.MIXED_SCRIPT,
                    severity=Severity.HIGH,
                    position=first_offending_pos,
                    character=first_offending_ch,
                    detail=(
                        f"Mixed script detected in token '{token}': contains {script_summary}. "
                        f"Suspicious {minority_script} character '{first_offending_ch}'"
                    ),
                    context=token,
                )
            )

    return findings
