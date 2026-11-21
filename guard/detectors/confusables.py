"""
UTS #39-style confusable homoglyph detector with offline fallback mapping.

Security Context:
Attackers exploit visually indistinguishable characters across different Unicode
scripts (e.g. Cyrillic 'а', Greek 'α', fullwidth 'ａ') to impersonate high-value
targets (admin, root, paypal, google) or bypass authentication and authorization
controls.

This module computes a UTS #39-style skeleton representation of input tokens
and compares them against a configurable protected-terms list.
"""

import re
import unicodedata
from typing import Dict, Iterable, List, Optional, Set, Tuple

from guard.models import Finding, FindingType, Severity

# Attempt importing external confusable_homoglyphs package, with graceful fallback
try:
    import confusable_homoglyphs.confusables as ch_confusables
    HAS_CONFUSABLE_PACKAGE = True
except ImportError:
    HAS_CONFUSABLE_PACKAGE = False


# Built-in robust offline fallback mapping of common Latin lookalikes
OFFLINE_HOMOGLYPH_MAP: Dict[str, str] = {
    # Cyrillic lowercase lookalikes
    "\u0430": "a",  # Cyrillic small 'а'
    "\u0441": "c",  # Cyrillic small 'с'
    "\u0435": "e",  # Cyrillic small 'е'
    "\u043e": "o",  # Cyrillic small 'о'
    "\u0440": "p",  # Cyrillic small 'р'
    "\u0455": "s",  # Cyrillic small 'ѕ'
    "\u0445": "x",  # Cyrillic small 'х'
    "\u0443": "y",  # Cyrillic small 'у'
    "\u0456": "i",  # Cyrillic small 'і'
    "\u0458": "j",  # Cyrillic small 'ј'
    "\u0501": "d",  # Cyrillic small 'ԁ'
    "\u04bb": "h",  # Cyrillic small 'һ'
    "\u051b": "q",  # Cyrillic small 'ԛ'
    "\u051d": "w",  # Cyrillic small 'ԝ'
    # Cyrillic uppercase lookalikes
    "\u0410": "A",  # Cyrillic capital 'А'
    "\u0412": "B",  # Cyrillic capital 'В'
    "\u0421": "C",  # Cyrillic capital 'С'
    "\u0415": "E",  # Cyrillic capital 'Е'
    "\u041d": "H",  # Cyrillic capital 'Н'
    "\u0406": "I",  # Cyrillic capital 'І'
    "\u0408": "J",  # Cyrillic capital 'Ј'
    "\u041a": "K",  # Cyrillic capital 'К'
    "\u041c": "M",  # Cyrillic capital 'М'
    "\u041e": "O",  # Cyrillic capital 'О'
    "\u0420": "P",  # Cyrillic capital 'Р'
    "\u0422": "T",  # Cyrillic capital 'Т'
    "\u0425": "X",  # Cyrillic capital 'Х'
    "\u0423": "Y",  # Cyrillic capital 'Ү'
    # Greek lowercase lookalikes
    "\u03b1": "a",  # Greek small 'α'
    "\u03b2": "b",  # Greek small 'β'
    "\u03b5": "e",  # Greek small 'ε'
    "\u03b9": "i",  # Greek small 'ι'
    "\u03ba": "k",  # Greek small 'κ'
    "\u03bf": "o",  # Greek small 'ο'
    "\u03c1": "p",  # Greek small 'ρ'
    "\u03c4": "t",  # Greek small 'τ'
    "\u03bd": "v",  # Greek small 'ν'
    "\u03c7": "x",  # Greek small 'χ'
    # Greek uppercase lookalikes
    "\u0391": "A",  # Greek capital 'Α'
    "\u0392": "B",  # Greek capital 'Β'
    "\u0395": "E",  # Greek capital 'Ε'
    "\u0396": "Z",  # Greek capital 'Ζ'
    "\u0397": "H",  # Greek capital 'Η'
    "\u0399": "I",  # Greek capital 'Ι'
    "\u039a": "K",  # Greek capital 'Κ'
    "\u039c": "M",  # Greek capital 'Μ'
    "\u039d": "N",  # Greek capital 'Ν'
    "\u039f": "O",  # Greek capital 'Ο'
    "\u03a1": "P",  # Greek capital 'Ρ'
    "\u03a4": "T",  # Greek capital 'Τ'
    "\u03a5": "Y",  # Greek capital 'Υ'
    "\u03a7": "X",  # Greek capital 'Χ'
    # Cherokee lookalikes
    "\u13aa": "A",
    "\u13b3": "B",
    "\u13df": "C",
    "\u13ac": "E",
    "\u13bb": "H",
    "\u13e6": "K",
    "\u13b7": "M",
    "\u13a1": "R",
    "\u13a2": "T",
    "\u13b4": "W",
    "\u13c3": "Z",
}

# Add fullwidth characters (U+FF01 to U+FF5E)
for _i in range(0x21, 0x7F):
    _fullwidth_ch = chr(0xFF01 + (_i - 0x21))
    _ascii_ch = chr(_i)
    OFFLINE_HOMOGLYPH_MAP[_fullwidth_ch] = _ascii_ch


DEFAULT_PROTECTED_TERMS = {
    "admin",
    "administrator",
    "root",
    "system",
    "support",
    "security",
    "google",
    "paypal",
    "microsoft",
    "apple",
    "amazon",
    "bank",
    "login",
    "signin",
    "auth",
    "official",
    "mod",
    "moderator",
}


def compute_skeleton(text: str) -> str:
    """
    Computes a UTS #39-style skeleton transformation.
    
    1. Normalizes compatibility characters with NFKD.
    2. Maps confusable lookalikes (Cyrillic, Greek, fullwidth, etc.) to canonical Latin prototypes.
    3. Lowers case for case-insensitive skeleton matching.
    """
    # Step 1: Compatibility decomposition
    decomposed = unicodedata.normalize("NFKD", text)

    # Step 2: Map confusable lookalikes
    skeleton_chars = []
    for ch in decomposed:
        if ch in OFFLINE_HOMOGLYPH_MAP:
            skeleton_chars.append(OFFLINE_HOMOGLYPH_MAP[ch])
        else:
            skeleton_chars.append(ch)

    skeleton_str = "".join(skeleton_chars)

    # Step 3: Re-apply NFKC to fold any composite characters created
    return unicodedata.normalize("NFKC", skeleton_str).lower()


def detect_confusables(
    text: str,
    protected_terms: Optional[Iterable[str]] = None,
) -> List[Finding]:
    """
    Detects confusable homoglyph impersonation attacks.
    
    1. Computes the skeleton for every token.
    2. Compares token skeleton against protected terms.
    3. If skeleton matches a protected term, but the token is not identical to that
       term in plain ASCII, it flags a CRITICAL severity homoglyph attack.
    4. Also checks individual characters against confusable homoglyphs.
    """
    if not isinstance(text, str):
        text = str(text)

    protected_set = set(t.lower() for t in (protected_terms or DEFAULT_PROTECTED_TERMS))
    findings: List[Finding] = []

    # Extract tokens and their starting positions
    tokens: List[Tuple[str, int]] = []
    for match in re.finditer(r"\S+", text):
        raw_token = match.group(0)
        start_idx = match.start()
        
        # Sub-tokens for domains or identifiers
        sub_tokens = list(re.finditer(r"[^\s.:/@?&=#_]+", raw_token))
        if sub_tokens:
            for sub in sub_tokens:
                tokens.append((sub.group(0), start_idx + sub.start()))
        else:
            tokens.append((raw_token, start_idx))

    for token, token_pos in tokens:
        token_lower = token.lower()
        skel = compute_skeleton(token)

        # Check if skeleton collides with a protected term
        if skel in protected_set:
            # If the token is NOT the clean ASCII protected term itself
            if token_lower != skel:
                findings.append(
                    Finding(
                        type=FindingType.CONFUSABLE_HOMOGLYPH,
                        severity=Severity.CRITICAL,
                        position=token_pos,
                        character=token,
                        detail=(
                            f"Visual homoglyph impersonation: token '{token}' has skeleton "
                            f"'{skel}', colliding with protected keyword '{skel}'"
                        ),
                        context=token,
                    )
                )
                continue

        # If token was not matching a protected term, check if it contains homoglyphs
        if skel != token_lower:
            # Check if any character in the token was mapped as a lookalike
            for idx, ch in enumerate(token):
                if ch in OFFLINE_HOMOGLYPH_MAP:
                    mapped_to = OFFLINE_HOMOGLYPH_MAP[ch]
                    cp = f"U+{ord(ch):04X}"
                    name = unicodedata.name(ch, "HOMOGLYPH")
                    findings.append(
                        Finding(
                            type=FindingType.CONFUSABLE_HOMOGLYPH,
                            severity=Severity.HIGH,
                            position=token_pos + idx,
                            character=ch,
                            codepoint=cp,
                            detail=(
                                f"Confusable homoglyph '{ch}' ({cp}, {name}) "
                                f"mimics Latin '{mapped_to}'"
                            ),
                            context=token,
                        )
                    )
                    break

    return findings
