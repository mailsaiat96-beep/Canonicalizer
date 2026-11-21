"""
Policy Engine for field-level security enforcement and disposition.

Security Context:
Different input contexts have fundamentally different threat models:
- Usernames: Strict single-identity boundary. Mixed scripts or homoglyphs of protected
  terms (e.g. 'admin') represent account impersonation and must be BLOCKED.
- Free Text: Legitimate users post multilingual queries (Hindi, Tamil, Arabic, Kannada,
  Chinese, etc.). These must be ALLOWED without false positives, while still
  blocking dangerous Bidi overrides (U+202E Trojan Source) and overlong UTF-8 exploits.
- URLs: Redirect and resource targets must prevent nested encoding, overlong traversal,
  and homoglyph domain phishing.
"""

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set

from guard.canonicalize import canonicalize
from guard.detectors.confusables import DEFAULT_PROTECTED_TERMS, detect_confusables
from guard.detectors.encoding import detect_encoding_anomalies
from guard.detectors.invisible import detect_invisible_and_bidi
from guard.detectors.script_mix import detect_mixed_scripts, get_character_script
from guard.models import Action, Decision, FieldType, Finding, FindingType, Severity
from guard.normalize import normalize_nfkc

INDIC_AND_SEMITIC_SCRIPTS = {
    "Devanagari", "Tamil", "Kannada", "Telugu", "Malayalam",
    "Bengali", "Gujarati", "Gurmukhi", "Oriya", "Arabic", "Sinhala"
}


@dataclass
class FieldPolicy:
    """Configurable policy rule set for a field."""
    field_type: FieldType
    block_severities: Set[Severity] = field(
        default_factory=lambda: {Severity.HIGH, Severity.CRITICAL}
    )
    block_finding_types: Set[FindingType] = field(default_factory=set)
    flag_finding_types: Set[FindingType] = field(default_factory=set)
    allow_indic_joiners: bool = True
    protected_terms: Set[str] = field(
        default_factory=lambda: set(DEFAULT_PROTECTED_TERMS)
    )


# Pre-configured field policies
DEFAULT_POLICIES: Dict[FieldType, FieldPolicy] = {
    FieldType.USERNAME: FieldPolicy(
        field_type=FieldType.USERNAME,
        block_severities={Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM},
        block_finding_types={
            FindingType.CONFUSABLE_HOMOGLYPH,
            FindingType.MIXED_SCRIPT,
            FindingType.INVISIBLE_CHAR,
            FindingType.BIDI_CONTROL,
            FindingType.NESTED_ENCODING,
            FindingType.OVERLONG_UTF8,
            FindingType.NFKC_MUTATION,
        },
        allow_indic_joiners=False,  # Usernames should not contain hidden joiners
    ),
    FieldType.URL: FieldPolicy(
        field_type=FieldType.URL,
        block_severities={Severity.HIGH, Severity.CRITICAL},
        block_finding_types={
            FindingType.NESTED_ENCODING,
            FindingType.OVERLONG_UTF8,
            FindingType.BIDI_CONTROL,
            FindingType.CONFUSABLE_HOMOGLYPH,
            FindingType.INVALID_UTF8,
        },
        flag_finding_types={
            FindingType.MIXED_SCRIPT,
        },
    ),
    FieldType.EMAIL: FieldPolicy(
        field_type=FieldType.EMAIL,
        block_severities={Severity.HIGH, Severity.CRITICAL},
        block_finding_types={
            FindingType.CONFUSABLE_HOMOGLYPH,
            FindingType.MIXED_SCRIPT,
            FindingType.INVISIBLE_CHAR,
            FindingType.BIDI_CONTROL,
            FindingType.OVERLONG_UTF8,
            FindingType.NESTED_ENCODING,
        },
    ),
    FieldType.FREE_TEXT: FieldPolicy(
        field_type=FieldType.FREE_TEXT,
        # In free text, only critical exploits are blocked (Bidi override, overlong UTF-8, nested)
        block_severities={Severity.CRITICAL},
        block_finding_types={
            FindingType.BIDI_CONTROL,
            FindingType.OVERLONG_UTF8,
            FindingType.NESTED_ENCODING,
        },
        flag_finding_types={
            FindingType.NFKC_MUTATION,
            FindingType.MIXED_SCRIPT,
            FindingType.INVISIBLE_CHAR,
            FindingType.CONFUSABLE_HOMOGLYPH,
        },
        allow_indic_joiners=True,
    ),
    FieldType.GENERIC: FieldPolicy(
        field_type=FieldType.GENERIC,
        block_severities={Severity.HIGH, Severity.CRITICAL},
    ),
}


def _is_legitimate_indic_joiner(text: str, finding: Finding) -> bool:
    """
    Checks if a ZWJ (U+200D) or ZWNJ (U+200C) is surrounded by legitimate Indic/Semitic characters.
    """
    if finding.codepoint not in ("U+200C", "U+200D"):
        return False
    pos = finding.position
    if pos is None:
        return False

    prev_ch = text[pos - 1] if pos > 0 else ""
    next_ch = text[pos + 1] if pos + 1 < len(text) else ""

    prev_script = get_character_script(prev_ch) if prev_ch else ""
    next_script = get_character_script(next_ch) if next_ch else ""

    return (prev_script in INDIC_AND_SEMITIC_SCRIPTS) or (next_script in INDIC_AND_SEMITIC_SCRIPTS)


def evaluate_field(
    field_name: str,
    raw_value: str,
    field_type: FieldType = FieldType.GENERIC,
    custom_policy: Optional[FieldPolicy] = None,
) -> Decision:
    """
    Executes the full validation pipeline for a given field:
    1. Encoding anomalies detection
    2. Iterative canonicalization
    3. NFKC normalization with change tracking
    4. Invisible and Bidi detection
    5. Mixed-script detection
    6. Confusable homoglyphs & skeleton detection
    7. Policy evaluation and disposition (ALLOW / FLAG / BLOCK)
    """
    if not isinstance(raw_value, str):
        raw_value = str(raw_value)

    policy = custom_policy or DEFAULT_POLICIES.get(field_type, DEFAULT_POLICIES[FieldType.GENERIC])
    all_findings: List[Finding] = []

    # 1. Encoding anomalies on raw input (e.g. overlong %C0%AF, %FE)
    encoding_findings = detect_encoding_anomalies(raw_value)
    all_findings.extend(encoding_findings)

    # 2. Canonicalization (nested encoding check)
    canon_res = canonicalize(raw_value)
    all_findings.extend(canon_res.findings)
    canonical_str = canon_res.canonical

    # 3. Normalization (NFKC mutation check)
    norm_res = normalize_nfkc(canonical_str)
    all_findings.extend(norm_res.findings)
    normalized_str = norm_res.normalized

    # 4. Invisible & Bidi detection
    inv_findings = detect_invisible_and_bidi(canonical_str)
    all_findings.extend(inv_findings)

    # 5. Mixed-script detection
    script_findings = detect_mixed_scripts(canonical_str)
    all_findings.extend(script_findings)

    # 6. Confusable homoglyphs detection (UTS #39 skeleton matching)
    conf_findings = detect_confusables(
        canonical_str,
        protected_terms=policy.protected_terms,
    )
    all_findings.extend(conf_findings)

    # Deduplicate findings by (type, position, detail)
    unique_findings: List[Finding] = []
    seen_keys = set()
    for f in all_findings:
        # Check if legitimate Indic/Semitic joiner in free text
        if policy.allow_indic_joiners and _is_legitimate_indic_joiner(canonical_str, f):
            continue

        key = (f.type, f.position, f.codepoint, f.detail)
        if key not in seen_keys:
            seen_keys.add(key)
            unique_findings.append(f)

    # Policy Evaluation: determine Action
    action = Action.ALLOW
    block_reasons: List[str] = []
    flag_reasons: List[str] = []

    for f in unique_findings:
        should_block = False

        # Specific type block rule
        if f.type in policy.block_finding_types:
            should_block = True
        # Severity threshold block rule
        elif f.severity in policy.block_severities:
            should_block = True

        if should_block:
            action = Action.BLOCK
            block_reasons.append(f"[{f.severity.value}] {f.detail}")
        elif f.type in policy.flag_finding_types or f.severity in (Severity.MEDIUM, Severity.LOW):
            if action != Action.BLOCK:
                action = Action.FLAG
            flag_reasons.append(f"[{f.severity.value}] {f.detail}")

    final_reason = "; ".join(block_reasons) if block_reasons else ("; ".join(flag_reasons) if flag_reasons else None)

    return Decision(
        action=action,
        field_name=field_name,
        field_type=field_type,
        raw_value=raw_value,
        canonical_value=canonical_str,
        normalized_value=normalized_str,
        findings=unique_findings,
        reason=final_reason,
    )
