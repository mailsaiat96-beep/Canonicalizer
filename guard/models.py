"""
Data models and finding definitions for Canonicalizer.

Designed for clear MTech viva explanation:
- Every detection produces a structured `Finding` with exact character, position, and rationale.
- Decisions categorize the disposition into ALLOW, FLAG, or BLOCK based on field policy.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, List, Optional


class FindingType(str, Enum):
    """Categorized vulnerability and evasion types."""
    NESTED_ENCODING = "nested_encoding"
    OVERLONG_UTF8 = "overlong_utf8"
    INVALID_UTF8 = "invalid_utf8"
    MIXED_ENCODING = "mixed_encoding"
    NFKC_MUTATION = "nfkc_mutation"
    MIXED_SCRIPT = "mixed_script"
    CONFUSABLE_HOMOGLYPH = "confusable_homoglyph"
    INVISIBLE_CHAR = "invisible_char"
    BIDI_CONTROL = "bidi_control"


class Severity(str, Enum):
    """Severity levels to support risk-based policy evaluation."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Action(str, Enum):
    """Policy action enforcement."""
    ALLOW = "ALLOW"
    FLAG = "FLAG"    # Log and monitor without rejecting
    BLOCK = "BLOCK"  # Immediately reject with HTTP 400


class FieldType(str, Enum):
    """Semantic context of the field being validated."""
    USERNAME = "username"
    URL = "url"
    EMAIL = "email"
    FREE_TEXT = "free_text"
    GENERIC = "generic"


@dataclass
class Finding:
    """Represents a single detected anomaly or security finding."""
    type: FindingType
    severity: Severity
    detail: str
    position: Optional[int] = None
    character: Optional[str] = None
    codepoint: Optional[str] = None
    context: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type.value if isinstance(self.type, FindingType) else str(self.type),
            "severity": self.severity.value if isinstance(self.severity, Severity) else str(self.severity),
            "detail": self.detail,
            "position": self.position,
            "character": self.character,
            "codepoint": self.codepoint,
            "context": self.context,
        }


@dataclass
class Decision:
    """Final enforcement decision returned by the policy engine."""
    action: Action
    field_name: str
    field_type: FieldType
    raw_value: str
    canonical_value: str
    normalized_value: str
    findings: List[Finding] = field(default_factory=list)
    reason: Optional[str] = None

    @property
    def is_blocked(self) -> bool:
        return self.action == Action.BLOCK

    @property
    def is_flagged(self) -> bool:
        return self.action == Action.FLAG

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "field_name": self.field_name,
            "field_type": self.field_type.value,
            "is_blocked": self.is_blocked,
            "is_flagged": self.is_flagged,
            "reason": self.reason,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "canonical_value": self.canonical_value,
            "normalized_value": self.normalized_value,
        }
