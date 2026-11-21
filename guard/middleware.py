"""
ASGI middleware adapter for Canonicalizer.

Zero-trust request inspection for web services:
- Path and query parameter inspection
- JSON and form-encoded request body parsing and replay
- Context-aware field policy enforcement
- Structured JSON logging of every detected anomaly
- Clean HTTP 400 rejection for policy violations
- Can be toggled on/off via GUARD_ENABLED environment variable
"""

import json
import logging
import os
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from guard.models import Action, Decision, FieldType
from guard.policy import evaluate_field

logger = logging.getLogger("canonicalizer")
if not logger.handlers:
    handler = logging.StreamHandler()
    formatter = logging.Formatter('{"time": "%(asctime)s", "guard": %(message)s}')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

# Global runtime state for dynamic toggle demonstration
_GUARD_RUNTIME_STATE = {"enabled": True}


def set_guard_enabled(enabled: bool) -> None:
    """Dynamically enables or disables the guard at runtime."""
    _GUARD_RUNTIME_STATE["enabled"] = bool(enabled)


def is_guard_enabled() -> bool:
    """Returns True if guard is currently enabled via env var and runtime state."""
    env_val = os.getenv("GUARD_ENABLED", "1").strip().lower()
    if env_val in ("0", "false", "no", "off"):
        return False
    return _GUARD_RUNTIME_STATE.get("enabled", True)


def infer_field_type(field_name: str) -> FieldType:
    """Heuristically determines the semantic field type from parameter name."""
    name_lower = field_name.lower()
    if any(k in name_lower for k in ("username", "user", "handle", "login_id", "login")):
        return FieldType.USERNAME
    if any(k in name_lower for k in ("url", "redirect", "target", "link", "href", "callback")):
        return FieldType.URL
    if "email" in name_lower:
        return FieldType.EMAIL
    if any(k in name_lower for k in ("query", "q", "search", "comment", "text", "bio", "desc", "message", "msg")):
        return FieldType.FREE_TEXT
    return FieldType.GENERIC


class HomoglyphGuardMiddleware:
    """
    Pure ASGI middleware for high-performance homoglyph and encoding inspection.
    """

    def __init__(
        self,
        app,
        enabled: Optional[bool] = None,
        field_type_overrides: Optional[Dict[str, FieldType]] = None,
    ):
        self.app = app
        if enabled is None:
            env_val = os.getenv("GUARD_ENABLED", "1").strip().lower()
            self.enabled = env_val not in ("0", "false", "no", "off")
        else:
            self.enabled = enabled

        self.field_type_overrides = field_type_overrides or {}

    async def __call__(self, scope: Dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope["type"] != "http" or not (self.enabled and is_guard_enabled()):
            await self.app(scope, receive, send)
            return

        fields_to_check: List[Tuple[str, str, FieldType]] = []

        # 1. Inspect URL Path
        raw_path = scope.get("path", "")
        if raw_path and raw_path != "/":
            fields_to_check.append(("request_path", raw_path, FieldType.URL))

        # 2. Inspect Query String
        raw_query = scope.get("query_string", b"").decode("latin-1")
        if raw_query:
            query_params = urllib.parse.parse_qs(raw_query, keep_blank_values=True)
            for qk, qvals in query_params.items():
                ft = self.field_type_overrides.get(qk, infer_field_type(qk))
                for qv in qvals:
                    fields_to_check.append((qk, qv, ft))

        # 3. Read and inspect Body (for POST, PUT, PATCH)
        method = scope.get("method", "GET").upper()
        body_bytes = b""
        if method in ("POST", "PUT", "PATCH"):
            more_body = True
            while more_body:
                message = await receive()
                body_bytes += message.get("body", b"")
                more_body = message.get("more_body", False)

            # Determine content type
            headers = dict(scope.get("headers", []))
            content_type = headers.get(b"content-type", b"").decode("latin-1").lower()

            if "application/json" in content_type and body_bytes:
                try:
                    data = json.loads(body_bytes.decode("utf-8", errors="surrogateescape"))
                    self._extract_json_fields(data, "", fields_to_check)
                except Exception:
                    pass
            elif "application/x-www-form-urlencoded" in content_type and body_bytes:
                try:
                    form_params = urllib.parse.parse_qs(
                        body_bytes.decode("utf-8", errors="surrogateescape"),
                        keep_blank_values=True,
                    )
                    for fk, fvals in form_params.items():
                        ft = self.field_type_overrides.get(fk, infer_field_type(fk))
                        for fv in fvals:
                            fields_to_check.append((fk, fv, ft))
                except Exception:
                    pass

            # Create replay receive channel so downstream route handlers get the body
            body_sent = False

            async def replay_receive():
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                return {"type": "http.request", "body": b"", "more_body": False}

            receive_to_use = replay_receive
        else:
            receive_to_use = receive

        # 4. Evaluate all fields against security policies
        flagged_decisions: List[Decision] = []
        for field_name, field_val, field_type in fields_to_check:
            decision = evaluate_field(field_name, field_val, field_type=field_type)

            if decision.findings:
                log_entry = {
                    "event": "guard_evaluation",
                    "path": raw_path,
                    "method": method,
                    "field": field_name,
                    "field_type": field_type.value,
                    "action": decision.action.value,
                    "findings_count": len(decision.findings),
                    "reason": decision.reason,
                    "findings": [f.to_dict() for f in decision.findings],
                }
                logger.warning(json.dumps(log_entry))

            if decision.action == Action.BLOCK:
                # Immediate HTTP 400 rejection
                resp_payload = json.dumps({
                    "error": "Input rejected by Canonicalizer security policy",
                    "field": field_name,
                    "field_type": field_type.value,
                    "reason": decision.reason,
                    "findings": [f.to_dict() for f in decision.findings],
                }).encode("utf-8")

                await send({
                    "type": "http.response.start",
                    "status": 400,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(resp_payload)).encode("ascii")),
                    ],
                })
                await send({
                    "type": "http.response.body",
                    "body": resp_payload,
                })
                return
            elif decision.action == Action.FLAG:
                flagged_decisions.append(decision)

        # Store findings on scope state if applicable
        if "state" not in scope:
            scope["state"] = {}
        scope["state"]["guard_findings"] = flagged_decisions

        # Forward request to downstream handler
        await self.app(scope, receive_to_use, send)

    def _extract_json_fields(
        self,
        data: Any,
        prefix: str,
        result: List[Tuple[str, str, FieldType]],
    ) -> None:
        """Recursively parses JSON into (key, value, FieldType) tuples."""
        if isinstance(data, dict):
            for k, v in data.items():
                field_key = f"{prefix}.{k}" if prefix else k
                self._extract_json_fields(v, field_key, result)
        elif isinstance(data, list):
            for idx, item in enumerate(data):
                field_key = f"{prefix}[{idx}]"
                self._extract_json_fields(item, field_key, result)
        elif isinstance(data, str):
            ft = self.field_type_overrides.get(prefix, infer_field_type(prefix))
            result.append((prefix, data, ft))
