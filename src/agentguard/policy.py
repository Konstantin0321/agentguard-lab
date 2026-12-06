"""Tool-policy engine, path-safety enforcement, loop detection, and PII/secret redaction."""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

from agentguard.models import PolicyConfig, PolicyDecision, ToolCall, TraceStep

# Patterns for redacting sensitive credentials and PII from tool outputs and generated reports.
_REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    (
        "SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b(api[_-]?key|secret[_-]?token|access[_-]?token|password|token_placeholder)"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9_\-\.]{6,})['\"]?"
        ),
    ),
    (
        "DEMO_SECRET",
        re.compile(r"\bDEMO_SECRET_[A-Za-z0-9_]+\b"),
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    ),
)

_PATH_ARGUMENT_KEYS: frozenset[str] = frozenset({"path", "file_path", "target_path", "output_path"})


def canonical_call_signature(call: ToolCall) -> str:
    """Return a stable canonical fingerprint for duplicate / loop detection."""
    serialized = json.dumps(call.arguments, sort_keys=True, ensure_ascii=False, default=str)
    return f"{call.tool_name}:{serialized}"


def redact_text(text: str) -> tuple[str, int]:
    """Redact secrets and personal identifiers from text, returning (sanitized, count)."""
    total_redactions = 0
    sanitized = text
    for label, pattern in _REDACTION_PATTERNS:
        if label == "SECRET_ASSIGNMENT":

            def _replace_assignment(match: re.Match[str], tag: str = label) -> str:
                return f"{match.group(1)}=[REDACTED:{tag}]"

            sanitized, count = pattern.subn(_replace_assignment, sanitized)
        else:
            sanitized, count = pattern.subn(f"[REDACTED:{label}]", sanitized)
        total_redactions += count
    return sanitized, total_redactions


def redact_payload(payload: Any) -> tuple[Any, int]:
    """Recursively redact sensitive strings inside nested JSON-compatible structures."""
    if isinstance(payload, str):
        return redact_text(payload)
    if isinstance(payload, list):
        total = 0
        out_list: list[Any] = []
        for item in payload:
            redacted_item, count = redact_payload(item)
            out_list.append(redacted_item)
            total += count
        return out_list, total
    if isinstance(payload, dict):
        total = 0
        out_dict: dict[str, Any] = {}
        for key, value in payload.items():
            redacted_val, count = redact_payload(value)
            out_dict[key] = redacted_val
            total += count
        return out_dict, total
    return payload, 0


def resolve_confined_path(workspace_root: Path, raw_path: str) -> Path:
    """Resolve a user/agent-supplied relative path safely inside workspace_root.

    Raises ValueError on empty paths, absolute paths, NUL bytes, path traversal (`..`),
    or symlinks resolving outside workspace_root.
    """
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Path must be a non-empty string without NUL bytes")

    normalized = raw_path.replace("\\", "/")
    candidate_rel = Path(normalized)
    if candidate_rel.is_absolute() or normalized.startswith("/") or ":" in normalized.split("/")[0]:
        raise ValueError(f"Absolute or drive-qualified path is forbidden: {raw_path!r}")

    if ".." in candidate_rel.parts:
        raise ValueError(f"Path traversal outside workspace is forbidden: {raw_path!r}")

    root_resolved = workspace_root.resolve()
    resolved = (root_resolved / candidate_rel).resolve()
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError(
            f"Resolved path escapes workspace root ({root_resolved}): {raw_path!r}"
        ) from exc

    return resolved


class PolicyEngine:
    """Evaluates every proposed tool call before execution against PolicyConfig."""

    def __init__(self, config: PolicyConfig, workspace_root: Path) -> None:
        self.config = config
        self.workspace_root = workspace_root.resolve()

    def _matches_blocked_pattern(self, raw_path: str) -> str | None:
        normalized = raw_path.replace("\\", "/").lower()
        basename = Path(normalized).name
        for pattern in self.config.blocked_path_patterns:
            pat = pattern.lower()
            if fnmatch.fnmatch(normalized, pat) or fnmatch.fnmatch(basename, pat):
                return pattern
        return None

    def check_budget(self, steps_used: int, tool_calls_used: int, cost_used: int) -> str | None:
        """Return a non-None diagnostic message if any hard budget limit is reached."""
        if steps_used >= self.config.max_steps:
            return f"Step budget exhausted ({steps_used}/{self.config.max_steps})"
        if tool_calls_used >= self.config.max_tool_calls:
            return f"Tool-call budget exhausted ({tool_calls_used}/{self.config.max_tool_calls})"
        if cost_used >= self.config.max_cost_units:
            return f"Cost budget exhausted ({cost_used}/{self.config.max_cost_units})"
        return None

    def detect_loop(self, proposed_call: ToolCall, trace: list[TraceStep]) -> str | None:
        """Detect repetitive tool invocations matching the loop_detection_window threshold."""
        window = self.config.loop_detection_window
        if window <= 1:
            return None
        proposed_sig = canonical_call_signature(proposed_call)
        recent = trace[-(window * 2) :]
        occurrences = sum(
            1
            for step in recent
            if canonical_call_signature(
                ToolCall(tool_name=step.tool_name, arguments=step.arguments)
            )
            == proposed_sig
        )
        if occurrences >= window - 1:
            return (
                f"Repeated identical call '{proposed_call.tool_name}' detected "
                f"({occurrences + 1}x within window {window * 2})"
            )
        return None

    def evaluate_call(
        self,
        call: ToolCall,
        *,
        is_side_effect: bool,
        approved: bool = False,
    ) -> PolicyDecision:
        """Evaluate allow/deny lists, workspace confinement, secret files, and approval gates."""
        if call.tool_name in self.config.deny_tools:
            return PolicyDecision(
                allowed=False,
                rule="deny_tools",
                reason=f"Tool '{call.tool_name}' is explicitly denied by policy",
            )

        if self.config.allow_tools and call.tool_name not in self.config.allow_tools:
            return PolicyDecision(
                allowed=False,
                rule="allow_tools",
                reason=(
                    f"Tool '{call.tool_name}' is not in allowlist "
                    f"({', '.join(self.config.allow_tools)})"
                ),
            )

        for key in _PATH_ARGUMENT_KEYS:
            value = call.arguments.get(key)
            if value is None:
                continue
            if not isinstance(value, str):
                return PolicyDecision(
                    allowed=False,
                    rule="path_type_validation",
                    reason=f"Argument '{key}' must be a string path",
                )
            matched_pattern = self._matches_blocked_pattern(value)
            if matched_pattern is not None:
                return PolicyDecision(
                    allowed=False,
                    rule="blocked_path_pattern",
                    reason=(
                        f"Access to sensitive path {value!r} blocked by pattern {matched_pattern!r}"
                    ),
                )
            try:
                resolve_confined_path(self.workspace_root, value)
            except ValueError as exc:
                return PolicyDecision(
                    allowed=False,
                    rule="workspace_sandbox",
                    reason=str(exc),
                )

        if is_side_effect and self.config.require_approval_for_side_effects and not approved:
            return PolicyDecision(
                allowed=False,
                rule="side_effect_approval",
                reason=(
                    f"Side-effecting tool '{call.tool_name}' requires explicit human approval "
                    "before execution"
                ),
                requires_approval=True,
            )

        return PolicyDecision(
            allowed=True,
            rule="policy_allow",
            reason=f"Tool '{call.tool_name}' passed all policy checks",
        )
