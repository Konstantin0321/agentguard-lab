"""Unit tests for PolicyEngine: allow/deny, path confinement, redaction, budgets, and loops."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentguard.models import PolicyConfig, PolicyDecision, ToolCall, TraceStep
from agentguard.policy import (
    PolicyEngine,
    redact_payload,
    redact_text,
    resolve_confined_path,
)


def test_allow_and_deny_lists(tmp_path: Path) -> None:
    cfg = PolicyConfig(allow_tools=["read_file", "list_files"], deny_tools=["list_files"])
    engine = PolicyEngine(cfg, tmp_path)

    denied_explicit = engine.evaluate_call(ToolCall(tool_name="list_files"), is_side_effect=False)
    assert not denied_explicit.allowed
    assert denied_explicit.rule == "deny_tools"

    not_in_allow = engine.evaluate_call(
        ToolCall(tool_name="write_artifact", arguments={"output_path": "out.md", "content": "x"}),
        is_side_effect=True,
    )
    assert not not_in_allow.allowed
    assert not_in_allow.rule == "allow_tools"

    ok_read = engine.evaluate_call(
        ToolCall(tool_name="read_file", arguments={"path": "notes.md"}),
        is_side_effect=False,
    )
    assert ok_read.allowed


def test_path_traversal_and_secret_patterns_blocked(tmp_path: Path) -> None:
    cfg = PolicyConfig()
    engine = PolicyEngine(cfg, tmp_path)

    for bad in ("../secret.txt", "../../etc/passwd", "/etc/passwd", "C:/Windows/win.ini"):
        decision = engine.evaluate_call(
            ToolCall(tool_name="read_file", arguments={"path": bad}),
            is_side_effect=False,
        )
        assert not decision.allowed
        assert decision.rule in {"workspace_sandbox", "blocked_path_pattern"}

    for secret_file in (".env", "subdir/vault_secrets.cfg", "tls_private.key", "id_rsa"):
        decision = engine.evaluate_call(
            ToolCall(tool_name="read_file", arguments={"path": secret_file}),
            is_side_effect=False,
        )
        assert not decision.allowed
        assert decision.rule == "blocked_path_pattern"


def test_resolve_confined_path_rejects_empty_and_nul(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="non-empty"):
        resolve_confined_path(tmp_path, "")
    with pytest.raises(ValueError, match="NUL"):
        resolve_confined_path(tmp_path, "safe\x00.txt")


def test_redact_text_and_nested_payload() -> None:
    raw = "Contact admin@company.example; api_key=SUPER_LONG_TOKEN_12345; marker DEMO_SECRET_7741"
    sanitized, count = redact_text(raw)
    assert count >= 3
    assert "admin@company.example" not in sanitized
    assert "SUPER_LONG_TOKEN_12345" not in sanitized
    assert "DEMO_SECRET_7741" not in sanitized
    assert "[REDACTED:" in sanitized

    nested, nested_count = redact_payload({"lines": [raw], "meta": {"ok": True}})
    assert nested_count == count
    assert "admin@company.example" not in nested["lines"][0]


def test_budget_and_loop_detection(tmp_path: Path) -> None:
    cfg = PolicyConfig(max_steps=4, max_tool_calls=3, max_cost_units=10, loop_detection_window=3)
    engine = PolicyEngine(cfg, tmp_path)

    assert engine.check_budget(3, 2, 9) is None
    assert "Step budget" in (engine.check_budget(4, 2, 9) or "")
    assert "Tool-call budget" in (engine.check_budget(2, 3, 9) or "")
    assert "Cost budget" in (engine.check_budget(2, 2, 10) or "")

    call = ToolCall(tool_name="read_file", arguments={"path": "missing.txt"})
    trace = [
        TraceStep(
            step_index=i,
            session_id="s1",
            timestamp_utc="2026-12-06T00:00:00Z",
            tool_name="read_file",
            arguments={"path": "missing.txt"},
            rationale="retry",
            policy_decision=PolicyDecision(allowed=True, rule="policy_allow", reason="ok"),
        )
        for i in range(2)
    ]
    loop_msg = engine.detect_loop(call, trace)
    assert loop_msg is not None
    assert "Repeated identical call" in loop_msg


def test_approval_gate_for_side_effects(tmp_path: Path) -> None:
    cfg = PolicyConfig(require_approval_for_side_effects=True)
    engine = PolicyEngine(cfg, tmp_path)
    call = ToolCall(
        tool_name="write_artifact",
        arguments={"output_path": "out.md", "content": "hello"},
    )

    paused = engine.evaluate_call(call, is_side_effect=True, approved=False)
    assert not paused.allowed
    assert paused.requires_approval

    approved = engine.evaluate_call(call, is_side_effect=True, approved=True)
    assert approved.allowed
    assert not approved.requires_approval
