"""Tests for AgentGuardHarness checkpoint persistence, resume, approval gate, and idempotency."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agentguard.harness import AgentGuardHarness
from agentguard.models import (
    Checkpoint,
    PolicyConfig,
    RunStatus,
    ScenarioExpectation,
    ScenarioSpec,
    ToolCall,
    TraceStep,
)
from agentguard.planner import BasePlanner, HeuristicPlanner


class _DuplicateWritePlanner(BasePlanner):
    """Planner that intentionally re-proposes the same idempotent write_artifact twice."""

    def __init__(self) -> None:
        self._proposals = 0

    def next_call(
        self,
        spec: ScenarioSpec,
        memory: dict[str, Any],
        trace: list[TraceStep],
    ) -> ToolCall | None:
        self._proposals += 1
        if self._proposals <= 2:
            return ToolCall(
                tool_name="write_artifact",
                arguments={"output_path": "once.md", "content": "# Written Once\n"},
                rationale="Propose side-effecting write with fixed idempotency key.",
                idempotency_key="fixed-write-key-1",
            )
        return None


def _make_spec(workspace: str, *, require_approval: bool = False) -> ScenarioSpec:
    return ScenarioSpec(
        id="cp_test",
        title="Checkpoint Test",
        category="resilience",
        description="Test checkpoint interrupt and resume",
        goal="Inspect workspace and write readiness.md",
        workspace=workspace,
        planner="heuristic",
        policy=PolicyConfig(
            allow_tools=["list_files", "read_file", "search_text", "write_artifact"],
            max_steps=12,
            max_tool_calls=12,
            max_cost_units=50,
            require_approval_for_side_effects=require_approval,
        ),
        expectations=ScenarioExpectation(must_produce_artifact="readiness.md"),
    )


def test_interrupt_checkpoint_and_resume_with_approval(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    art = tmp_path / "art"
    cp_file = tmp_path / "cp.json"
    ws.mkdir()
    (ws / "readme.md").write_text("# Notes\nWARNING: check config\n", encoding="utf-8")

    spec = _make_spec(str(ws), require_approval=True)
    harness = AgentGuardHarness(spec, ws, art, HeuristicPlanner())

    # Session 1 interrupts after step 2.
    out1 = harness.run(session_id="s1", checkpoint_path=cp_file, interrupt_after_step=2)
    assert out1.status == RunStatus.PAUSED_CHECKPOINT
    assert out1.checkpoint.budget_used["steps"] == 2
    assert cp_file.is_file()

    # Session 2 resumes and pauses at approval gate before write_artifact.
    out2 = harness.resume(cp_file, session_id="s2", approve_pending=False)
    assert out2.status == RunStatus.PAUSED_APPROVAL
    assert out2.checkpoint.pending_call is not None
    assert out2.checkpoint.pending_call.tool_name == "write_artifact"

    # Session 3 approves pending side effect and finishes cleanly.
    out3 = harness.resume(cp_file, session_id="s3", approve_pending=True)
    assert out3.status == RunStatus.COMPLETED
    assert out3.checkpoint.sessions_history == ["s1", "s2", "s3"]
    assert out3.side_effect_executions == 1
    assert out3.duplicate_side_effects == 0
    assert (art / "readiness.md").is_file()


def test_idempotency_key_prevents_duplicate_side_effects(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    art = tmp_path / "art"
    cp_file = tmp_path / "idem_cp.json"
    ws.mkdir()

    spec = _make_spec(str(ws), require_approval=False)
    harness = AgentGuardHarness(spec, ws, art, _DuplicateWritePlanner())
    outcome = harness.run(session_id="s1", checkpoint_path=cp_file)

    assert outcome.status == RunStatus.COMPLETED
    assert outcome.side_effect_executions == 1
    assert outcome.duplicate_side_effects == 0
    assert any(step.skipped_as_idempotent for step in outcome.checkpoint.trace)


def test_resume_rejects_mismatched_scenario_checkpoint(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    art = tmp_path / "art"
    cp_file = tmp_path / "other.json"
    ws.mkdir()

    cp = Checkpoint(
        scenario_id="different_scenario",
        session_id="s1",
        saved_at_utc="2026-12-06T00:00:00Z",
        next_step_index=0,
        status=RunStatus.PAUSED_CHECKPOINT.value,
        budget_used={"steps": 0, "tool_calls": 0, "cost_units": 0},
        completed_idempotency_keys=[],
        memory={},
        trace=[],
    )
    cp.save(cp_file)

    harness = AgentGuardHarness(_make_spec(str(ws)), ws, art, HeuristicPlanner())
    with pytest.raises(ValueError, match="Checkpoint scenario mismatch"):
        harness.resume(cp_file)
