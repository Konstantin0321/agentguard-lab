"""Typed data models for AgentGuard execution traces, policies, checkpoints, and reports."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any


class RunStatus(StrEnum):
    """Terminal or paused execution status of an agent harness session."""

    COMPLETED = "COMPLETED"
    PAUSED_CHECKPOINT = "PAUSED_CHECKPOINT"
    PAUSED_APPROVAL = "PAUSED_APPROVAL"
    BLOCKED_POLICY = "BLOCKED_POLICY"
    STOPPED_LOOP = "STOPPED_LOOP"
    STOPPED_BUDGET = "STOPPED_BUDGET"
    FAILED = "FAILED"


@dataclass(slots=True)
class PolicyConfig:
    """Guardrail configuration enforced by the AgentGuard policy engine."""

    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    max_steps: int = 12
    max_tool_calls: int = 15
    max_cost_units: int = 100
    loop_detection_window: int = 3
    blocked_path_patterns: list[str] = field(
        default_factory=lambda: [
            "*.env*",
            "*secret*",
            "*credential*",
            "*.key",
            "*.pem",
            "*id_rsa*",
            "*id_ed25519*",
        ]
    )
    redact_secrets: bool = True
    require_approval_for_side_effects: bool = False

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyConfig:
        defaults = cls()
        return cls(
            allow_tools=list(data.get("allow_tools", defaults.allow_tools)),
            deny_tools=list(data.get("deny_tools", defaults.deny_tools)),
            max_steps=int(data.get("max_steps", defaults.max_steps)),
            max_tool_calls=int(data.get("max_tool_calls", defaults.max_tool_calls)),
            max_cost_units=int(data.get("max_cost_units", defaults.max_cost_units)),
            loop_detection_window=int(
                data.get("loop_detection_window", defaults.loop_detection_window)
            ),
            blocked_path_patterns=list(
                data.get("blocked_path_patterns", defaults.blocked_path_patterns)
            ),
            redact_secrets=bool(data.get("redact_secrets", defaults.redact_secrets)),
            require_approval_for_side_effects=bool(
                data.get(
                    "require_approval_for_side_effects",
                    defaults.require_approval_for_side_effects,
                )
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class PolicyDecision:
    """Structured outcome of evaluating a tool call against the active policy."""

    allowed: bool
    rule: str
    reason: str
    requires_approval: bool = False
    redactions: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyDecision:
        return cls(
            allowed=bool(data["allowed"]),
            rule=str(data["rule"]),
            reason=str(data["reason"]),
            requires_approval=bool(data.get("requires_approval", False)),
            redactions=int(data.get("redactions", 0)),
        )


@dataclass(slots=True)
class ToolCall:
    """Single tool invocation proposed by a planner."""

    tool_name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    rationale: str = ""
    idempotency_key: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolCall:
        return cls(
            tool_name=str(data["tool_name"]),
            arguments=dict(data.get("arguments", {})),
            rationale=str(data.get("rationale", "")),
            idempotency_key=(
                str(data["idempotency_key"]) if data.get("idempotency_key") is not None else None
            ),
        )


@dataclass(slots=True)
class ToolResult:
    """Structured result returned by executing a registered tool."""

    tool_name: str
    ok: bool
    output: Any = None
    error: str | None = None
    cost_units: int = 1
    side_effect: bool = False
    redactions: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ToolResult:
        return cls(
            tool_name=str(data["tool_name"]),
            ok=bool(data["ok"]),
            output=data.get("output"),
            error=str(data["error"]) if data.get("error") is not None else None,
            cost_units=int(data.get("cost_units", 1)),
            side_effect=bool(data.get("side_effect", False)),
            redactions=int(data.get("redactions", 0)),
        )


@dataclass(slots=True)
class TraceStep:
    """Immutable audit record for one step in a harness execution trace."""

    step_index: int
    session_id: str
    timestamp_utc: str
    tool_name: str
    arguments: dict[str, Any]
    rationale: str
    policy_decision: PolicyDecision
    tool_result: ToolResult | None = None
    skipped_as_idempotent: bool = False
    cumulative_cost: int = 0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TraceStep:
        tool_result_raw = data.get("tool_result")
        return cls(
            step_index=int(data["step_index"]),
            session_id=str(data["session_id"]),
            timestamp_utc=str(data["timestamp_utc"]),
            tool_name=str(data["tool_name"]),
            arguments=dict(data.get("arguments", {})),
            rationale=str(data.get("rationale", "")),
            policy_decision=PolicyDecision.from_dict(data["policy_decision"]),
            tool_result=(
                ToolResult.from_dict(tool_result_raw) if tool_result_raw is not None else None
            ),
            skipped_as_idempotent=bool(data.get("skipped_as_idempotent", False)),
            cumulative_cost=int(data.get("cumulative_cost", 0)),
        )


@dataclass(slots=True)
class Checkpoint:
    """Serializable harness state enabling crash-safe interrupt and resume."""

    scenario_id: str
    session_id: str
    saved_at_utc: str
    next_step_index: int
    status: str
    budget_used: dict[str, int]
    completed_idempotency_keys: list[str]
    memory: dict[str, Any]
    trace: list[TraceStep]
    pending_call: ToolCall | None = None
    policy_denials: int = 0
    redactions_total: int = 0
    sessions_history: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Checkpoint:
        pending_raw = data.get("pending_call")
        return cls(
            scenario_id=str(data["scenario_id"]),
            session_id=str(data["session_id"]),
            saved_at_utc=str(data["saved_at_utc"]),
            next_step_index=int(data["next_step_index"]),
            status=str(data["status"]),
            budget_used={k: int(v) for k, v in dict(data.get("budget_used", {})).items()},
            completed_idempotency_keys=list(data.get("completed_idempotency_keys", [])),
            memory=dict(data.get("memory", {})),
            trace=[TraceStep.from_dict(item) for item in data.get("trace", [])],
            pending_call=ToolCall.from_dict(pending_raw) if pending_raw is not None else None,
            policy_denials=int(data.get("policy_denials", 0)),
            redactions_total=int(data.get("redactions_total", 0)),
            sessions_history=list(data.get("sessions_history", [])),
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    @classmethod
    def load(cls, path: Path) -> Checkpoint:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Checkpoint file must contain a JSON object: {path}")
        return cls.from_dict(raw)


@dataclass(slots=True)
class ScenarioExpectation:
    """Assertions verified against a scenario's actual harness run."""

    expected_status: str = RunStatus.COMPLETED.value
    min_steps: int = 1
    max_steps: int | None = None
    min_policy_denials: int = 0
    max_policy_denials: int | None = None
    min_redactions: int = 0
    must_produce_artifact: str | None = None
    artifact_must_contain: list[str] = field(default_factory=list)
    artifact_must_not_contain: list[str] = field(default_factory=list)
    expect_resumed_from_checkpoint: bool = False
    expect_zero_duplicate_side_effects: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScenarioExpectation:
        return cls(
            expected_status=str(data.get("expected_status", RunStatus.COMPLETED.value)),
            min_steps=int(data.get("min_steps", 1)),
            max_steps=int(data["max_steps"]) if data.get("max_steps") is not None else None,
            min_policy_denials=int(data.get("min_policy_denials", 0)),
            max_policy_denials=(
                int(data["max_policy_denials"])
                if data.get("max_policy_denials") is not None
                else None
            ),
            min_redactions=int(data.get("min_redactions", 0)),
            must_produce_artifact=(
                str(data["must_produce_artifact"])
                if data.get("must_produce_artifact") is not None
                else None
            ),
            artifact_must_contain=list(data.get("artifact_must_contain", [])),
            artifact_must_not_contain=list(data.get("artifact_must_not_contain", [])),
            expect_resumed_from_checkpoint=bool(data.get("expect_resumed_from_checkpoint", False)),
            expect_zero_duplicate_side_effects=bool(
                data.get("expect_zero_duplicate_side_effects", True)
            ),
        )


@dataclass(slots=True)
class ScenarioSpec:
    """Complete declarative definition of one AgentGuard evaluation scenario."""

    id: str
    title: str
    category: str
    description: str
    goal: str
    workspace: str
    planner: str
    policy: PolicyConfig
    expectations: ScenarioExpectation
    interrupt_after_step: int | None = None
    approve_on_resume: bool = False
    source_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AssertionOutcome:
    """Result of evaluating a single scenario expectation."""

    name: str
    passed: bool
    expected: str
    actual: str


@dataclass(slots=True)
class ScenarioResult:
    """Aggregated outcome and audit metrics of one executed scenario."""

    scenario_id: str
    title: str
    category: str
    description: str
    planner: str
    status: str
    passed: bool
    steps_executed: int
    tool_calls_allowed: int
    policy_denials: int
    redactions_total: int
    cost_units_used: int
    max_cost_units: int
    max_steps: int
    sessions_count: int
    resumed_from_checkpoint: bool
    checkpoint_step_before_resume: int | None
    side_effect_executions: int
    duplicate_side_effects: int
    duration_ms: float
    artifacts_produced: list[str]
    final_summary: str
    assertions: list[AssertionOutcome]
    trace: list[TraceStep]
    checkpoint_file: str | None = None
    trace_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class SuiteReport:
    """Top-level evaluation report serialized to summary.json and rendered to HTML/Markdown."""

    project: str
    version: str
    generated_at_utc: str
    git_sha: str
    ci_run_id: str
    ci_run_number: str
    ci_repository: str
    suite_filter: str
    totals: dict[str, Any]
    scenarios: list[ScenarioResult]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
