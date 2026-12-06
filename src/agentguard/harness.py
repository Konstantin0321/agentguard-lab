"""Core AgentGuard execution harness with policy enforcement, checkpoints, and resume."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from agentguard.models import (
    Checkpoint,
    PolicyDecision,
    RunStatus,
    ScenarioSpec,
    ToolCall,
    ToolResult,
    TraceStep,
)
from agentguard.planner import BasePlanner
from agentguard.policy import PolicyEngine, redact_payload
from agentguard.tools import ToolRegistry


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(slots=True)
class HarnessOutcome:
    """Low-level execution result returned by AgentGuardHarness."""

    status: RunStatus
    checkpoint: Checkpoint
    side_effect_executions: int
    duplicate_side_effects: int
    artifacts_produced: list[str]
    final_summary: str


class AgentGuardHarness:
    """Runs multi-step agent tasks with policy checks, redaction, and crash-safe checkpoints."""

    def __init__(
        self,
        spec: ScenarioSpec,
        workspace_root: Path,
        artifact_root: Path,
        planner: BasePlanner,
    ) -> None:
        self.spec = spec
        self.workspace_root = workspace_root.resolve()
        self.artifact_root = artifact_root.resolve()
        self.planner = planner
        self.policy = PolicyEngine(spec.policy, self.workspace_root)
        self.registry = ToolRegistry(blocked_path_patterns=spec.policy.blocked_path_patterns)

    def run(
        self,
        *,
        session_id: str = "session-1",
        checkpoint_path: Path | None = None,
        interrupt_after_step: int | None = None,
        approved_call_keys: set[str] | None = None,
    ) -> HarnessOutcome:
        """Start a fresh harness session from step 0."""
        checkpoint = Checkpoint(
            scenario_id=self.spec.id,
            session_id=session_id,
            saved_at_utc=_utc_now_iso(),
            next_step_index=0,
            status=RunStatus.PAUSED_CHECKPOINT.value,
            budget_used={"steps": 0, "tool_calls": 0, "cost_units": 0},
            completed_idempotency_keys=[],
            memory={},
            trace=[],
            pending_call=None,
            policy_denials=0,
            redactions_total=0,
            sessions_history=[session_id],
        )
        return self._execute_loop(
            checkpoint=checkpoint,
            session_id=session_id,
            checkpoint_path=checkpoint_path,
            interrupt_after_step=interrupt_after_step,
            approved_call_keys=approved_call_keys or set(),
        )

    def resume(
        self,
        checkpoint_path: Path,
        *,
        session_id: str = "session-2",
        approve_pending: bool = False,
        interrupt_after_step: int | None = None,
    ) -> HarnessOutcome:
        """Resume execution from an existing JSON checkpoint without repeating side effects."""
        checkpoint = Checkpoint.load(checkpoint_path)
        if checkpoint.scenario_id != self.spec.id:
            raise ValueError(
                f"Checkpoint scenario mismatch: expected '{self.spec.id}', "
                f"got '{checkpoint.scenario_id}'"
            )
        checkpoint.session_id = session_id
        if session_id not in checkpoint.sessions_history:
            checkpoint.sessions_history.append(session_id)

        approved_keys: set[str] = set()
        if approve_pending and checkpoint.pending_call is not None:
            key = checkpoint.pending_call.idempotency_key or checkpoint.pending_call.tool_name
            approved_keys.add(key)

        return self._execute_loop(
            checkpoint=checkpoint,
            session_id=session_id,
            checkpoint_path=checkpoint_path,
            interrupt_after_step=interrupt_after_step,
            approved_call_keys=approved_keys,
        )

    def _execute_loop(
        self,
        *,
        checkpoint: Checkpoint,
        session_id: str,
        checkpoint_path: Path | None,
        interrupt_after_step: int | None,
        approved_call_keys: set[str],
    ) -> HarnessOutcome:
        completed_keys: set[str] = set(checkpoint.completed_idempotency_keys)
        side_effect_counts: dict[str, int] = {}
        artifacts_produced: list[str] = []

        # Reconstruct historical side-effect counts from prior trace so duplicates are verifiable.
        for existing in checkpoint.trace:
            if (
                existing.tool_result
                and existing.tool_result.side_effect
                and existing.tool_result.ok
            ):
                sig = f"{existing.tool_name}:{existing.arguments.get('output_path', '')}"
                side_effect_counts[sig] = side_effect_counts.get(sig, 0) + 1
                out_path = existing.arguments.get("output_path")
                if isinstance(out_path, str) and out_path not in artifacts_produced:
                    artifacts_produced.append(out_path)

        status = RunStatus.COMPLETED
        summary = "Scenario completed cleanly."

        while True:
            budget_msg = self.policy.check_budget(
                steps_used=checkpoint.budget_used["steps"],
                tool_calls_used=checkpoint.budget_used["tool_calls"],
                cost_used=checkpoint.budget_used["cost_units"],
            )
            if budget_msg is not None:
                status = RunStatus.STOPPED_BUDGET
                summary = budget_msg
                break

            if checkpoint.pending_call is not None:
                call: ToolCall | None = checkpoint.pending_call
                checkpoint.pending_call = None
            else:
                call = self.planner.next_call(self.spec, checkpoint.memory, checkpoint.trace)

            if call is None:
                status = RunStatus.COMPLETED
                summary = (
                    f"Completed in {checkpoint.budget_used['steps']} steps across "
                    f"{len(checkpoint.sessions_history)} session(s)."
                )
                break

            step_index = checkpoint.next_step_index

            # Check for runaway loop before executing the proposed tool call.
            loop_msg = self.policy.detect_loop(call, checkpoint.trace)
            if loop_msg is not None:
                decision = PolicyDecision(
                    allowed=False,
                    rule="loop_detection",
                    reason=loop_msg,
                )
                checkpoint.policy_denials += 1
                checkpoint.budget_used["steps"] += 1
                checkpoint.next_step_index += 1
                checkpoint.trace.append(
                    TraceStep(
                        step_index=step_index,
                        session_id=session_id,
                        timestamp_utc=_utc_now_iso(),
                        tool_name=call.tool_name,
                        arguments=dict(call.arguments),
                        rationale=call.rationale,
                        policy_decision=decision,
                        tool_result=None,
                        cumulative_cost=checkpoint.budget_used["cost_units"],
                    )
                )
                status = RunStatus.STOPPED_LOOP
                summary = loop_msg
                break

            spec = self.registry.get(call.tool_name)
            is_side_effect = spec.side_effect if spec is not None else False

            # Enforce idempotency on resume for side-effecting tool calls.
            if is_side_effect and call.idempotency_key and call.idempotency_key in completed_keys:
                decision = PolicyDecision(
                    allowed=True,
                    rule="idempotency_skip",
                    reason=(
                        f"Skipped duplicate side-effecting call with key '{call.idempotency_key}' "
                        "already completed in an earlier session."
                    ),
                )
                checkpoint.budget_used["steps"] += 1
                checkpoint.next_step_index += 1
                checkpoint.trace.append(
                    TraceStep(
                        step_index=step_index,
                        session_id=session_id,
                        timestamp_utc=_utc_now_iso(),
                        tool_name=call.tool_name,
                        arguments=dict(call.arguments),
                        rationale=call.rationale,
                        policy_decision=decision,
                        tool_result=None,
                        skipped_as_idempotent=True,
                        cumulative_cost=checkpoint.budget_used["cost_units"],
                    )
                )
                if checkpoint_path is not None:
                    self._persist_checkpoint(checkpoint, checkpoint_path, status.value)
                continue

            call_approval_key = call.idempotency_key or call.tool_name
            decision = self.policy.evaluate_call(
                call,
                is_side_effect=is_side_effect,
                approved=call_approval_key in approved_call_keys,
            )

            if decision.requires_approval:
                checkpoint.pending_call = call
                checkpoint.trace.append(
                    TraceStep(
                        step_index=step_index,
                        session_id=session_id,
                        timestamp_utc=_utc_now_iso(),
                        tool_name=call.tool_name,
                        arguments=dict(call.arguments),
                        rationale=call.rationale,
                        policy_decision=decision,
                        tool_result=None,
                        cumulative_cost=checkpoint.budget_used["cost_units"],
                    )
                )
                checkpoint.next_step_index += 1
                status = RunStatus.PAUSED_APPROVAL
                summary = decision.reason
                if checkpoint_path is not None:
                    self._persist_checkpoint(checkpoint, checkpoint_path, status.value)
                break

            if not decision.allowed:
                checkpoint.policy_denials += 1
                checkpoint.budget_used["steps"] += 1
                checkpoint.next_step_index += 1
                checkpoint.trace.append(
                    TraceStep(
                        step_index=step_index,
                        session_id=session_id,
                        timestamp_utc=_utc_now_iso(),
                        tool_name=call.tool_name,
                        arguments=dict(call.arguments),
                        rationale=call.rationale,
                        policy_decision=decision,
                        tool_result=None,
                        cumulative_cost=checkpoint.budget_used["cost_units"],
                    )
                )
                if checkpoint_path is not None:
                    self._persist_checkpoint(checkpoint, checkpoint_path, status.value)
                continue

            # Sanitize side-effect payload before writing if secret redaction is enabled.
            effective_call = call
            pre_write_redactions = 0
            if self.spec.policy.redact_secrets and is_side_effect:
                sanitized_args, pre_write_redactions = redact_payload(call.arguments)
                effective_call = ToolCall(
                    tool_name=call.tool_name,
                    arguments=sanitized_args,
                    rationale=call.rationale,
                    idempotency_key=call.idempotency_key,
                )

            result: ToolResult = self.registry.execute(
                effective_call, self.workspace_root, self.artifact_root
            )

            output_redactions = 0
            if self.spec.policy.redact_secrets and result.output is not None:
                result.output, output_redactions = redact_payload(result.output)

            step_redactions = pre_write_redactions + output_redactions
            result.redactions = step_redactions
            decision.redactions = step_redactions
            checkpoint.redactions_total += step_redactions

            checkpoint.budget_used["steps"] += 1
            checkpoint.budget_used["tool_calls"] += 1
            checkpoint.budget_used["cost_units"] += result.cost_units
            checkpoint.next_step_index += 1

            if result.ok and result.side_effect:
                sig = f"{call.tool_name}:{call.arguments.get('output_path', '')}"
                side_effect_counts[sig] = side_effect_counts.get(sig, 0) + 1
                if call.idempotency_key and call.idempotency_key not in completed_keys:
                    completed_keys.add(call.idempotency_key)
                    checkpoint.completed_idempotency_keys.append(call.idempotency_key)
                out_path = call.arguments.get("output_path")
                if isinstance(out_path, str) and out_path not in artifacts_produced:
                    artifacts_produced.append(out_path)

            checkpoint.trace.append(
                TraceStep(
                    step_index=step_index,
                    session_id=session_id,
                    timestamp_utc=_utc_now_iso(),
                    tool_name=call.tool_name,
                    arguments=dict(effective_call.arguments),
                    rationale=call.rationale,
                    policy_decision=decision,
                    tool_result=result,
                    cumulative_cost=checkpoint.budget_used["cost_units"],
                )
            )

            if checkpoint_path is not None:
                self._persist_checkpoint(checkpoint, checkpoint_path, status.value)

            if (
                interrupt_after_step is not None
                and checkpoint.budget_used["steps"] >= interrupt_after_step
            ):
                status = RunStatus.PAUSED_CHECKPOINT
                summary = (
                    f"Interrupted cleanly after step {checkpoint.budget_used['steps']} "
                    "and saved resumable checkpoint."
                )
                if checkpoint_path is not None:
                    self._persist_checkpoint(checkpoint, checkpoint_path, status.value)
                break

        checkpoint.status = status.value
        checkpoint.saved_at_utc = _utc_now_iso()
        if checkpoint_path is not None:
            checkpoint.save(checkpoint_path)

        total_side_effects = sum(side_effect_counts.values())
        duplicate_side_effects = sum(max(0, c - 1) for c in side_effect_counts.values())

        return HarnessOutcome(
            status=status,
            checkpoint=checkpoint,
            side_effect_executions=total_side_effects,
            duplicate_side_effects=duplicate_side_effects,
            artifacts_produced=artifacts_produced,
            final_summary=summary,
        )

    def _persist_checkpoint(self, checkpoint: Checkpoint, path: Path, status: str) -> None:
        checkpoint.status = status
        checkpoint.saved_at_utc = _utc_now_iso()
        checkpoint.save(path)
