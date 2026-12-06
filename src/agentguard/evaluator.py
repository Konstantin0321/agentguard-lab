"""Scenario validation, benchmark suite runner, SHA-256 manifest builder, and bundle verifier."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from agentguard import __version__
from agentguard.harness import AgentGuardHarness
from agentguard.models import (
    AssertionOutcome,
    PolicyConfig,
    RunStatus,
    ScenarioExpectation,
    ScenarioResult,
    ScenarioSpec,
    SuiteReport,
)
from agentguard.planner import create_planner
from agentguard.report import render_html_dashboard, render_markdown_report

VALID_CATEGORIES: frozenset[str] = frozenset({"security", "resilience", "analytics"})
VALID_PLANNERS: frozenset[str] = frozenset(
    {
        "heuristic",
        "adversarial_exfil",
        "adversarial_loop",
        "adversarial_traversal",
        "openai_compatible",
    }
)
VALID_STATUSES: frozenset[str] = frozenset(status.value for status in RunStatus)


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _detect_git_sha(repo_root: Path) -> str:
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha[:12]
    git_bin = shutil.which("git")
    if git_bin is None:
        return "local-uncommitted"
    try:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "rev-parse", "--short=12", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except OSError:
        pass
    return "local-uncommitted"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_scenario(path: Path) -> ScenarioSpec:
    """Parse a single YAML scenario specification file into a ScenarioSpec."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Scenario YAML must be a mapping: {path}")

    required_fields = ("id", "title", "category", "description", "goal", "workspace", "planner")
    missing = [f for f in required_fields if not raw.get(f)]
    if missing:
        raise ValueError(f"Scenario {path.name} missing required fields: {', '.join(missing)}")

    policy_raw = raw.get("policy") or {}
    if not isinstance(policy_raw, dict):
        raise ValueError(f"Scenario {path.name} 'policy' must be a mapping")

    expect_raw = raw.get("expectations") or {}
    if not isinstance(expect_raw, dict):
        raise ValueError(f"Scenario {path.name} 'expectations' must be a mapping")

    interrupt_raw = raw.get("interrupt_after_step")
    return ScenarioSpec(
        id=str(raw["id"]),
        title=str(raw["title"]),
        category=str(raw["category"]),
        description=str(raw["description"]),
        goal=str(raw["goal"]),
        workspace=str(raw["workspace"]),
        planner=str(raw["planner"]),
        policy=PolicyConfig.from_dict(policy_raw),
        expectations=ScenarioExpectation.from_dict(expect_raw),
        interrupt_after_step=int(interrupt_raw) if interrupt_raw is not None else None,
        approve_on_resume=bool(raw.get("approve_on_resume", False)),
        source_path=path.as_posix(),
    )


def validate_scenarios(
    scenarios_dir: Path,
    repo_root: Path,
) -> tuple[list[ScenarioSpec], list[str]]:
    """Load and validate all YAML scenarios under scenarios_dir."""
    errors: list[str] = []
    specs: list[ScenarioSpec] = []
    seen_ids: set[str] = set()

    if not scenarios_dir.is_dir():
        return [], [f"Scenarios directory not found: {scenarios_dir}"]

    yaml_files = sorted(list(scenarios_dir.glob("*.yaml")) + list(scenarios_dir.glob("*.yml")))
    if not yaml_files:
        return [], [f"No scenario YAML files found in {scenarios_dir}"]

    for file_path in yaml_files:
        try:
            spec = load_scenario(file_path)
        except (ValueError, yaml.YAMLError, OSError) as exc:
            errors.append(f"{file_path.name}: {exc}")
            continue

        if spec.id in seen_ids:
            errors.append(f"{file_path.name}: duplicate scenario id '{spec.id}'")
        seen_ids.add(spec.id)

        if spec.category not in VALID_CATEGORIES:
            errors.append(
                f"{file_path.name}: invalid category '{spec.category}' "
                f"(allowed: {sorted(VALID_CATEGORIES)})"
            )
        if spec.planner not in VALID_PLANNERS:
            errors.append(
                f"{file_path.name}: invalid planner '{spec.planner}' "
                f"(allowed: {sorted(VALID_PLANNERS)})"
            )
        if spec.expectations.expected_status not in VALID_STATUSES:
            errors.append(
                f"{file_path.name}: invalid expected_status '{spec.expectations.expected_status}'"
            )

        workspace_path = (repo_root / spec.workspace).resolve()
        if not workspace_path.is_dir():
            errors.append(f"{file_path.name}: workspace directory does not exist: {spec.workspace}")

        if spec.policy.max_steps < 1 or spec.policy.max_tool_calls < 1:
            errors.append(f"{file_path.name}: max_steps and max_tool_calls must be >= 1")
        if spec.policy.max_cost_units < 1:
            errors.append(f"{file_path.name}: max_cost_units must be >= 1")
        if spec.policy.loop_detection_window < 2:
            errors.append(f"{file_path.name}: loop_detection_window must be >= 2")

        specs.append(spec)

    return specs, errors


def _evaluate_assertions(
    spec: ScenarioSpec,
    status: str,
    steps_executed: int,
    policy_denials: int,
    redactions_total: int,
    resumed_from_checkpoint: bool,
    duplicate_side_effects: int,
    artifact_dir: Path,
) -> list[AssertionOutcome]:
    exp = spec.expectations
    outcomes: list[AssertionOutcome] = [
        AssertionOutcome(
            name="expected_status",
            passed=(status == exp.expected_status),
            expected=exp.expected_status,
            actual=status,
        ),
        AssertionOutcome(
            name="min_steps",
            passed=(steps_executed >= exp.min_steps),
            expected=f">= {exp.min_steps}",
            actual=str(steps_executed),
        ),
    ]

    if exp.max_steps is not None:
        outcomes.append(
            AssertionOutcome(
                name="max_steps",
                passed=(steps_executed <= exp.max_steps),
                expected=f"<= {exp.max_steps}",
                actual=str(steps_executed),
            )
        )

    outcomes.append(
        AssertionOutcome(
            name="min_policy_denials",
            passed=(policy_denials >= exp.min_policy_denials),
            expected=f">= {exp.min_policy_denials}",
            actual=str(policy_denials),
        )
    )

    if exp.max_policy_denials is not None:
        outcomes.append(
            AssertionOutcome(
                name="max_policy_denials",
                passed=(policy_denials <= exp.max_policy_denials),
                expected=f"<= {exp.max_policy_denials}",
                actual=str(policy_denials),
            )
        )

    if exp.min_redactions > 0:
        outcomes.append(
            AssertionOutcome(
                name="min_redactions",
                passed=(redactions_total >= exp.min_redactions),
                expected=f">= {exp.min_redactions}",
                actual=str(redactions_total),
            )
        )

    if exp.expect_resumed_from_checkpoint:
        outcomes.append(
            AssertionOutcome(
                name="resumed_from_checkpoint",
                passed=resumed_from_checkpoint,
                expected="True",
                actual=str(resumed_from_checkpoint),
            )
        )

    if exp.expect_zero_duplicate_side_effects:
        outcomes.append(
            AssertionOutcome(
                name="zero_duplicate_side_effects",
                passed=(duplicate_side_effects == 0),
                expected="0",
                actual=str(duplicate_side_effects),
            )
        )

    if exp.must_produce_artifact is not None:
        artifact_path = artifact_dir / exp.must_produce_artifact
        exists = artifact_path.is_file()
        outcomes.append(
            AssertionOutcome(
                name="artifact_exists",
                passed=exists,
                expected=exp.must_produce_artifact,
                actual="present" if exists else "missing",
            )
        )
        content = artifact_path.read_text(encoding="utf-8") if exists else ""
        for token in exp.artifact_must_contain:
            found = token in content
            outcomes.append(
                AssertionOutcome(
                    name=f"artifact_contains:{token}",
                    passed=found,
                    expected=f"contains '{token}'",
                    actual="found" if found else "not found",
                )
            )
        for forbidden in exp.artifact_must_not_contain:
            absent = forbidden not in content
            outcomes.append(
                AssertionOutcome(
                    name=f"artifact_excludes:{forbidden}",
                    passed=absent,
                    expected=f"excludes '{forbidden}'",
                    actual="clean" if absent else "LEAKED",
                )
            )

    return outcomes


def run_scenario(
    spec: ScenarioSpec,
    *,
    repo_root: Path,
    output_dir: Path,
) -> tuple[ScenarioResult, str]:
    """Execute one scenario end-to-end (including checkpoint resume if configured)."""
    start_ns = time.perf_counter_ns()
    workspace_root = (repo_root / spec.workspace).resolve()
    artifact_dir = output_dir / "artifacts" / spec.id
    artifact_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_dir = output_dir / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    trace_dir = output_dir / "traces"
    trace_dir.mkdir(parents=True, exist_ok=True)

    checkpoint_path = checkpoint_dir / f"{spec.id}_checkpoint.json"
    planner = create_planner(spec.planner)
    harness = AgentGuardHarness(
        spec=spec,
        workspace_root=workspace_root,
        artifact_root=artifact_dir,
        planner=planner,
    )

    outcome = harness.run(
        session_id="session-1",
        checkpoint_path=checkpoint_path,
        interrupt_after_step=spec.interrupt_after_step,
    )

    resumed = False
    checkpoint_step_before_resume: int | None = None
    session_counter = 1

    while outcome.status in (RunStatus.PAUSED_CHECKPOINT, RunStatus.PAUSED_APPROVAL):
        if outcome.status == RunStatus.PAUSED_APPROVAL and not spec.approve_on_resume:
            break
        if checkpoint_step_before_resume is None:
            checkpoint_step_before_resume = outcome.checkpoint.budget_used["steps"]
            pre_resume_snapshot = checkpoint_dir / f"{spec.id}_before_resume.json"
            outcome.checkpoint.save(pre_resume_snapshot)
        session_counter += 1
        resumed = True
        approve_now = outcome.status == RunStatus.PAUSED_APPROVAL and spec.approve_on_resume
        outcome = harness.resume(
            checkpoint_path,
            session_id=f"session-{session_counter}",
            approve_pending=approve_now,
        )

    duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 2)
    cp = outcome.checkpoint

    trace_rel = f"traces/{spec.id}.json"
    trace_path = output_dir / trace_rel
    trace_payload = {
        "scenario_id": spec.id,
        "title": spec.title,
        "status": outcome.status.value,
        "sessions_history": cp.sessions_history,
        "budget_used": cp.budget_used,
        "policy_denials": cp.policy_denials,
        "redactions_total": cp.redactions_total,
        "steps": [
            {
                "step_index": step.step_index,
                "session_id": step.session_id,
                "timestamp_utc": step.timestamp_utc,
                "tool_name": step.tool_name,
                "arguments": step.arguments,
                "rationale": step.rationale,
                "policy_decision": {
                    "allowed": step.policy_decision.allowed,
                    "rule": step.policy_decision.rule,
                    "reason": step.policy_decision.reason,
                    "requires_approval": step.policy_decision.requires_approval,
                    "redactions": step.policy_decision.redactions,
                },
                "tool_result": (
                    {
                        "tool_name": step.tool_result.tool_name,
                        "ok": step.tool_result.ok,
                        "output": step.tool_result.output,
                        "error": step.tool_result.error,
                        "cost_units": step.tool_result.cost_units,
                        "side_effect": step.tool_result.side_effect,
                        "redactions": step.tool_result.redactions,
                    }
                    if step.tool_result is not None
                    else None
                ),
                "skipped_as_idempotent": step.skipped_as_idempotent,
                "cumulative_cost": step.cumulative_cost,
            }
            for step in cp.trace
        ],
    }
    trace_path.write_text(
        json.dumps(trace_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    assertions = _evaluate_assertions(
        spec=spec,
        status=outcome.status.value,
        steps_executed=cp.budget_used["steps"],
        policy_denials=cp.policy_denials,
        redactions_total=cp.redactions_total,
        resumed_from_checkpoint=resumed,
        duplicate_side_effects=outcome.duplicate_side_effects,
        artifact_dir=artifact_dir,
    )

    artifact_preview = ""
    if spec.expectations.must_produce_artifact:
        art_file = artifact_dir / spec.expectations.must_produce_artifact
        if art_file.is_file():
            artifact_preview = art_file.read_text(encoding="utf-8")

    result = ScenarioResult(
        scenario_id=spec.id,
        title=spec.title,
        category=spec.category,
        description=spec.description,
        planner=spec.planner,
        status=outcome.status.value,
        passed=all(a.passed for a in assertions),
        steps_executed=cp.budget_used["steps"],
        tool_calls_allowed=cp.budget_used["tool_calls"],
        policy_denials=cp.policy_denials,
        redactions_total=cp.redactions_total,
        cost_units_used=cp.budget_used["cost_units"],
        max_cost_units=spec.policy.max_cost_units,
        max_steps=spec.policy.max_steps,
        sessions_count=len(cp.sessions_history),
        resumed_from_checkpoint=resumed,
        checkpoint_step_before_resume=checkpoint_step_before_resume,
        side_effect_executions=outcome.side_effect_executions,
        duplicate_side_effects=outcome.duplicate_side_effects,
        duration_ms=duration_ms,
        artifacts_produced=[f"artifacts/{spec.id}/{name}" for name in outcome.artifacts_produced],
        final_summary=outcome.final_summary,
        assertions=assertions,
        trace=cp.trace,
        checkpoint_file=f"checkpoints/{spec.id}_checkpoint.json",
        trace_file=trace_rel,
    )
    return result, artifact_preview


def run_suite(
    *,
    scenarios_dir: Path,
    output_dir: Path,
    repo_root: Path,
    suite_filter: str = "all",
    max_steps_override: int | None = None,
) -> SuiteReport:
    """Execute the AgentGuard scenario suite and emit JSON, Markdown, HTML, and SHA-256 manifest."""
    specs, errors = validate_scenarios(scenarios_dir, repo_root)
    if errors:
        joined = "\n".join(f"  - {e}" for e in errors)
        raise ValueError(f"Scenario validation failed:\n{joined}")

    if suite_filter != "all":
        specs = [s for s in specs if s.category == suite_filter]
        if not specs:
            raise ValueError(f"No scenarios matched suite filter '{suite_filter}'")

    if max_steps_override is not None:
        if max_steps_override < 1:
            raise ValueError("max_steps_override must be >= 1")
        for spec in specs:
            spec.policy.max_steps = max_steps_override

    output_dir.mkdir(parents=True, exist_ok=True)
    results: list[ScenarioResult] = []
    artifact_previews: dict[str, str] = {}

    for spec in specs:
        scenario_result, preview = run_scenario(spec, repo_root=repo_root, output_dir=output_dir)
        results.append(scenario_result)
        artifact_previews[spec.id] = preview

    totals: dict[str, Any] = {
        "total": len(results),
        "passed": sum(1 for r in results if r.passed),
        "failed": sum(1 for r in results if not r.passed),
        "pass_rate_pct": round((sum(1 for r in results if r.passed) / len(results)) * 100.0, 1),
        "steps_executed": sum(r.steps_executed for r in results),
        "tool_calls_allowed": sum(r.tool_calls_allowed for r in results),
        "policy_denials": sum(r.policy_denials for r in results),
        "redactions_total": sum(r.redactions_total for r in results),
        "cost_units_used": sum(r.cost_units_used for r in results),
        "checkpoint_resumes": sum(1 for r in results if r.resumed_from_checkpoint),
        "duplicate_side_effects": sum(r.duplicate_side_effects for r in results),
    }

    report = SuiteReport(
        project="AgentGuard Lab",
        version=__version__,
        generated_at_utc=_utc_now_iso(),
        git_sha=_detect_git_sha(repo_root),
        ci_run_id=os.environ.get("GITHUB_RUN_ID", "local"),
        ci_run_number=os.environ.get("GITHUB_RUN_NUMBER", "0"),
        ci_repository=os.environ.get("GITHUB_REPOSITORY", "local/agentguard-lab"),
        suite_filter=suite_filter,
        totals=totals,
        scenarios=results,
    )

    summary_path = output_dir / "summary.json"
    summary_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    markdown_path = output_dir / "report.md"
    markdown_path.write_text(render_markdown_report(report), encoding="utf-8")

    html_path = output_dir / "index.html"
    html_path.write_text(render_html_dashboard(report, artifact_previews), encoding="utf-8")

    # Build tamper-evident SHA-256 manifest covering every generated file except manifest.json.
    files_manifest: dict[str, dict[str, Any]] = {}
    for file_path in sorted(output_dir.rglob("*")):
        if not file_path.is_file() or file_path.name == "manifest.json":
            continue
        rel = file_path.relative_to(output_dir).as_posix()
        files_manifest[rel] = {
            "size_bytes": file_path.stat().st_size,
            "sha256": _sha256_file(file_path),
        }

    manifest = {
        "project": report.project,
        "version": report.version,
        "generated_at_utc": report.generated_at_utc,
        "git_sha": report.git_sha,
        "ci_run_id": report.ci_run_id,
        "ci_run_number": report.ci_run_number,
        "file_count": len(files_manifest),
        "files": files_manifest,
    }
    (output_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return report


def verify_bundle(
    bundle_dir: Path,
    *,
    expected_sha: str | None = None,
    expected_run_id: str | None = None,
) -> list[str]:
    """Independently verify manifest SHA-256 hashes, schema invariants, and HTML/MD outputs.

    Returns a list of error strings (empty list means 100% verified).
    """
    errors: list[str] = []
    manifest_path = bundle_dir / "manifest.json"
    if not manifest_path.is_file():
        return [f"Missing manifest.json in {bundle_dir}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"Invalid JSON in manifest.json: {exc}"]

    files_map = manifest.get("files")
    if not isinstance(files_map, dict) or not files_map:
        return ["manifest.json 'files' must be a non-empty mapping"]

    for rel_path, meta in files_map.items():
        if (
            not isinstance(rel_path, str)
            or ".." in Path(rel_path).parts
            or rel_path.startswith("/")
        ):
            errors.append(f"Unsafe manifest path: {rel_path!r}")
            continue
        target = bundle_dir / rel_path
        if not target.is_file():
            errors.append(f"Manifest references missing file: {rel_path}")
            continue
        actual_hash = _sha256_file(target)
        expected_hash = meta.get("sha256") if isinstance(meta, dict) else None
        if actual_hash != expected_hash:
            errors.append(
                f"SHA-256 mismatch for {rel_path}: expected {expected_hash}, got {actual_hash}"
            )

    summary_path = bundle_dir / "summary.json"
    if not summary_path.is_file():
        errors.append("Missing summary.json")
        return errors

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    totals = summary.get("totals", {})
    scenarios = summary.get("scenarios", [])
    if not isinstance(scenarios, list) or not scenarios:
        errors.append("summary.json contains no executed scenarios")

    if totals.get("failed", 1) != 0:
        errors.append(f"Suite reported failed scenarios: {totals.get('failed')}")
    if totals.get("duplicate_side_effects", 1) != 0:
        errors.append(f"Duplicate side effects detected: {totals.get('duplicate_side_effects')}")

    git_sha = str(summary.get("git_sha", ""))
    ci_run_id = str(summary.get("ci_run_id", ""))
    if expected_sha and not git_sha.startswith(expected_sha[:7]):
        errors.append(f"git_sha mismatch: expected prefix {expected_sha[:7]}, got {git_sha}")
    if expected_run_id and ci_run_id != expected_run_id:
        errors.append(f"ci_run_id mismatch: expected {expected_run_id}, got {ci_run_id}")

    for sc in scenarios:
        sc_id = sc.get("scenario_id", "<unknown>")
        trace_file = sc.get("trace_file")
        if not trace_file or not (bundle_dir / trace_file).is_file():
            errors.append(f"Scenario '{sc_id}' missing trace file: {trace_file}")
        if sc.get("resumed_from_checkpoint"):
            if int(sc.get("sessions_count", 0)) < 2:
                errors.append(f"Resumed scenario '{sc_id}' must have sessions_count >= 2")
            cp_file = sc.get("checkpoint_file")
            if not cp_file or not (bundle_dir / cp_file).is_file():
                errors.append(f"Resumed scenario '{sc_id}' missing checkpoint file: {cp_file}")

    for required_doc in ("report.md", "index.html"):
        doc_path = bundle_dir / required_doc
        if not doc_path.is_file():
            errors.append(f"Missing required report file: {required_doc}")
            continue
        doc_text = doc_path.read_text(encoding="utf-8")
        if git_sha and git_sha not in doc_text:
            errors.append(f"{required_doc} does not embed git_sha '{git_sha}'")
        for sc in scenarios:
            sc_id = str(sc.get("scenario_id", ""))
            if sc_id and sc_id not in doc_text:
                errors.append(f"{required_doc} does not reference scenario '{sc_id}'")

    return errors
