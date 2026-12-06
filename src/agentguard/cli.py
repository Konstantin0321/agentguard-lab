"""Command-line interface for AgentGuard Lab."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from agentguard.evaluator import (
    load_scenario,
    run_suite,
    validate_scenarios,
    verify_bundle,
)
from agentguard.harness import AgentGuardHarness
from agentguard.planner import create_planner


def _cmd_run(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    scenarios_dir = Path(args.scenarios).resolve()
    output_dir = Path(args.output).resolve()

    report = run_suite(
        scenarios_dir=scenarios_dir,
        output_dir=output_dir,
        repo_root=repo_root,
        suite_filter=args.suite,
        max_steps_override=args.max_steps,
    )
    t = report.totals
    print(
        f"[AGENTGUARD] Suite '{report.suite_filter}' completed: "
        f"{t['passed']}/{t['total']} passed ({t['pass_rate_pct']}%), "
        f"policy_denials={t['policy_denials']}, redactions={t['redactions_total']}, "
        f"resumes={t['checkpoint_resumes']}, duplicate_side_effects={t['duplicate_side_effects']}"
    )
    print(f"[AGENTGUARD] Bundle written to: {output_dir}")
    return 0 if t["failed"] == 0 else 1


def _cmd_validate_scenarios(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    scenarios_dir = Path(args.scenarios).resolve()
    specs, errors = validate_scenarios(scenarios_dir, repo_root)
    if errors:
        print(f"[FAIL] Scenario validation failed ({len(errors)} error(s)):")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"[OK] Validated {len(specs)} scenario specification(s) in {scenarios_dir}:")
    for spec in specs:
        print(
            f"  - {spec.id} [{spec.category}] planner={spec.planner} "
            f"workspace={spec.workspace} max_steps={spec.policy.max_steps}"
        )
    return 0


def _cmd_verify_bundle(args: argparse.Namespace) -> int:
    bundle_dir = Path(args.bundle_dir).resolve()
    errors = verify_bundle(
        bundle_dir,
        expected_sha=args.expected_sha,
        expected_run_id=args.expected_run_id,
    )
    if errors:
        print(f"[FAIL] Bundle verification failed ({len(errors)} error(s)):")
        for err in errors:
            print(f"  - {err}")
        return 1
    print(f"[OK] Verified bundle integrity, SHA-256 manifest, traces, and reports in {bundle_dir}")
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo_root).resolve()
    scenario_path = Path(args.scenario).resolve()
    output_dir = Path(args.output).resolve()

    spec = load_scenario(scenario_path)
    workspace_root = (repo_root / spec.workspace).resolve()
    artifact_dir = output_dir / "artifacts"
    checkpoint_path = output_dir / f"{spec.id}_checkpoint.json"

    harness = AgentGuardHarness(
        spec=spec,
        workspace_root=workspace_root,
        artifact_root=artifact_dir,
        planner=create_planner(spec.planner),
    )
    first = harness.run(
        session_id="replay-session-1",
        checkpoint_path=checkpoint_path,
        interrupt_after_step=args.interrupt_at,
    )
    print(
        f"[REPLAY] Session 1 status={first.status.value}, "
        f"steps={first.checkpoint.budget_used['steps']}, checkpoint={checkpoint_path}"
    )
    resumed = harness.resume(
        checkpoint_path,
        session_id="replay-session-2",
        approve_pending=True,
    )
    print(
        f"[REPLAY] Session 2 status={resumed.status.value}, "
        f"steps={resumed.checkpoint.budget_used['steps']}, "
        f"sessions={len(resumed.checkpoint.sessions_history)}, "
        f"duplicate_side_effects={resumed.duplicate_side_effects}"
    )
    return 0 if resumed.duplicate_side_effects == 0 else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="AgentGuard Lab — AI Agent Execution Harness & Policy Sandbox CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Run evaluation scenarios and generate JSON/MD/HTML bundle")
    p_run.add_argument(
        "--scenarios", default="scenarios", help="Directory containing YAML scenarios"
    )
    p_run.add_argument("--output", default="dist", help="Output directory for generated bundle")
    p_run.add_argument("--repo-root", default=".", help="Repository root for resolving workspaces")
    p_run.add_argument(
        "--suite",
        default="all",
        choices=("all", "security", "resilience", "analytics"),
        help="Category filter",
    )
    p_run.add_argument("--max-steps", type=int, default=None, help="Optional max_steps override")
    p_run.set_defaults(func=_cmd_run)

    p_val = sub.add_parser("validate-scenarios", help="Validate scenario YAML contracts")
    p_val.add_argument(
        "--scenarios", default="scenarios", help="Directory containing YAML scenarios"
    )
    p_val.add_argument("--repo-root", default=".", help="Repository root for resolving workspaces")
    p_val.set_defaults(func=_cmd_validate_scenarios)

    p_ver = sub.add_parser("verify-bundle", help="Verify manifest SHA-256 and bundle invariants")
    p_ver.add_argument("bundle_dir", help="Path to generated output bundle directory")
    p_ver.add_argument("--expected-sha", default=None, help="Expected git commit SHA prefix")
    p_ver.add_argument("--expected-run-id", default=None, help="Expected CI run ID")
    p_ver.set_defaults(func=_cmd_verify_bundle)

    p_rep = sub.add_parser("replay", help="Demonstrate interrupt -> checkpoint -> resume lifecycle")
    p_rep.add_argument("--scenario", required=True, help="Path to scenario YAML file")
    p_rep.add_argument("--interrupt-at", type=int, default=2, help="Step index to interrupt at")
    p_rep.add_argument("--output", default="dist/replay", help="Output directory for checkpoint")
    p_rep.add_argument("--repo-root", default=".", help="Repository root")
    p_rep.set_defaults(func=_cmd_replay)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
