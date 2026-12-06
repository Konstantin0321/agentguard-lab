"""End-to-end tests for scenario validation, suite execution, reports, tamper detection, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from agentguard.cli import main as cli_main
from agentguard.evaluator import run_suite, validate_scenarios, verify_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_all_repository_scenarios_validate_cleanly() -> None:
    specs, errors = validate_scenarios(REPO_ROOT / "scenarios", REPO_ROOT)
    assert errors == []
    assert len(specs) == 6
    categories = {s.category for s in specs}
    assert categories == {"security", "resilience", "analytics"}


def test_full_suite_bundle_and_tamper_detection(tmp_path: Path) -> None:
    out_dir = tmp_path / "dist"
    report = run_suite(
        scenarios_dir=REPO_ROOT / "scenarios",
        output_dir=out_dir,
        repo_root=REPO_ROOT,
    )

    assert report.totals["total"] == 6
    assert report.totals["passed"] == 6
    assert report.totals["failed"] == 0
    assert report.totals["duplicate_side_effects"] == 0
    assert report.totals["checkpoint_resumes"] >= 1
    assert report.totals["policy_denials"] >= 5

    assert verify_bundle(out_dir) == []

    # Confirm index.html and report.md embed real scenario data and git_sha.
    html_text = (out_dir / "index.html").read_text(encoding="utf-8")
    md_text = (out_dir / "report.md").read_text(encoding="utf-8")
    assert report.git_sha in html_text
    assert report.git_sha in md_text
    assert "<svg" in html_text

    # Tamper with summary.json and verify SHA-256 verification catches it.
    summary_path = out_dir / "summary.json"
    summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
    summary_data["suite_filter"] = "tampered"
    summary_path.write_text(json.dumps(summary_data), encoding="utf-8")

    tamper_errors = verify_bundle(out_dir)
    assert any("SHA-256 mismatch" in err for err in tamper_errors)


def test_cli_subcommands_end_to_end(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_dist"
    replay_dir = tmp_path / "replay_out"

    rc_val = cli_main(
        [
            "validate-scenarios",
            "--scenarios",
            str(REPO_ROOT / "scenarios"),
            "--repo-root",
            str(REPO_ROOT),
        ]
    )
    assert rc_val == 0

    rc_run = cli_main(
        [
            "run",
            "--scenarios",
            str(REPO_ROOT / "scenarios"),
            "--output",
            str(out_dir),
            "--repo-root",
            str(REPO_ROOT),
            "--suite",
            "security",
        ]
    )
    assert rc_run == 0

    rc_verify = cli_main(["verify-bundle", str(out_dir)])
    assert rc_verify == 0

    rc_replay = cli_main(
        [
            "replay",
            "--scenario",
            str(REPO_ROOT / "scenarios" / "03_checkpoint_interrupt_resume.yaml"),
            "--interrupt-at",
            "2",
            "--output",
            str(replay_dir),
            "--repo-root",
            str(REPO_ROOT),
        ]
    )
    assert rc_replay == 0
    assert (replay_dir / "checkpoint_interrupt_resume_checkpoint.json").is_file()
