"""Project-specific Quality CI auditor for AgentGuard Lab.

Verifies four domain and repository properties with transparent diagnostic output:
1. Scenario & policy YAML contract validation against real workspace folders.
2. Live security & resilience invariants (sandbox escape denial, redaction,
   checkpoint-resume zero duplicate side-effects, manifest tamper detection).
3. Repository hygiene (no tracked secrets, keys, caches, or oversized binaries).
4. Mandatory AI model declaration completeness (`AI_MODELS.md`).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agentguard.evaluator import run_suite, validate_scenarios, verify_bundle  # noqa: E402

BAD_NAMES = {".env", "id_rsa", "id_ed25519"}
BAD_SUFFIXES = {".pyc", ".p12", ".pfx", ".pem", ".key"}
BAD_DIRS = {"__pycache__", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
MAX_FILE_BYTES = 5 * 1024 * 1024
ALLOWED_AI_STATUSES = {"ИСПОЛЬЗОВАЛ", "НЕ ИСПОЛЬЗОВАЛ"}


@dataclass
class CheckRecord:
    name: str
    target: str
    method: str
    passed: bool
    details: str


def check_scenarios() -> CheckRecord:
    scenarios_dir = REPO_ROOT / "scenarios"
    specs, errors = validate_scenarios(scenarios_dir, REPO_ROOT)
    if errors:
        return CheckRecord(
            name="scenario-contracts",
            target="scenarios/*.yaml + data/workspaces/*",
            method="agentguard.evaluator.validate_scenarios()",
            passed=False,
            details="; ".join(errors),
        )
    ids = ", ".join(s.id for s in specs)
    return CheckRecord(
        name="scenario-contracts",
        target="scenarios/*.yaml + data/workspaces/*",
        method="agentguard.evaluator.validate_scenarios()",
        passed=True,
        details=f"Validated {len(specs)} scenario contracts cleanly ({ids}).",
    )


def check_domain_invariants() -> CheckRecord:
    with tempfile.TemporaryDirectory(prefix="agentguard_audit_") as tmp:
        out_dir = Path(tmp) / "bundle"
        report = run_suite(
            scenarios_dir=REPO_ROOT / "scenarios",
            output_dir=out_dir,
            repo_root=REPO_ROOT,
        )
        t = report.totals
        problems: list[str] = []
        if t["failed"] != 0:
            problems.append(f"{t['failed']} scenario(s) failed")
        if t["policy_denials"] < 5:
            problems.append(f"expected >= 5 policy denials, got {t['policy_denials']}")
        if t["redactions_total"] < 2:
            problems.append(f"expected >= 2 secret/PII redactions, got {t['redactions_total']}")
        if t["checkpoint_resumes"] < 1:
            problems.append("expected >= 1 checkpoint resume")
        if t["duplicate_side_effects"] != 0:
            problems.append(f"duplicate side effects detected: {t['duplicate_side_effects']}")

        verify_errors = verify_bundle(out_dir)
        problems.extend(verify_errors)

        # Negative test: tamper with report.md and assert verify_bundle catches SHA-256 mismatch.
        report_md = out_dir / "report.md"
        report_md.write_text(report_md.read_text(encoding="utf-8") + "\nTAMPER", encoding="utf-8")
        tamper_errors = verify_bundle(out_dir)
        if not any("SHA-256 mismatch" in err for err in tamper_errors):
            problems.append("verify_bundle failed to detect SHA-256 tampering on report.md")

        if problems:
            return CheckRecord(
                name="domain-invariants",
                target="src/agentguard/{policy,tools,harness,evaluator,report}.py",
                method="isolated run_suite() + verify_bundle() + SHA-256 tamper negative check",
                passed=False,
                details="; ".join(problems),
            )
        return CheckRecord(
            name="domain-invariants",
            target="src/agentguard/{policy,tools,harness,evaluator,report}.py",
            method="isolated run_suite() + verify_bundle() + SHA-256 tamper negative check",
            passed=True,
            details=(
                f"All {t['passed']}/{t['total']} scenarios passed; "
                f"policy_denials={t['policy_denials']}, "
                f"redactions={t['redactions_total']}, resumes={t['checkpoint_resumes']}, "
                "duplicate_side_effects=0; tamper detection confirmed."
            ),
        )


def check_repo_hygiene() -> CheckRecord:
    git_dir = REPO_ROOT / ".git"
    git_bin = shutil.which("git")
    if git_dir.exists() and git_bin is not None:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "ls-files", "-z"],
            cwd=REPO_ROOT,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            return CheckRecord(
                name="repo-hygiene",
                target="git ls-files",
                method="git tracked file inspection",
                passed=False,
                details="Failed to enumerate tracked files via git ls-files.",
            )
        candidates = [
            Path(raw.decode("utf-8", errors="replace")) for raw in proc.stdout.split(b"\0") if raw
        ]
    else:
        candidates = [
            p.relative_to(REPO_ROOT)
            for p in REPO_ROOT.rglob("*")
            if p.is_file() and not BAD_DIRS.intersection(p.relative_to(REPO_ROOT).parts)
        ]

    problems: list[str] = []
    for rel in candidates:
        full = REPO_ROOT / rel
        if (
            rel.name in BAD_NAMES
            or rel.suffix.lower() in BAD_SUFFIXES
            or BAD_DIRS.intersection(rel.parts)
        ):
            problems.append(f"Forbidden tracked file: {rel.as_posix()}")
        if full.is_file() and full.stat().st_size > MAX_FILE_BYTES:
            problems.append(f"Tracked file exceeds 5 MB limit: {rel.as_posix()}")

    if problems:
        return CheckRecord(
            name="repo-hygiene",
            target="tracked repository files",
            method="sensitive filename, cache dir, and file-size audit",
            passed=False,
            details="; ".join(problems),
        )
    return CheckRecord(
        name="repo-hygiene",
        target="tracked repository files",
        method="sensitive filename, cache dir, and file-size audit",
        passed=True,
        details=(
            f"Inspected {len(candidates)} file(s): no secrets, keys, caches, or oversized binaries."
        ),
    )


def check_ai_declaration() -> CheckRecord:
    decl = REPO_ROOT / "AI_MODELS.md"
    if not decl.is_file():
        return CheckRecord(
            name="ai-declaration",
            target="AI_MODELS.md",
            method="mandatory AI declaration status & model table check",
            passed=False,
            details="Missing mandatory AI_MODELS.md file.",
        )

    content = decl.read_text(encoding="utf-8")
    match = re.search(r"^\*\*Статус:\*\*\s*(.+?)\s*$", content, re.MULTILINE)
    status = match.group(1).strip() if match else ""
    if status not in ALLOWED_AI_STATUSES:
        return CheckRecord(
            name="ai-declaration",
            target="AI_MODELS.md",
            method="mandatory AI declaration status & model table check",
            passed=False,
            details=(
                f"Invalid or missing status '{status}' (expected ИСПОЛЬЗОВАЛ or НЕ ИСПОЛЬЗОВАЛ)."
            ),
        )
    if "ЗАПОЛНИТЬ" in content or "TODO" in content:
        return CheckRecord(
            name="ai-declaration",
            target="AI_MODELS.md",
            method="mandatory AI declaration status & model table check",
            passed=False,
            details="AI_MODELS.md still contains unfilled template placeholders.",
        )
    if status == "ИСПОЛЬЗОВАЛ":
        table_rows = [ln for ln in content.splitlines() if ln.strip().startswith("|")]
        if len(table_rows) < 3:
            return CheckRecord(
                name="ai-declaration",
                target="AI_MODELS.md",
                method="mandatory AI declaration status & model table check",
                passed=False,
                details="Status is ИСПОЛЬЗОВАЛ, but model declaration table has no entries.",
            )
    return CheckRecord(
        name="ai-declaration",
        target="AI_MODELS.md",
        method="mandatory AI declaration status & model table check",
        passed=True,
        details=f"Declaration verified (status='{status}', no unfilled placeholders).",
    )


def main() -> int:
    checks = [
        check_scenarios(),
        check_domain_invariants(),
        check_repo_hygiene(),
        check_ai_declaration(),
    ]

    for rec in checks:
        verdict = "PASS" if rec.passed else "FAIL"
        print(f"[QUALITY] Что проверяем: {rec.name} ({rec.target})")
        print(f"[QUALITY] Как проверяем: {rec.method}")
        print(f"[QUALITY] Результат: {verdict}")
        print(f"[QUALITY] Диагностика: {rec.details}")
        print()

    failed = [c.name for c in checks if not c.passed]
    report_payload = {
        "status": "FAIL" if failed else "PASS",
        "failed_checks": failed,
        "checks": [asdict(c) for c in checks],
    }

    report_path = REPO_ROOT / "reports" / "quality_audit.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report_payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        md_lines = [
            "### Quality Audit — Domain Invariants & Hygiene",
            "",
            "| Проверка | Объект | Метод | Статус | Диагностика |",
            "|---|---|---|---|---|",
        ]
        for rec in checks:
            md_lines.append(
                f"| `{rec.name}` | `{rec.target}` | `{rec.method}` | "
                f"**{'PASS' if rec.passed else 'FAIL'}** | {rec.details} |"
            )
        with Path(summary_file).open("a", encoding="utf-8") as fh:
            fh.write("\n".join(md_lines) + "\n\n")

    print(f"[QUALITY] ИТОГ АУДИТА: {report_payload['status']} (провалены: {failed})")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
