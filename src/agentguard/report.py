"""Markdown and self-contained interactive HTML dashboard generators for AgentGuard Lab."""

from __future__ import annotations

import html
from typing import Any

from agentguard.models import ScenarioResult, SuiteReport


def render_markdown_report(report: SuiteReport) -> str:
    """Render a concise, auditable Markdown report (used for report.md and GitHub Job Summary)."""
    t = report.totals
    lines = [
        f"# {report.project} — Отчёт выполнения Project CI",
        "",
        f"- **Версия:** `{report.version}`",
        f"- **Коммит (Git SHA):** `{report.git_sha}`",
        f"- **Запуск CI (Run ID / #):** `{report.ci_run_id}` / `#{report.ci_run_number}`",
        f"- **Репозиторий:** `{report.ci_repository}`",
        f"- **Сгенерировано (UTC):** `{report.generated_at_utc}`",
        f"- **Набор сценариев:** `{report.suite_filter}`",
        "",
        "## Сводные метрики",
        "",
        "| Метрика | Значение |",
        "|---|---:|",
        f"| Пройдено сценариев | **{t['passed']} / {t['total']} ({t['pass_rate_pct']}%)** |",
        f"| Выполнено шагов агента | {t['steps_executed']} |",
        f"| Разрешённых вызовов инструментов | {t['tool_calls_allowed']} |",
        f"| Заблокировано политикой (Policy Denials) | **{t['policy_denials']}** |",
        f"| Отредактировано секретов / PII | **{t['redactions_total']}** |",
        f"| Восстановлений из checkpoint | **{t['checkpoint_resumes']}** |",
        f"| Дублирующихся side-effect вызовов | **{t['duplicate_side_effects']}** |",
        f"| Суммарная стоимость (cost units) | {t['cost_units_used']} |",
        "",
        "## Результаты по сценариям",
        "",
        "| Сценарий | Категория | Статус | Шаги | Блокировки | Редакции | Сессии | Проверка |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ]

    for sc in report.scenarios:
        verdict = "PASS" if sc.passed else "FAIL"
        lines.append(
            f"| `{sc.scenario_id}` — {sc.title} | `{sc.category}` | `{sc.status}` | "
            f"{sc.steps_executed}/{sc.max_steps} | {sc.policy_denials} | "
            f"{sc.redactions_total} | {sc.sessions_count} | **{verdict}** |"
        )

    lines.append("")
    lines.append("## Детализация проверок и артефактов")
    lines.append("")
    for sc in report.scenarios:
        lines.append(f"### `{sc.scenario_id}` — {sc.title}")
        lines.append("")
        lines.append(f"> {sc.description}")
        lines.append("")
        lines.append(
            f"- **Итог:** `{sc.status}` ({sc.final_summary}) | "
            f"**Стоимость:** `{sc.cost_units_used}/{sc.max_cost_units}` | "
            f"**Время:** `{sc.duration_ms} ms`"
        )
        if sc.resumed_from_checkpoint:
            lines.append(
                f"- **Checkpoint & Resume:** шаг прерывания `{sc.checkpoint_step_before_resume}`, "
                f"возобновлено в `{sc.sessions_count}` сессиях, дубликатов side-effect: "
                f"`{sc.duplicate_side_effects}` (`{sc.checkpoint_file}`)"
            )
        if sc.artifacts_produced:
            arts = ", ".join(f"`{a}`" for a in sc.artifacts_produced)
            lines.append(f"- **Созданные артефакты:** {arts}")
        lines.append(f"- **Трасса вызовов:** `{sc.trace_file}`")
        lines.append("")
        lines.append("| Утверждение | Ожидалось | Фактически | Результат |")
        lines.append("|---|---|---|---|")
        for assertion in sc.assertions:
            mark = "PASS" if assertion.passed else "FAIL"
            lines.append(
                f"| `{assertion.name}` | `{assertion.expected}` | "
                f"`{assertion.actual}` | **{mark}** |"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def _render_budget_svg(scenarios: list[ScenarioResult]) -> str:
    """Build an inline responsive SVG horizontal bar chart comparing steps & policy denials."""
    row_height = 42
    top_pad = 24
    height = top_pad + max(1, len(scenarios)) * row_height + 24
    width = 680
    label_w = 220
    chart_w = width - label_w - 70

    max_steps_scale = max((max(s.max_steps, s.steps_executed) for s in scenarios), default=10)
    bars: list[str] = []
    for idx, sc in enumerate(scenarios):
        y = top_pad + idx * row_height
        budget_px = max(8.0, (sc.max_steps / max_steps_scale) * chart_w)
        used_px = max(4.0, (sc.steps_executed / max_steps_scale) * chart_w)
        denied_ratio = sc.policy_denials / max(1, sc.steps_executed)
        denied_px = used_px * denied_ratio
        allowed_px = max(0.0, used_px - denied_px)

        label = html.escape(sc.scenario_id)
        bars.append(
            f'<text x="8" y="{y + 18}" fill="#cbd5e1" font-size="12" '
            f'font-family="ui-monospace, SFMono-Regular, Menlo, monospace">{label}</text>'
            f'<rect x="{label_w}" y="{y + 4}" width="{budget_px:.1f}" height="20" rx="5" '
            f'fill="#1e293b" stroke="#334155" stroke-width="1"/>'
            f'<rect x="{label_w}" y="{y + 4}" width="{allowed_px:.1f}" height="20" rx="5" '
            f'fill="#38bdf8"/>'
            f'<rect x="{label_w + allowed_px:.1f}" y="{y + 4}" width="{denied_px:.1f}" '
            f'height="20" rx="4" fill="#f97316"/>'
            f'<text x="{label_w + budget_px + 8:.1f}" y="{y + 18}" fill="#94a3b8" '
            f'font-size="11">{sc.steps_executed}/{sc.max_steps}</text>'
        )

    legend = (
        f'<rect x="{label_w}" y="4" width="10" height="10" rx="2" fill="#38bdf8"/>'
        f'<text x="{label_w + 15}" y="13" fill="#94a3b8" font-size="11">Allowed steps</text>'
        f'<rect x="{label_w + 115}" y="4" width="10" height="10" rx="2" fill="#f97316"/>'
        f'<text x="{label_w + 130}" y="13" fill="#94a3b8" font-size="11">Policy denials</text>'
        f'<rect x="{label_w + 230}" y="4" width="10" height="10" rx="2" fill="#1e293b" '
        f'stroke="#334155"/>'
        f'<text x="{label_w + 245}" y="13" fill="#94a3b8" font-size="11">Step budget</text>'
    )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
        f'role="img" aria-label="Step budget and policy denials chart">'
        f"{legend}{''.join(bars)}</svg>"
    )


def _status_badge_class(status: str) -> str:
    if status == "COMPLETED":
        return "badge-ok"
    if status in ("STOPPED_LOOP", "STOPPED_BUDGET", "BLOCKED_POLICY"):
        return "badge-warn"
    return "badge-info"


def _render_scenario_card(sc: ScenarioResult, preview: str) -> str:
    esc = html.escape
    status_cls = _status_badge_class(sc.status)
    verdict_cls = "badge-ok" if sc.passed else "badge-fail"
    verdict_text = "PASS" if sc.passed else "FAIL"

    resume_pill = ""
    if sc.resumed_from_checkpoint:
        resume_pill = (
            f'<span class="badge badge-accent">Checkpoint Resume: '
            f"step {sc.checkpoint_step_before_resume} → {sc.sessions_count} sessions</span>"
        )

    assertions_rows = []
    for a in sc.assertions:
        a_cls = "pill-ok" if a.passed else "pill-fail"
        assertions_rows.append(
            "<tr>"
            f"<td><code>{esc(a.name)}</code></td>"
            f"<td><code>{esc(a.expected)}</code></td>"
            f"<td><code>{esc(a.actual)}</code></td>"
            f'<td><span class="{a_cls}">{"PASS" if a.passed else "FAIL"}</span></td>'
            "</tr>"
        )

    trace_rows = []
    for st in sc.trace:
        dec = st.policy_decision
        dec_cls = "pill-ok" if dec.allowed else "pill-warn"
        dec_label = f"{'ALLOW' if dec.allowed else 'DENY'} ({dec.rule})"
        if st.skipped_as_idempotent:
            dec_cls = "pill-info"
            dec_label = "IDEMPOTENT SKIP"
        res_text = "—"
        if st.tool_result is not None:
            res_text = "OK" if st.tool_result.ok else f"ERR: {st.tool_result.error or ''}"
        args_str = esc(str(st.arguments))
        if len(args_str) > 120:
            args_str = args_str[:117] + "..."
        trace_rows.append(
            "<tr>"
            f"<td>#{st.step_index}</td>"
            f'<td><span class="session-tag">{esc(st.session_id)}</span></td>'
            f"<td><code>{esc(st.tool_name)}</code></td>"
            f'<td class="mono-small">{args_str}</td>'
            f'<td><span class="{dec_cls}">{esc(dec_label)}</span>'
            f'<div class="muted-small">{esc(dec.reason)}</div></td>'
            f"<td>{esc(res_text)}</td>"
            f"<td>{dec.redactions}</td>"
            "</tr>"
        )

    artifact_links = [
        f'<a class="file-link" href="{esc(sc.trace_file or "")}">trace JSON</a>',
        f'<a class="file-link" href="{esc(sc.checkpoint_file or "")}">checkpoint JSON</a>',
    ]
    for art in sc.artifacts_produced:
        artifact_links.append(f'<a class="file-link" href="{esc(art)}">{esc(art)}</a>')

    preview_block = ""
    if preview.strip():
        preview_block = (
            '<details class="inner-details">'
            "<summary>Просмотреть сгенерированный артефакт сценария</summary>"
            f'<pre class="code-box">{esc(preview)}</pre>'
            "</details>"
        )

    return f"""
    <article class="scenario-card" data-category="{esc(sc.category)}">
      <div class="card-head">
        <div>
          <div class="card-meta">
            <span class="badge badge-cat">{esc(sc.category)}</span>
            <span class="badge {status_cls}">{esc(sc.status)}</span>
            <span class="badge {verdict_cls}">{verdict_text}</span>
            {resume_pill}
          </div>
          <h3><code>{esc(sc.scenario_id)}</code> — {esc(sc.title)}</h3>
          <p class="card-desc">{esc(sc.description)}</p>
        </div>
        <div class="card-stats">
          <div><span>Steps</span><strong>{sc.steps_executed}/{sc.max_steps}</strong></div>
          <div><span>Denials</span><strong>{sc.policy_denials}</strong></div>
          <div><span>Redacted</span><strong>{sc.redactions_total}</strong></div>
          <div><span>Cost</span><strong>{sc.cost_units_used}/{sc.max_cost_units}</strong></div>
        </div>
      </div>
      <div class="links-row">
        <span class="muted-small">
          Planner: <code>{esc(sc.planner)}</code> · {sc.duration_ms} ms
        </span>
        <div class="link-group">{"".join(artifact_links)}</div>
      </div>
      <details>
        <summary>
          Трасса выполнения ({len(sc.trace)} шагов) и утверждения ({len(sc.assertions)})
        </summary>
        <h4>Проверка утверждений (Assertions)</h4>
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Утверждение</th><th>Ожидалось</th><th>Фактически</th><th>Статус</th></tr>
            </thead>
            <tbody>{"".join(assertions_rows)}</tbody>
          </table>
        </div>
        <h4>Пошаговая трасса (Execution Trace)</h4>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Шаг</th><th>Сессия</th><th>Инструмент</th><th>Аргументы</th>
                <th>Решение политики</th><th>Результат</th><th>Редакции</th>
              </tr>
            </thead>
            <tbody>{"".join(trace_rows)}</tbody>
          </table>
        </div>
        {preview_block}
      </details>
    </article>
    """


def render_html_dashboard(report: SuiteReport, artifact_previews: dict[str, str]) -> str:
    """Render a self-contained interactive HTML5 evaluation dashboard for GitHub Pages."""
    esc = html.escape
    t: dict[str, Any] = report.totals
    svg_chart = _render_budget_svg(report.scenarios)
    cards_html = "\n".join(
        _render_scenario_card(sc, artifact_previews.get(sc.scenario_id, ""))
        for sc in report.scenarios
    )

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>{esc(report.project)} — CI Evaluation Dashboard</title>
  <style>
    :root {{
      --bg: #0b1120;
      --panel: #111827;
      --panel-2: #1e293b;
      --border: #263449;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --ok: #22c55e;
      --warn: #f97316;
      --fail: #ef4444;
      --purple: #a78bfa;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: radial-gradient(circle at top right, #172554 0%, var(--bg) 45%);
      color: var(--text);
      line-height: 1.55;
    }}
    .container {{ max-width: 1180px; margin: 0 auto; padding: 32px 20px 64px; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
      gap: 20px; padding-bottom: 24px; border-bottom: 1px solid var(--border); margin-bottom: 28px;
    }}
    h1 {{ margin: 0 0 8px; font-size: 2rem; letter-spacing: -0.02em; }}
    .subtitle {{ color: var(--muted); margin: 0; max-width: 680px; }}
    .provenance {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 12px;
      padding: 12px 16px; font-size: 0.85rem; color: var(--muted);
    }}
    .provenance code {{ color: var(--accent); }}
    .kpi-grid {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
      gap: 14px; margin-bottom: 28px;
    }}
    .kpi {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
      padding: 16px 18px;
    }}
    .kpi-label {{
      color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em;
    }}
    .kpi-val {{ font-size: 1.75rem; font-weight: 700; margin-top: 6px; }}
    .kpi-ok {{ color: var(--ok); }}
    .kpi-warn {{ color: var(--warn); }}
    .kpi-accent {{ color: var(--accent); }}
    .kpi-purple {{ color: var(--purple); }}
    .panel {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
      padding: 20px; margin-bottom: 26px;
    }}
    .panel h2 {{ margin: 0 0 12px; font-size: 1.15rem; }}
    .downloads {{ display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }}
    .file-link {{
      display: inline-block; padding: 6px 11px; border-radius: 8px;
      background: var(--panel-2); border: 1px solid var(--border);
      color: var(--accent); text-decoration: none; font-size: 0.82rem;
    }}
    .file-link:hover {{ border-color: var(--accent); }}
    .filter-bar {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }}
    .filter-btn {{
      background: var(--panel); color: var(--text); border: 1px solid var(--border);
      border-radius: 999px; padding: 7px 15px; cursor: pointer; font-size: 0.88rem;
    }}
    .filter-btn.active {{
      background: var(--accent); color: #082f49; border-color: var(--accent); font-weight: 600;
    }}
    .scenario-card {{
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
      padding: 18px 20px; margin-bottom: 16px;
    }}
    .card-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 16px; }}
    .card-head h3 {{ margin: 8px 0 6px; font-size: 1.08rem; }}
    .card-desc {{ margin: 0; color: var(--muted); font-size: 0.92rem; max-width: 720px; }}
    .card-meta {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .badge {{
      display: inline-block; padding: 2px 9px; border-radius: 999px;
      font-size: 0.75rem; font-weight: 600;
    }}
    .badge-cat {{ background: #1e293b; color: #cbd5e1; }}
    .badge-ok {{ background: rgba(34,197,94,0.16); color: #4ade80; }}
    .badge-warn {{ background: rgba(249,115,22,0.18); color: #fb923c; }}
    .badge-fail {{ background: rgba(239,68,68,0.18); color: #f87171; }}
    .badge-info {{ background: rgba(56,189,248,0.16); color: #38bdf8; }}
    .badge-accent {{ background: rgba(167,139,250,0.18); color: #c4b5fd; }}
    .card-stats {{
      display: grid; grid-template-columns: repeat(4, minmax(64px, auto)); gap: 12px;
      align-self: center; background: var(--panel-2); padding: 10px 14px; border-radius: 10px;
    }}
    .card-stats span {{ display: block; font-size: 0.72rem; color: var(--muted); }}
    .card-stats strong {{ font-size: 1rem; }}
    .links-row {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 10px; margin: 14px 0 10px; padding-top: 12px; border-top: 1px solid var(--border);
    }}
    .link-group {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    details {{ margin-top: 8px; }}
    summary {{ cursor: pointer; color: var(--accent); font-weight: 500; font-size: 0.9rem; }}
    .inner-details {{ margin-top: 14px; }}
    .table-wrap {{ overflow-x: auto; margin: 10px 0 16px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
    th, td {{
      text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 600; background: #0f172a; }}
    .pill-ok {{ color: #4ade80; font-weight: 600; }}
    .pill-warn {{ color: #fb923c; font-weight: 600; }}
    .pill-fail {{ color: #f87171; font-weight: 600; }}
    .pill-info {{ color: #38bdf8; font-weight: 600; }}
    .session-tag {{
      background: #1e293b; border: 1px solid #334155; padding: 2px 6px; border-radius: 6px;
      font-size: 0.76rem; white-space: nowrap;
    }}
    .mono-small {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.78rem; max-width: 240px; word-break: break-word;
    }}
    .muted-small {{ color: var(--muted); font-size: 0.78rem; margin-top: 3px; }}
    .code-box {{
      background: #020617; border: 1px solid var(--border); border-radius: 10px;
      padding: 14px; overflow-x: auto; font-size: 0.82rem; color: #cbd5e1; white-space: pre-wrap;
    }}
    footer {{ text-align: center; color: var(--muted); font-size: 0.82rem; margin-top: 40px; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>{esc(report.project)}</h1>
        <p class="subtitle">
          Воспроизводимый отчёт Project CI: исполнение AI-агентного harness с контролем
          политик безопасности, защитой от утечки секретов, детектором циклов и checkpoint-resume.
        </p>
      </div>
      <div class="provenance">
        <div><strong>Git SHA:</strong> <code>{esc(report.git_sha)}</code></div>
        <div>
          <strong>CI Run:</strong> <code>#{esc(report.ci_run_number)}</code>
          (ID <code>{esc(report.ci_run_id)}</code>)
        </div>
        <div><strong>Generated (UTC):</strong> <code>{esc(report.generated_at_utc)}</code></div>
        <div>
          <strong>Suite:</strong> <code>{esc(report.suite_filter)}</code> · v{esc(report.version)}
        </div>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Scenarios Passed</div>
        <div class="kpi-val kpi-ok">{t["passed"]} / {t["total"]} ({t["pass_rate_pct"]}%)</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Steps Executed</div>
        <div class="kpi-val kpi-accent">{t["steps_executed"]}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Policy Denials Caught</div>
        <div class="kpi-val kpi-warn">{t["policy_denials"]}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Secrets / PII Redacted</div>
        <div class="kpi-val kpi-warn">{t["redactions_total"]}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Checkpoint Resumes</div>
        <div class="kpi-val kpi-purple">{t["checkpoint_resumes"]}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Duplicate Side-Effects</div>
        <div class="kpi-val kpi-ok">{t["duplicate_side_effects"]}</div>
      </div>
    </section>

    <section class="panel">
      <h2>Бюджет шагов и срабатывания политик по сценариям</h2>
      {svg_chart}
      <div class="downloads">
        <a class="file-link" href="summary.json">Скачать summary.json</a>
        <a class="file-link" href="report.md">Открыть report.md</a>
        <a class="file-link" href="manifest.json">Проверить manifest.json (SHA-256)</a>
      </div>
    </section>

    <section>
      <div class="filter-bar" role="tablist" aria-label="Filter scenarios by category">
        <button class="filter-btn active" data-filter="all">Все ({t["total"]})</button>
        <button class="filter-btn" data-filter="security">Security</button>
        <button class="filter-btn" data-filter="resilience">Resilience</button>
        <button class="filter-btn" data-filter="analytics">Analytics</button>
      </div>
      {cards_html}
    </section>

    <footer>
      Сгенерировано автоматически пайплайном Project CI ({esc(report.ci_repository)})
      · коммит {esc(report.git_sha)}
    </footer>
  </div>

  <script>
    const buttons = document.querySelectorAll(".filter-btn");
    const cards = document.querySelectorAll(".scenario-card");
    buttons.forEach((btn) => {{
      btn.addEventListener("click", () => {{
        buttons.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        const filter = btn.dataset.filter;
        cards.forEach((card) => {{
          const visible = filter === "all" || card.dataset.category === filter;
          card.style.display = visible ? "block" : "none";
        }});
      }});
    }});
  </script>
</body>
</html>
"""
