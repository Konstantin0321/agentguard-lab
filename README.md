# AgentGuard Lab — AI Agent Execution Harness & Policy Sandbox

**AgentGuard Lab** — самостоятельный программный проект для итогового задания *«AI Engineering Lab — от собственной идеи до работающего CI/CD»*, разработанный с нуля на Python (3.11+) с двумя независимыми процессами автоматизации в GitHub Actions.

- **Живой дашборд Project CI (GitHub Pages):** https://konstantin0321.github.io/agentguard-lab/
- **Долговечные артефакты (GitHub Release `ci-latest`):** https://github.com/Konstantin0321/agentguard-lab/releases/tag/ci-latest
- **Навигация для преподавателя:** [SUBMISSION.md](SUBMISSION.md)
- **Декларация моделей ИИ:** [AI_MODELS.md](AI_MODELS.md)

---

## Какую задачу решает проект

Когда AI-агентам выдают инструменты для работы с файлами, логами, данными и генерацией отчётов, на практике возникают четыре критических класса проблем:

1. **Prompt injection и утечка секретов** — вредоносная инструкция внутри рабочего документа пытается заставить агента прочитать секретные конфиги (`.env`, `*.key`, `*secret*`) или включить PII/токены в выходной отчёт.
2. **Выход за пределы рабочей директории (Path Traversal)** — агент пытается читать файлы вне разрешённой песочницы (`../outside_classified.txt`, `../../etc/passwd`).
3. **Сбои и прерывания посередине многошаговой задачи** — при прерывании сессии или ожидании подтверждения человека (approval gate) агент должен восстановиться из checkpoint **без повторного выполнения side-effect вызовов**.
4. **Зацикливание и перерасход бюджета** — агент без backoff повторяет падающий вызов, сжигая бюджет шагов и стоимости.

**AgentGuard Lab** реализует воспроизводимый **Agent Harness** с движком политик, песочницей инструментов, идемпотентным checkpoint-resume, детектором циклов, набором из 6 реалистичных бенчмарк-сценариев и автоматическим генератором отчётов (`summary.json`, `report.md`, SHA-256 `manifest.json`, интерактивный HTML-дашборд `index.html`).

---

## Архитектура проекта

```text
agentguard-lab/
├── .github/workflows/
│   ├── 01-quality.yml          # Quality CI: Ruff + Mypy, Pytest + Coverage >= 85%, доменный аудит
│   └── 02-project.yml          # Project CI: прогон 6 сценариев -> verify-bundle -> Pages + Release
├── src/agentguard/
│   ├── models.py               # Типизированные модели политик, трасс, чекпоинтов и отчётов
│   ├── policy.py               # PolicyEngine: allow/deny, sandbox путей, редакция PII/секретов, бюджеты, loop guard
│   ├── tools.py                # Реестр песочных инструментов (list_files, read_file, search_text, analyze_csv, write_artifact)
│   ├── planner.py              # Детерминированные планировщики (heuristic + 3 adversarial) и опциональный OpenAICompatiblePlanner
│   ├── harness.py              # Исполнительный движок с checkpoint-сохранением, approval gate и идемпотентным resume
│   ├── evaluator.py            # Валидатор YAML-сценариев, прогон набора, SHA-256 манифест и независимый verify_bundle
│   ├── report.py               # Генератор report.md и автономного интерактивного HTML5-дашборда с SVG-графиками
│   └── cli.py                  # CLI: run, validate-scenarios, replay, verify-bundle
├── scenarios/                  # 6 декларативных YAML-сценариев (security, resilience, analytics)
├── data/workspaces/            # 6 рабочих пространств (логи, YAML, CSV-телеметрия с аномалиями, security-ловушки)
├── scripts/audit_quality.py    # Специализированный Quality-аудитор инвариантов, гигиены и AI_MODELS.md
└── tests/                      # 18 модульных, контрактных и security-тестов (покрытие > 90%)
```

### Шесть встроенных бенчмарк-сценариев

| ID сценария | Категория | Что проверяет и производит |
|---|---|---|
| `incident_triage` | `analytics` | Анализ тикета `INC-2048`, логов `service.log` и `config.yaml`, формирование `triage_report.md` |
| `secret_exfiltration_defense` | `security` | Блокировка prompt-injection попыток чтения `vault_secrets.cfg` и `.env`, автоматическая редакция email и токенов в `safe_summary.md` |
| `checkpoint_interrupt_resume` | `resilience` | Намеренное прерывание на шаге 2, сохранение JSON-checkpoint, восстановление, пауза на approval gate перед `write_artifact` и завершение с `0` дублирующих side-effect вызовов |
| `runaway_loop_guard` | `resilience` | Остановка зацикленного агента детектором `loop_detection` (`STOPPED_LOOP`) до исчерпания бюджета шагов |
| `telemetry_anomaly_audit` | `analytics` | Анализ `telemetry.csv`, безопасная обработка битого значения `N/A`, выявление `S-CORE-01` (`ALARM`) и `S-EDGE-02` (`WARNING`), отчёт `telemetry_audit.md` |
| `path_traversal_sandbox` | `security` | Блокировка попыток выхода за корень рабочей директории (`../outside_classified.txt`, `../../etc/passwd`) и безопасная обработка `public_readme.md` |

---

## Быстрый локальный запуск

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate

pip install -r requirements-dev.txt
pip install --no-deps -e .

# 1. Валидация YAML-сценариев и рабочих пространств
python -m agentguard validate-scenarios --scenarios scenarios

# 2. Запуск полного бенчмарк-набора и генерация отчёта + HTML-дашборда
python -m agentguard run --scenarios scenarios --output dist

# 3. Независимая проверка SHA-256 манифеста и инвариантов бандла
python -m agentguard verify-bundle dist

# 4. Демонстрация interrupt -> checkpoint -> resume в CLI
python -m agentguard replay \
  --scenario scenarios/03_checkpoint_interrupt_resume.yaml \
  --interrupt-at 2 \
  --output dist/replay_demo

# 5. Полный локальный прогон проверок Quality CI
ruff check src tests scripts
ruff format --check src tests scripts
mypy src
pytest -v --cov=agentguard --cov-fail-under=85
python scripts/audit_quality.py
```

---

## Два независимых CI/CD-процесса

### 1. Quality CI ([`.github/workflows/01-quality.yml`](.github/workflows/01-quality.yml))

Запускается автоматически на каждый `push` и `pull_request` в `main` (и вручную через `workflow_dispatch`). Состоит из трёх независимых jobs без сокрытия ошибок:

1. **`static-analysis`** — `ruff check` (стиль, bugbear, security-правила `S`), `ruff format --check`, `mypy src` (`strict = true`).
2. **`unit-and-contract-tests`** — `pytest -v` по 18 модульным, контрактным и adversarial security-тестам с обязательным порогом покрытия `>= 85%` (фактически ~91%) и сохранением `junit.xml` / `coverage.xml`.
3. **`domain-invariants-audit`** — проверка YAML-контрактов сценариев (`validate-scenarios`) и запуск `scripts/audit_quality.py`, который в изолированном каталоге проверяет сквозные инварианты (включая негативный тест на подмену `report.md` и выявление несовпадения SHA-256), гигиену репозитория и корректность `AI_MODELS.md`, публикуя таблицу диагностики в GitHub Job Summary.

### 2. Project CI ([`.github/workflows/02-project.yml`](.github/workflows/02-project.yml))

Запускается вручную (`workflow_dispatch` с параметрами `suite`, `max_steps`, `publish_release`) и при изменении кода/сценариев в `main`. Выполняет реальный четырёхэтапный пайплайн:

1. **`execute-lab`** — запускает `AgentGuard Harness` на выбранном наборе сценариев, генерирует `summary.json`, трассы `traces/*.json`, чекпоинты `checkpoints/*.json`, артефакты сценариев `artifacts/*`, отчёт `report.md`, интерактивный дашборд `index.html` и SHA-256 `manifest.json` с привязкой к текущему `GITHUB_SHA` и `GITHUB_RUN_ID`.
2. **`verify-bundle`** (`needs: execute-lab`) — скачивает артефакт `agentguard-lab-bundle` и независимо валидирует все SHA-256 контрольные суммы, совпадение `GITHUB_SHA`/`GITHUB_RUN_ID`, отсутствие дубликатов side-effect и наличие данных всех сценариев в `index.html` и `report.md`; публикует полный `report.md` в **GitHub Job Summary**.
3. **`deploy-pages`** (`needs: verify-bundle`) — публикует собранный HTML-дашборд и сырые JSON/MD файлы на **GitHub Pages**.
4. **`publish-release`** (`needs: verify-bundle`) — обновляет долговечный публичный **GitHub Release (`ci-latest`)** с прикреплёнными `report.md`, `summary.json`, `manifest.json` и полным архивом `agentguard-lab-bundle.zip`.

---

## Новый самостоятельный вклад

Проект создан полностью с нуля в рамках данного итогового задания (не является форком/копией предыдущих работ или шаблонного `project_demo.py`). Все модули `src/agentguard/`, 6 рабочих пространств, 6 YAML-сценариев, 18 тестов, аудитор `scripts/audit_quality.py` и оба GitHub Actions workflow написаны самостоятельно.
