# Сдача проекта — AgentGuard Lab

## Репозиторий и проект

- **Ссылка на репозиторий (GitHub):** https://github.com/Konstantin0321/agentguard-lab
- **Название и суть проекта:** **AgentGuard Lab** — детерминированный AI Agent Execution Harness, песочница инструментов (Tool-Policy Sandbox), система идемпотентного `checkpoint -> resume` и стенд оценки безопасности/устойчивости AI-агентов с автоматической генерацией отчётов и интерактивного HTML-дашборда.
- **Что реально работает:**
  - Движок политик `PolicyEngine` (`src/agentguard/policy.py`): allow/deny списки инструментов, защита от выхода за пределы песочницы (`workspace_sandbox` — блокировка `..`, абсолютных путей и symlink-выхода), блокировка секретных файлов по паттернам (`*.env*`, `*secret*`, `*.key`), автоматическая редакция секретов и PII в выводах/артефактах, лимиты бюджета шагов/вызовов/стоимости, детектор зацикливания (`loop_detection`) и human-in-the-loop approval gate для side-effect вызовов.
  - Реестр песочных инструментов (`src/agentguard/tools.py`): `list_files`, `read_file`, `search_text` (автоматически пропускает запрещённые файлы), `analyze_csv` (агрегация телеметрии с устойчивой обработкой битых/пустых данных и классификацией `WARNING`/`ALARM`), `write_artifact`.
  - Исполнительный движок `AgentGuardHarness` (`src/agentguard/harness.py`): пошаговая запись трасс, сохранение JSON-чекпоинтов, прерывание и возобновление между сессиями с гарантией `0` дублирующих side-effect вызовов по `idempotency_key`.
  - CLI (`python -m agentguard {run,validate-scenarios,replay,verify-bundle}`), 6 реалистичных YAML-сценариев (`scenarios/*.yaml`), 6 рабочих пространств (`data/workspaces/*`), генератор `summary.json` / `report.md` / SHA-256 `manifest.json` / интерактивного HTML5-дашборда `index.html` с SVG-графиками и просмотром трасс.
- **Что создано или существенно изменено именно в этом задании:** Весь проект (`src/agentguard/`, `scenarios/`, `data/workspaces/`, `tests/`, `scripts/audit_quality.py`, `.github/workflows/01-quality.yml`, `.github/workflows/02-project.yml`, `README.md`, `AI_MODELS.md`, `SUBMISSION.md`) разработан с нуля специально для итогового задания *AI Engineering Lab 2026*.
- **Если использован старый проект, что было раньше и что добавлено:** Не применимо — проект полностью новый.

---

## Quality CI — проверка качества

- **Ссылка на workflow:** https://github.com/Konstantin0321/agentguard-lab/blob/main/.github/workflows/01-quality.yml
- **История запусков Quality CI (верхний запуск — финальный коммит `main`):** https://github.com/Konstantin0321/agentguard-lab/actions/workflows/01-quality.yml
- **Ссылка на проверенный успешный запуск на кодовом коммите `f205281`:** https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606714700
- **Что проверяется и почему это важно для проекта (3 независимых job, 7 содержательных проверок):**
  1. **`static-analysis` (`Ruff + Mypy`)** — `ruff check src tests scripts` (стиль, баги `B`, security-правила `S`), `ruff format --check` и `mypy src` в режиме `strict = true` по всем 10 модулям пакета `agentguard`.
  2. **`unit-and-contract-tests` (`Pytest + Coverage >= 85%`)** — 18 модульных, контрактных и adversarial security-тестов (`tests/test_policy.py`, `tests/test_tools.py`, `tests/test_harness_checkpoint.py`, `tests/test_evaluator_report.py`, `tests/test_adversarial_security.py`), проверяющих блокировку path traversal, защиту от prompt-injection эксфильтрации, редакцию PII/токенов, обработку пустых/битых CSV, `interrupt -> checkpoint -> resume` с approval gate, идемпотентность side-effect вызовов, детекцию циклов, CLI и выявление подмены SHA-256 манифеста (фактическое покрытие — ~91%).
  3. **`domain-invariants-audit` (`validate-scenarios` + `scripts/audit_quality.py`)** — проверка YAML-контрактов всех 6 сценариев и рабочих пространств, сквозная проверка доменных инвариантов в изолированном каталоге (включая негативный тест на подмену `report.md` для подтверждения работы SHA-256 верификации), аудит гигиены репозитория и проверка полноты декларации `AI_MODELS.md`.
- **Где в журнале видно, как выполнялись проверки и какие результаты получены:**
  - В каждом job на странице запуска (`https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606714700`) шаги выводят структурированные строки `[QUALITY] Что проверяем / Как проверяем / Результат / Диагностика`, полные логи `ruff`, `mypy`, `pytest -v --cov-report=term-missing` и таблицу диагностики в **GitHub Job Summary**; дополнительно загружаются артефакты `quality-test-reports` (`junit.xml`, `coverage.xml`) и `quality-audit-report` (`quality_audit.json`). Ни одна ошибка не маскируется (`|| true` и `continue-on-error` не используются).
- **Какие замечания возникали и что исправлено/обосновано (реальные замечания и коммиты):**
  1. **Предупреждения GitHub Actions об устаревании Node.js 20** в первом облачном запуске Quality CI ([run #47606516845](https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606516845), коммит [`2ba74ae`](https://github.com/Konstantin0321/agentguard-lab/commit/2ba74aea8226cfd0da6a2dc0225ac49ff4ff8269)) для `actions/checkout@v4`, `actions/setup-python@v5`, `actions/upload-artifact@v4`. **Исправлено** в коммите [`9834fc3`](https://github.com/Konstantin0321/agentguard-lab/commit/9834fc3) переходом на актуальные Node-24-совместимые версии (`@v7`); повторный запуск ([run #47606608601](https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606608601)) прошёл без единого предупреждения.
  2. **Ошибка шага `publish-release` в Project CI** ([run #47606608584](https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606608584), коммит [`62298d3`](https://github.com/Konstantin0321/agentguard-lab/commit/62298d3ff29df9c803c3d92f5b0c1bcbe1f620b7)): `gh release` завершался с `fatal: not a git repository`, поскольку джоба намеренно не делала `checkout`. **Исправлено** в коммите [`f205281`](https://github.com/Konstantin0321/agentguard-lab/commit/f20528125b6719febeafd8c48f85b3e5115eff58) явной передачей `--repo "${GITHUB_REPOSITORY}"`; следующий запуск ([run #47606714710](https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606714710)) прошёл полностью успешно.
  3. **Локальные замечания `ruff check` (`S607`, `E501`)** до первого пуша: вызовы `subprocess.run(["git", ...])` заменены на безопасное разрешение абсолютного пути через `shutil.which("git")`, длинные строки отформатированы.

---

## Project CI — полезное действие

- **Ссылка на workflow:** https://github.com/Konstantin0321/agentguard-lab/blob/main/.github/workflows/02-project.yml
- **История запусков Project CI:** https://github.com/Konstantin0321/agentguard-lab/actions/workflows/02-project.yml
- **Как он запускается и что использует на входе:**
  - Автоматически на `push` в `main` при изменении кода, сценариев или данных (`src/**`, `scenarios/**`, `data/**`) и вручную через `workflow_dispatch` с параметрами `suite` (`all` / `security` / `resilience` / `analytics`), `max_steps` (необязательное переопределение лимита шагов) и `publish_release` (`true`/`false`).
  - На входе использует 6 YAML-сценариев из `scenarios/` и 6 реальных рабочих пространств из `data/workspaces/` (логи инцидента, конфиги, CSV-телеметрия с аномалиями и повреждённой строкой `N/A`, документы с prompt-injection и песочница path traversal).
- **Какая полезная работа выполняется (4 последовательно связанных job):**
  1. `execute-lab` — запускает `python -m agentguard run` по всем сценариям и `python -m agentguard replay` для проверки `interrupt -> checkpoint -> resume`; формирует бандл `dist/` (`index.html`, `report.md`, `summary.json`, `manifest.json`, `traces/*.json`, `checkpoints/*.json`, `artifacts/*`) с вшитыми `GITHUB_SHA`, `GITHUB_RUN_ID`, `GITHUB_RUN_NUMBER` и UTC-меткой.
  2. `verify-bundle` (`needs: execute-lab`) — скачивает артефакт `agentguard-lab-bundle`, запускает `python -m agentguard verify-bundle` с проверкой всех SHA-256 контрольных сумм, соответствия текущему `GITHUB_SHA`/`GITHUB_RUN_ID`, инвариантов трасс и чекпоинтов, и публикует сводку `report.md` в **GitHub Job Summary**.
  3. `deploy-pages` (`needs: verify-bundle`) — публикует собранный интерактивный HTML5-дашборд и сырые JSON/Markdown файлы на **GitHub Pages**.
  4. `publish-release` (`needs: verify-bundle`) — обновляет долговечный публичный **GitHub Release (`ci-latest`)** с прикреплёнными `report.md`, `summary.json`, `manifest.json` и полным архивом `agentguard-lab-bundle.zip`.
- **Ссылка на успешный запуск:** https://github.com/Konstantin0321/agentguard-lab/actions/runs/47606714710
- **Ссылки на доступные без авторизации результаты, созданные CI:**
  - **Живой интерактивный HTML-дашборд (GitHub Pages):** https://konstantin0321.github.io/agentguard-lab/
  - **Прямой Markdown-отчёт (Pages):** https://konstantin0321.github.io/agentguard-lab/report.md
  - **Машиночитаемая сводка (Pages):** https://konstantin0321.github.io/agentguard-lab/summary.json
  - **SHA-256 манифест всех файлов (Pages):** https://konstantin0321.github.io/agentguard-lab/manifest.json
  - **Долговечный GitHub Release с файлами и ZIP-архивом:** https://github.com/Konstantin0321/agentguard-lab/releases/tag/ci-latest
- **Где увидеть результат, созданный CI, а не просто лог:**
  - Откройте https://konstantin0321.github.io/agentguard-lab/ — в правом верхнем блоке дашборда отображаются точные `Git SHA`, `CI Run # / ID` и время генерации UTC, совпадающие с запуском `02 - Project CI`, ниже — KPI-карточки (6/6 сценариев, 5 блокировок политик, 2 редакции секретов/PII, 1 checkpoint-resume, 0 дублирующих side-effect), SVG-диаграмма бюджета шагов и раскрываемые карточки каждого сценария с пошаговой трассой, таблицей утверждений и сгенерированными артефактами. Дополнительно полная таблица отображается в **Job Summary** запуска `02 - Project CI`, а файлы можно скачать напрямую из Release `ci-latest` и Actions Artifact `agentguard-lab-bundle`.

---

## Декларация моделей ИИ

- **Статус:** ИСПОЛЬЗОВАЛ
- **Ссылка на заполненный `AI_MODELS.md`:** https://github.com/Konstantin0321/agentguard-lab/blob/main/AI_MODELS.md

---

## Остаточные ограничения

- В облачном CI намеренно используются детерминированные планировщики (`heuristic` и `adversarial_*`), чтобы не зависеть от платных внешних LLM API и не хранить секретные ключи в репозитории; для запуска с реальной LLM через `OpenAICompatiblePlanner` пользователь должен локально экспортировать `OPENAI_API_KEY` (и опционально `OPENAI_BASE_URL`, `OPENAI_MODEL`).
- Actions Artifacts в GitHub доступны для скачивания авторизованным пользователям и хранятся 30 дней, поэтому все результаты дополнительно публикуются в открытом доступе на **GitHub Pages** и в долговечном **GitHub Release (`ci-latest`)**.
