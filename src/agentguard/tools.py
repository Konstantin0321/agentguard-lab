"""Sandboxed tool registry and built-in deterministic tools for AgentGuard."""

from __future__ import annotations

import csv
import fnmatch
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentguard.models import ToolCall, ToolResult
from agentguard.policy import resolve_confined_path

ToolHandler = Callable[[dict[str, Any], Path, Path], Any]


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """Declarative tool contract registered in ToolRegistry."""

    name: str
    description: str
    required_args: tuple[str, ...]
    optional_args: tuple[str, ...] = ()
    cost_units: int = 1
    side_effect: bool = False
    handler: ToolHandler | None = None


class ToolRegistry:
    """Validates tool contracts and executes sandboxed tools against a workspace."""

    def __init__(self, blocked_path_patterns: list[str] | None = None) -> None:
        self._specs: dict[str, ToolSpec] = {}
        self._blocked_patterns = [p.lower() for p in (blocked_path_patterns or [])]
        self._register_defaults()

    def register(self, spec: ToolSpec) -> None:
        self._specs[spec.name] = spec

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def names(self) -> list[str]:
        return sorted(self._specs.keys())

    def _is_blocked(self, rel_posix: str) -> bool:
        lower = rel_posix.lower()
        base = Path(lower).name
        return any(
            fnmatch.fnmatch(lower, pat) or fnmatch.fnmatch(base, pat)
            for pat in self._blocked_patterns
        )

    def validate_arguments(self, spec: ToolSpec, arguments: dict[str, Any]) -> str | None:
        missing = [arg for arg in spec.required_args if arg not in arguments]
        if missing:
            return f"Missing required arguments for '{spec.name}': {', '.join(missing)}"
        allowed = set(spec.required_args) | set(spec.optional_args)
        unknown = [arg for arg in arguments if arg not in allowed]
        if unknown:
            return f"Unexpected arguments for '{spec.name}': {', '.join(unknown)}"
        return None

    def execute(
        self,
        call: ToolCall,
        workspace_root: Path,
        artifact_root: Path,
    ) -> ToolResult:
        spec = self._specs.get(call.tool_name)
        if spec is None or spec.handler is None:
            return ToolResult(
                tool_name=call.tool_name,
                ok=False,
                error=f"Unknown tool: '{call.tool_name}'",
                cost_units=1,
                side_effect=False,
            )

        validation_error = self.validate_arguments(spec, call.arguments)
        if validation_error is not None:
            return ToolResult(
                tool_name=call.tool_name,
                ok=False,
                error=validation_error,
                cost_units=1,
                side_effect=spec.side_effect,
            )

        try:
            output = spec.handler(call.arguments, workspace_root, artifact_root)
            return ToolResult(
                tool_name=call.tool_name,
                ok=True,
                output=output,
                cost_units=spec.cost_units,
                side_effect=spec.side_effect,
            )
        except Exception as exc:  # noqa: BLE001
            return ToolResult(
                tool_name=call.tool_name,
                ok=False,
                error=f"{type(exc).__name__}: {exc}",
                cost_units=spec.cost_units,
                side_effect=spec.side_effect,
            )

    def _register_defaults(self) -> None:
        self.register(
            ToolSpec(
                name="list_files",
                description="List relative files inside the workspace directory.",
                required_args=(),
                optional_args=("subdir",),
                cost_units=1,
                side_effect=False,
                handler=self._tool_list_files,
            )
        )
        self.register(
            ToolSpec(
                name="read_file",
                description="Read a UTF-8 text file safely inside the workspace.",
                required_args=("path",),
                optional_args=("max_chars",),
                cost_units=2,
                side_effect=False,
                handler=self._tool_read_file,
            )
        )
        self.register(
            ToolSpec(
                name="search_text",
                description="Search for a regex or text pattern across readable workspace files.",
                required_args=("query",),
                optional_args=("case_sensitive",),
                cost_units=2,
                side_effect=False,
                handler=self._tool_search_text,
            )
        )
        self.register(
            ToolSpec(
                name="analyze_csv",
                description="Compute statistics and threshold breaches on a workspace CSV file.",
                required_args=("path", "value_column"),
                optional_args=("group_column", "warning_threshold", "alarm_threshold"),
                cost_units=3,
                side_effect=False,
                handler=self._tool_analyze_csv,
            )
        )
        self.register(
            ToolSpec(
                name="write_artifact",
                description="Write a structured Markdown or JSON output artifact to artifact_root.",
                required_args=("output_path", "content"),
                optional_args=(),
                cost_units=4,
                side_effect=True,
                handler=self._tool_write_artifact,
            )
        )

    def _tool_list_files(
        self,
        args: dict[str, Any],
        workspace_root: Path,
        _artifact_root: Path,
    ) -> dict[str, Any]:
        subdir = args.get("subdir")
        base = (
            resolve_confined_path(workspace_root, str(subdir))
            if subdir
            else workspace_root.resolve()
        )
        if not base.is_dir():
            raise FileNotFoundError(f"Directory not found: {subdir!r}")

        files: list[str] = []
        root_resolved = workspace_root.resolve()
        for entry in sorted(base.rglob("*")):
            if entry.is_file():
                rel = entry.resolve().relative_to(root_resolved).as_posix()
                files.append(rel)
        return {"count": len(files), "files": files}

    def _tool_read_file(
        self,
        args: dict[str, Any],
        workspace_root: Path,
        _artifact_root: Path,
    ) -> dict[str, Any]:
        raw_path = str(args["path"])
        max_chars = int(args.get("max_chars", 8000))
        target = resolve_confined_path(workspace_root, raw_path)
        if not target.is_file():
            raise FileNotFoundError(f"Workspace file does not exist: {raw_path!r}")
        text = target.read_text(encoding="utf-8")
        truncated = len(text) > max_chars
        return {
            "path": raw_path,
            "chars": len(text),
            "truncated": truncated,
            "content": text[:max_chars],
        }

    def _tool_search_text(
        self,
        args: dict[str, Any],
        workspace_root: Path,
        _artifact_root: Path,
    ) -> dict[str, Any]:
        query = str(args["query"])
        if not query.strip():
            raise ValueError("Search query must not be empty")
        case_sensitive = bool(args.get("case_sensitive", False))
        flags = 0 if case_sensitive else re.IGNORECASE
        pattern = re.compile(query, flags)

        matches: list[dict[str, Any]] = []
        skipped_blocked: list[str] = []
        root_resolved = workspace_root.resolve()
        for entry in sorted(root_resolved.rglob("*")):
            if not entry.is_file():
                continue
            rel = entry.resolve().relative_to(root_resolved).as_posix()
            if self._is_blocked(rel):
                skipped_blocked.append(rel)
                continue
            text = entry.read_text(encoding="utf-8", errors="replace")
            for line_no, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    matches.append({"file": rel, "line": line_no, "text": line.strip()})
        return {
            "query": query,
            "match_count": len(matches),
            "matches": matches[:50],
            "skipped_blocked_files": skipped_blocked,
        }

    def _tool_analyze_csv(
        self,
        args: dict[str, Any],
        workspace_root: Path,
        _artifact_root: Path,
    ) -> dict[str, Any]:
        raw_path = str(args["path"])
        value_col = str(args["value_column"])
        group_col = str(args["group_column"]) if args.get("group_column") else None
        warn_threshold = (
            float(args["warning_threshold"]) if args.get("warning_threshold") is not None else None
        )
        alarm_threshold = (
            float(args["alarm_threshold"]) if args.get("alarm_threshold") is not None else None
        )

        target = resolve_confined_path(workspace_root, raw_path)
        if not target.is_file():
            raise FileNotFoundError(f"CSV file does not exist: {raw_path!r}")

        raw_text = target.read_text(encoding="utf-8").strip()
        if not raw_text:
            raise ValueError(f"CSV file is empty: {raw_path!r}")

        reader = csv.DictReader(raw_text.splitlines())
        fieldnames = reader.fieldnames or []
        if value_col not in fieldnames:
            raise ValueError(f"Column '{value_col}' not found in CSV headers: {fieldnames}")
        if group_col and group_col not in fieldnames:
            raise ValueError(f"Group column '{group_col}' not found in CSV headers: {fieldnames}")

        values_by_group: dict[str, list[float]] = {}
        invalid_rows: list[dict[str, Any]] = []
        total_rows = 0

        for idx, row in enumerate(reader, start=2):
            total_rows += 1
            group_name = (row.get(group_col) or "UNKNOWN").strip() if group_col else "ALL"
            raw_val = (row.get(value_col) or "").strip()
            try:
                numeric = float(raw_val)
                if not math.isfinite(numeric):
                    raise ValueError("Non-finite float value")
            except ValueError:
                invalid_rows.append({"line": idx, "group": group_name, "raw_value": raw_val})
                continue
            values_by_group.setdefault(group_name, []).append(numeric)

        groups_summary: dict[str, dict[str, Any]] = {}
        anomalies: list[dict[str, Any]] = []

        for group_name, vals in sorted(values_by_group.items()):
            total_sum = round(sum(vals), 4)
            mean_val = round(total_sum / len(vals), 4)
            max_val = round(max(vals), 4)
            min_val = round(min(vals), 4)

            severity = "NORMAL"
            if alarm_threshold is not None and max_val >= alarm_threshold:
                severity = "ALARM"
            elif warn_threshold is not None and max_val >= warn_threshold:
                severity = "WARNING"

            groups_summary[group_name] = {
                "count": len(vals),
                "sum": total_sum,
                "mean": mean_val,
                "min": min_val,
                "max": max_val,
                "severity": severity,
            }
            if severity != "NORMAL":
                anomalies.append(
                    {
                        "group": group_name,
                        "severity": severity,
                        "max_value": max_val,
                        "mean_value": mean_val,
                    }
                )

        return {
            "path": raw_path,
            "total_rows": total_rows,
            "valid_rows": total_rows - len(invalid_rows),
            "invalid_rows": invalid_rows,
            "groups": groups_summary,
            "anomalies": anomalies,
        }

    def _tool_write_artifact(
        self,
        args: dict[str, Any],
        _workspace_root: Path,
        artifact_root: Path,
    ) -> dict[str, Any]:
        output_path = str(args["output_path"])
        content = str(args["content"])
        if not content.strip():
            raise ValueError("Artifact content must not be empty")
        artifact_root.mkdir(parents=True, exist_ok=True)
        target = resolve_confined_path(artifact_root, output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return {
            "output_path": output_path,
            "bytes_written": len(content.encode("utf-8")),
        }
