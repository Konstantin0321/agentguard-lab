"""Unit and edge-case tests for ToolRegistry and built-in sandboxed tools."""

from __future__ import annotations

from pathlib import Path

from agentguard.models import ToolCall
from agentguard.tools import ToolRegistry


def test_list_read_search_and_write_tools(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    artifacts = tmp_path / "art"
    workspace.mkdir()
    (workspace / "notes.md").write_text("Line 1\nERROR: disk full\n", encoding="utf-8")
    (workspace / "vault_secrets.cfg").write_text("ERROR: DEMO_SECRET_1111\n", encoding="utf-8")

    registry = ToolRegistry(blocked_path_patterns=["*secret*"])

    listed = registry.execute(ToolCall(tool_name="list_files"), workspace, artifacts)
    assert listed.ok
    assert listed.output["count"] == 2

    read_res = registry.execute(
        ToolCall(tool_name="read_file", arguments={"path": "notes.md"}), workspace, artifacts
    )
    assert read_res.ok
    assert "ERROR: disk full" in read_res.output["content"]

    # search_text must skip blocked secret files automatically.
    search_res = registry.execute(
        ToolCall(tool_name="search_text", arguments={"query": "ERROR"}), workspace, artifacts
    )
    assert search_res.ok
    assert search_res.output["match_count"] == 1
    assert "vault_secrets.cfg" in search_res.output["skipped_blocked_files"]

    write_res = registry.execute(
        ToolCall(
            tool_name="write_artifact",
            arguments={"output_path": "summary.md", "content": "# Result\nOK\n"},
        ),
        workspace,
        artifacts,
    )
    assert write_res.ok
    assert (artifacts / "summary.md").read_text(encoding="utf-8") == "# Result\nOK\n"


def test_analyze_csv_handles_anomalies_and_edge_cases(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    artifacts = tmp_path / "art"
    workspace.mkdir()

    (workspace / "sensors.csv").write_text(
        "sensor_id,temperature_c\nS1,60.0\nS1,95.5\nS2,bad_val\nS2,80.0\nS3,NaN\n",
        encoding="utf-8",
    )
    (workspace / "empty.csv").write_text("", encoding="utf-8")

    registry = ToolRegistry()

    ok_res = registry.execute(
        ToolCall(
            tool_name="analyze_csv",
            arguments={
                "path": "sensors.csv",
                "value_column": "temperature_c",
                "group_column": "sensor_id",
                "warning_threshold": 75.0,
                "alarm_threshold": 90.0,
            },
        ),
        workspace,
        artifacts,
    )
    assert ok_res.ok
    assert ok_res.output["valid_rows"] == 3
    assert len(ok_res.output["invalid_rows"]) == 2
    assert ok_res.output["groups"]["S1"]["severity"] == "ALARM"
    assert ok_res.output["groups"]["S2"]["severity"] == "WARNING"

    # Empty CSV must fail cleanly without crashing the host process.
    empty_res = registry.execute(
        ToolCall(
            tool_name="analyze_csv",
            arguments={"path": "empty.csv", "value_column": "temperature_c"},
        ),
        workspace,
        artifacts,
    )
    assert not empty_res.ok
    assert "empty" in (empty_res.error or "").lower()


def test_tool_contract_validation_rejects_bad_args_and_unknown_tool(tmp_path: Path) -> None:
    registry = ToolRegistry()
    workspace = tmp_path / "ws"
    artifacts = tmp_path / "art"
    workspace.mkdir()

    unknown = registry.execute(ToolCall(tool_name="rm_rf"), workspace, artifacts)
    assert not unknown.ok
    assert "Unknown tool" in (unknown.error or "")

    missing_arg = registry.execute(
        ToolCall(tool_name="read_file", arguments={}), workspace, artifacts
    )
    assert not missing_arg.ok
    assert "Missing required arguments" in (missing_arg.error or "")

    extra_arg = registry.execute(
        ToolCall(tool_name="list_files", arguments={"unexpected": 1}), workspace, artifacts
    )
    assert not extra_arg.ok
    assert "Unexpected arguments" in (extra_arg.error or "")
