"""Tests for the MCP server's tool dispatch logic."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

import hackerone_mcp.server as server_module
from hackerone_mcp.server import _dispatch, list_tools


@pytest.fixture
def fake_client(monkeypatch) -> MagicMock:
    client = MagicMock()
    client.program_handle = "acme"
    client.request.return_value = {"ok": True}
    monkeypatch.setattr(server_module, "_client", client)
    return client


async def test_list_tools_returns_all_tools() -> None:
    tools = await list_tools()
    names = {t.name for t in tools}
    expected = {
        "get_report",
        "create_report",
        "change_state",
        "create_comment",
        "update_title",
        "update_reference",
        "update_cves",
        "escalate_report",
        "remove_escalation",
        "update_custom_field_values",
    }
    assert names == expected
    for tool in tools:
        assert tool.inputSchema["type"] == "object"


def test_get_report_dispatch(fake_client: MagicMock) -> None:
    _dispatch("get_report", {"report_id": 42})
    fake_client.request.assert_called_once_with("GET", "/reports/42")


def test_create_report_attaches_team_handle(fake_client: MagicMock) -> None:
    _dispatch(
        "create_report",
        {
            "title": "RCE in admin panel",
            "vulnerability_information": "details...",
            "severity_rating": "high",
            "weakness_id": 89,
        },
    )
    method, path, body = fake_client.request.call_args.args
    assert method == "POST"
    assert path == "/reports"
    attrs = body["data"]["attributes"]
    assert attrs["title"] == "RCE in admin panel"
    assert attrs["team_handle"] == "acme"
    assert attrs["source"] == "api"
    assert attrs["severity_rating"] == "high"
    assert attrs["weakness_id"] == 89
    assert "impact" not in attrs  # optional field omitted


def test_change_state_with_message(fake_client: MagicMock) -> None:
    _dispatch(
        "change_state",
        {"report_id": 7, "state": "resolved", "message": "fixed in v2"},
    )
    method, path, body = fake_client.request.call_args.args
    assert method == "POST"
    assert path == "/reports/7/state_changes"
    assert body["data"]["attributes"] == {"state": "resolved", "message": "fixed in v2"}


def test_create_comment_internal_flag(fake_client: MagicMock) -> None:
    _dispatch(
        "create_comment",
        {"report_id": 1, "message": "looking into it", "internal": True},
    )
    body = fake_client.request.call_args.args[2]
    assert body["data"]["attributes"]["internal"] is True


def test_create_comment_external_omits_flag(fake_client: MagicMock) -> None:
    _dispatch("create_comment", {"report_id": 1, "message": "thanks for the report"})
    body = fake_client.request.call_args.args[2]
    assert "internal" not in body["data"]["attributes"]


def test_update_cves(fake_client: MagicMock) -> None:
    _dispatch("update_cves", {"report_id": 5, "cve_ids": ["CVE-2024-1234"]})
    method, path, body = fake_client.request.call_args.args
    assert method == "PATCH"
    assert path == "/reports/5"
    assert body["data"]["attributes"]["cve_ids"] == ["CVE-2024-1234"]


def test_escalate_with_integration(fake_client: MagicMock) -> None:
    _dispatch("escalate_report", {"report_id": 3, "integration_name": "jira"})
    body = fake_client.request.call_args.args[2]
    assert body["data"]["attributes"]["integration_name"] == "jira"


def test_remove_escalation(fake_client: MagicMock) -> None:
    _dispatch("remove_escalation", {"report_id": 3})
    fake_client.request.assert_called_once_with("DELETE", "/reports/3/escalations")


def test_update_custom_fields_serializes_to_list(fake_client: MagicMock) -> None:
    _dispatch(
        "update_custom_field_values",
        {"report_id": 11, "custom_fields": {"env": "prod", "owner": "team-a"}},
    )
    body = fake_client.request.call_args.args[2]
    values: list[dict[str, Any]] = body["data"]["attributes"]["custom_field_values"]
    assert {"attribute_id": "env", "value": "prod"} in values
    assert {"attribute_id": "owner", "value": "team-a"} in values
    assert len(values) == 2


def test_unknown_tool_returns_error(fake_client: MagicMock) -> None:
    result = _dispatch("does_not_exist", {})
    assert result == {"error": "Unknown tool: does_not_exist"}
    fake_client.request.assert_not_called()
