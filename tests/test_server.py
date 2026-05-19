"""Tests for the MCP server's tool dispatch logic."""

from __future__ import annotations

from unittest.mock import MagicMock, call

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
        "get_report_custom_field_values",
        "create_report",
        "query_reports",
        "list_scopes",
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


def test_get_report_custom_field_values_dispatch_returns_normalized_values(
    fake_client: MagicMock,
) -> None:
    fake_client.request.return_value = {
        "data": {
            "id": "42",
            "relationships": {
                "custom_field_values": {
                    "data": [
                        {
                            "id": "1337",
                            "type": "custom-field-value",
                            "attributes": {
                                "value": "Infrastructure",
                                "created_at": "2016-02-02T04:05:06.000Z",
                                "updated_at": "2016-02-02T04:05:06.000Z",
                            },
                            "relationships": {
                                "custom_field_attribute": {
                                    "data": {
                                        "id": "287",
                                        "type": "custom-field-attribute",
                                        "attributes": {
                                            "field_type": "List",
                                            "label": "Product Squad",
                                            "internal": False,
                                            "required": False,
                                            "error_message": None,
                                            "helper_text": "Choose the owning squad.",
                                            "configuration": "Infrastructure, Frontend, Backend",
                                            "checkbox_text": None,
                                            "regex": None,
                                            "created_at": "2013-01-01T00:00:00.000Z",
                                            "updated_at": "2013-01-01T00:00:00.000Z",
                                            "archived_at": None,
                                        },
                                    }
                                }
                            },
                        }
                    ]
                }
            },
        }
    }

    result = _dispatch("get_report_custom_field_values", {"report_id": 42})

    fake_client.request.assert_called_once_with("GET", "/reports/42")
    assert result == {
        "report_id": 42,
        "custom_fields": [
            {
                "value_id": "1337",
                "value": "Infrastructure",
                "value_created_at": "2016-02-02T04:05:06.000Z",
                "value_updated_at": "2016-02-02T04:05:06.000Z",
                "attribute_id": "287",
                "attribute_label": "Product Squad",
                "field_type": "List",
                "internal": False,
                "required": False,
                "helper_text": "Choose the owning squad.",
                "configuration": "Infrastructure, Frontend, Backend",
                "checkbox_text": None,
                "regex": None,
                "error_message": None,
                "attribute_created_at": "2013-01-01T00:00:00.000Z",
                "attribute_updated_at": "2013-01-01T00:00:00.000Z",
                "attribute_archived_at": None,
            }
        ],
        "values_by_attribute_id": {"287": "Infrastructure"},
        "values_by_label": {"Product Squad": "Infrastructure"},
    }


def test_get_report_custom_field_values_handles_missing_values(fake_client: MagicMock) -> None:
    fake_client.request.return_value = {"data": {"id": "42", "relationships": {}}}

    result = _dispatch("get_report_custom_field_values", {"report_id": 42})

    fake_client.request.assert_called_once_with("GET", "/reports/42")
    assert result == {
        "report_id": 42,
        "custom_fields": [],
        "values_by_attribute_id": {},
        "values_by_label": {},
    }


def test_create_report_attaches_team_handle(fake_client: MagicMock) -> None:
    _dispatch(
        "create_report",
        {
            "title": "RCE in admin panel",
            "vulnerability_information": "details...",
            "impact": "RCE on an internal system",
            "severity_rating": "high",
            "weakness_id": 89,
            "structured_scope_id": 287,
            "source": "nessus",
        },
    )
    method, path, body = fake_client.request.call_args.args
    assert method == "POST"
    assert path == "/reports"
    attrs = body["data"]["attributes"]
    assert attrs["title"] == "RCE in admin panel"
    assert attrs["team_handle"] == "acme"
    assert attrs["impact"] == "RCE on an internal system"
    assert attrs["source"] == "nessus"
    assert attrs["severity_rating"] == "high"
    assert attrs["weakness_id"] == 89
    assert attrs["structured_scope_id"] == 287


def test_create_report_requires_program_handle(monkeypatch) -> None:
    client = MagicMock()
    client.program_handle = ""
    client.request.return_value = {"ok": True}
    monkeypatch.setattr(server_module, "_client", client)

    result = _dispatch(
        "create_report",
        {
            "title": "Imported finding",
            "vulnerability_information": "details...",
            "impact": "tracked impact",
        },
    )

    assert result == {
        "error": {
            "status": 400,
            "detail": "HACKERONE_PROGRAM_HANDLE must be set to create reports.",
        }
    }
    client.request.assert_not_called()


def test_query_reports_dispatch_injects_program_and_filters(fake_client: MagicMock) -> None:
    _dispatch(
        "query_reports",
        {
            "inbox_ids": [13, 79],
            "reporters": ["alice"],
            "assignees": ["team-security"],
            "states": ["triaged", "resolved"],
            "report_ids": [7, 9],
            "severities": ["high"],
            "created_after": "2026-01-01T00:00:00Z",
            "closed_before": "2026-03-01T00:00:00Z",
            "sort_by": "created_at",
            "sort_order": "desc",
            "page_number": 2,
            "page_size": 50,
        },
    )
    fake_client.request.assert_called_once_with(
        "GET",
        "/reports",
        params={
            "filter[program][]": ["acme"],
            "filter[inbox_ids][]": [13, 79],
            "filter[reporter][]": ["alice"],
            "filter[assignee][]": ["team-security"],
            "filter[state][]": ["triaged", "resolved"],
            "filter[id][]": [7, 9],
            "filter[severity][]": ["high"],
            "filter[created_at__gt]": "2026-01-01T00:00:00Z",
            "filter[closed_at__lt]": "2026-03-01T00:00:00Z",
            "sort": "-reports.created_at",
            "page[number]": 2,
            "page[size]": 50,
        },
    )


async def test_query_reports_schema_does_not_expose_program() -> None:
    tools = await list_tools()
    query_tool = next(tool for tool in tools if tool.name == "query_reports")
    assert "program" not in query_tool.inputSchema["properties"]
    assert "programs" not in query_tool.inputSchema["properties"]
    assert query_tool.inputSchema["additionalProperties"] is False


def test_query_reports_requires_program_handle(monkeypatch) -> None:
    client = MagicMock()
    client.program_handle = ""
    client.request.return_value = {"ok": True}
    monkeypatch.setattr(server_module, "_client", client)

    result = _dispatch("query_reports", {})

    assert result == {
        "error": {
            "status": 400,
            "detail": "HACKERONE_PROGRAM_HANDLE must be set to query reports.",
        }
    }
    client.request.assert_not_called()


def test_query_reports_rejects_invalid_page_size(fake_client: MagicMock) -> None:
    result = _dispatch("query_reports", {"page_size": 101})
    assert result == {"error": {"status": 400, "detail": "page_size must be between 1 and 100."}}
    fake_client.request.assert_not_called()


def test_list_scopes_dispatch_resolves_program_id_and_filters(fake_client: MagicMock) -> None:
    scopes_response = {"data": [{"id": "57", "type": "structured-scope"}], "links": {}}
    fake_client.request.side_effect = [
        {
            "data": [
                {"id": "11", "attributes": {"handle": "other-program"}},
                {"id": "12", "attributes": {"handle": "acme"}},
            ],
            "links": {},
        },
        scopes_response,
    ]

    result = _dispatch(
        "list_scopes",
        {
            "scope_id_gt": 20,
            "created_after": "2026-01-01T00:00:00Z",
            "updated_after": "2026-02-01T00:00:00Z",
            "page_number": 2,
            "page_size": 50,
        },
    )

    assert fake_client.request.call_args_list == [
        call("GET", "/me/programs", params={"page[number]": 1, "page[size]": 100}),
        call(
            "GET",
            "/programs/12/structured_scopes",
            params={
                "filter[id__gt]": 20,
                "filter[created_at__gt]": "2026-01-01T00:00:00Z",
                "filter[updated_at__gt]": "2026-02-01T00:00:00Z",
                "page[number]": 2,
                "page[size]": 50,
            },
        ),
    ]
    assert result == scopes_response


async def test_list_scopes_schema_does_not_expose_program() -> None:
    tools = await list_tools()
    scopes_tool = next(tool for tool in tools if tool.name == "list_scopes")
    assert "program" not in scopes_tool.inputSchema["properties"]
    assert "programs" not in scopes_tool.inputSchema["properties"]
    assert "program_handle" not in scopes_tool.inputSchema["properties"]
    assert scopes_tool.inputSchema["additionalProperties"] is False


def test_list_scopes_requires_program_handle(monkeypatch) -> None:
    client = MagicMock()
    client.program_handle = ""
    client.request.return_value = {"ok": True}
    monkeypatch.setattr(server_module, "_client", client)

    result = _dispatch("list_scopes", {})

    assert result == {
        "error": {
            "status": 400,
            "detail": "HACKERONE_PROGRAM_HANDLE must be set to list scopes.",
        }
    }
    client.request.assert_not_called()


def test_list_scopes_returns_not_found_if_handle_is_missing(fake_client: MagicMock) -> None:
    fake_client.request.return_value = {
        "data": [{"id": "11", "attributes": {"handle": "other-program"}}],
        "links": {},
    }

    result = _dispatch("list_scopes", {})

    assert result == {
        "error": {
            "status": 404,
            "detail": "HACKERONE_PROGRAM_HANDLE 'acme' was not found in /me/programs.",
        }
    }
    fake_client.request.assert_called_once_with(
        "GET",
        "/me/programs",
        params={"page[number]": 1, "page[size]": 100},
    )


def test_list_scopes_rejects_invalid_page_size(fake_client: MagicMock) -> None:
    result = _dispatch("list_scopes", {"page_size": 101})
    assert result == {"error": {"status": 400, "detail": "page_size must be between 1 and 100."}}
    fake_client.request.assert_not_called()


def test_change_state_with_message(fake_client: MagicMock) -> None:
    _dispatch(
        "change_state",
        {
            "report_id": 7,
            "state": "duplicate",
            "message": "duplicate of #2",
            "original_report_id": 2,
            "attachment_ids": [12, 13],
        },
    )
    method, path, body = fake_client.request.call_args.args
    assert method == "POST"
    assert path == "/reports/7/state_changes"
    assert body["data"]["attributes"] == {
        "state": "duplicate",
        "message": "duplicate of #2",
        "original_report_id": 2,
        "attachment_ids": [12, 13],
    }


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
    assert method == "PUT"
    assert path == "/reports/5/cves"
    assert body["data"]["type"] == "report-cves"
    assert body["data"]["attributes"]["cve_ids"] == ["CVE-2024-1234"]


def test_escalate_with_integration(fake_client: MagicMock) -> None:
    _dispatch("escalate_report", {"report_id": 3, "integration_id": "42"})
    method, path, body = fake_client.request.call_args.args
    assert method == "POST"
    assert path == "/reports/3/escalate"
    assert body["data"]["attributes"]["integration_id"] == "42"


def test_remove_escalation(fake_client: MagicMock) -> None:
    _dispatch("remove_escalation", {"report_id": 3})
    fake_client.request.assert_called_once_with("DELETE", "/reports/3/escalate")


def test_update_custom_fields_posts_each_value(fake_client: MagicMock) -> None:
    result = _dispatch(
        "update_custom_field_values",
        {"report_id": 11, "custom_fields": {"123": "prod", "456": "team-a"}},
    )
    assert fake_client.request.call_count == 2
    first_call = fake_client.request.call_args_list[0].args
    second_call = fake_client.request.call_args_list[1].args
    assert first_call == (
        "POST",
        "/reports/11/custom_field_values",
        {"data": {"attributes": {"custom_field_attribute_id": 123, "value": "prod"}}},
    )
    assert second_call == (
        "POST",
        "/reports/11/custom_field_values",
        {"data": {"attributes": {"custom_field_attribute_id": 456, "value": "team-a"}}},
    )
    assert result == {"results": [{"ok": True}, {"ok": True}]}


def test_unknown_tool_returns_error(fake_client: MagicMock) -> None:
    result = _dispatch("does_not_exist", {})
    assert result == {"error": "Unknown tool: does_not_exist"}
    fake_client.request.assert_not_called()
