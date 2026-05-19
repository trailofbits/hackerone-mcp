"""Tests for the live query_reports harness helpers."""

from __future__ import annotations

import argparse

import pytest
from mcp.types import CallToolResult, TextContent, Tool

from hackerone_mcp.live_query_reports_harness import (
    build_query_reports_arguments,
    collect_required_env,
    parse_call_tool_payload,
    summarize_response,
    validate_query_reports_tool,
)


def test_collect_required_env_returns_expected_values() -> None:
    values = collect_required_env(
        {
            "HACKERONE_API_USERNAME": "user",
            "HACKERONE_API_TOKEN": "token",
            "HACKERONE_PROGRAM_HANDLE": "acme",
        }
    )
    assert values == {
        "HACKERONE_API_USERNAME": "user",
        "HACKERONE_API_TOKEN": "token",
        "HACKERONE_PROGRAM_HANDLE": "acme",
    }


def test_collect_required_env_rejects_missing_values() -> None:
    with pytest.raises(ValueError, match="HACKERONE_API_TOKEN"):
        collect_required_env(
            {
                "HACKERONE_API_USERNAME": "user",
                "HACKERONE_API_TOKEN": "",
                "HACKERONE_PROGRAM_HANDLE": "acme",
            }
        )


def test_build_query_reports_arguments_omits_empty_values() -> None:
    args = argparse.Namespace(
        page_size=10,
        page_number=2,
        sort_by="created_at",
        sort_order="desc",
        inbox_ids=[13],
        reporters=["alice"],
        assignees=None,
        states=["triaged"],
        report_ids=[],
        severities=["high"],
        created_after="2026-01-01T00:00:00Z",
        created_before=None,
        submitted_after=None,
        submitted_before=None,
        triaged_after=None,
        triaged_before=None,
        closed_after=None,
        closed_before=None,
        last_activity_after=None,
        last_activity_before="2026-02-01T00:00:00Z",
    )

    result = build_query_reports_arguments(args)

    assert result == {
        "page_size": 10,
        "page_number": 2,
        "sort_by": "created_at",
        "sort_order": "desc",
        "inbox_ids": [13],
        "reporters": ["alice"],
        "states": ["triaged"],
        "severities": ["high"],
        "created_after": "2026-01-01T00:00:00Z",
        "last_activity_before": "2026-02-01T00:00:00Z",
    }


def test_validate_query_reports_tool_rejects_program_fields() -> None:
    tool = Tool(
        name="query_reports",
        description="test",
        inputSchema={"type": "object", "properties": {"programs": {"type": "array"}}},
    )

    with pytest.raises(ValueError, match="program"):
        validate_query_reports_tool(tool)


def test_parse_call_tool_payload_loads_json_text() -> None:
    result = CallToolResult(content=[TextContent(type="text", text='{"data": []}')], isError=False)

    assert parse_call_tool_payload(result) == {"data": []}


def test_summarize_response_includes_report_details() -> None:
    payload = {
        "data": [
            {
                "id": "42",
                "attributes": {
                    "title": "SQL injection",
                    "state": "triaged",
                    "created_at": "2026-05-01T00:00:00Z",
                },
                "relationships": {
                    "severity": {
                        "data": {
                            "attributes": {
                                "rating": "high",
                            }
                        }
                    }
                },
            }
        ],
        "links": {"self": "https://example.test/reports?page[number]=1"},
    }

    summary = summarize_response(payload, summary_limit=5)

    assert "Returned 1 reports." in summary
    assert "Pagination links: self" in summary
    assert "#42 [triaged] SQL injection" in summary
    assert "severity=high" in summary
