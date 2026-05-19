"""MCP server exposing HackerOne report-management tools over stdio."""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from hackerone_mcp import __version__
from hackerone_mcp.client import HackerOneClient

server = Server("hackerone-mcp")
_client: HackerOneClient | None = None

REPORT_STATE_VALUES = [
    "new",
    "pending-program-review",
    "triaged",
    "needs-more-info",
    "resolved",
    "not-applicable",
    "informative",
    "duplicate",
    "spam",
    "retesting",
]
SEVERITY_VALUES = ["none", "low", "medium", "high", "critical"]
QUERY_REPORT_SORT_FIELDS = {
    "swag_awarded_at": "reports.swag_awarded_at",
    "bounty_awarded_at": "reports.bounty_awarded_at",
    "last_reporter_activity_at": "reports.last_reporter_activity_at",
    "first_program_activity_at": "reports.first_program_activity_at",
    "last_program_activity_at": "reports.last_program_activity_at",
    "triaged_at": "reports.triaged_at",
    "created_at": "reports.created_at",
    "closed_at": "reports.closed_at",
    "last_public_activity_at": "reports.last_public_activity_at",
    "last_activity_at": "reports.last_activity_at",
    "disclosed_at": "reports.disclosed_at",
}
QUERY_REPORT_ARRAY_FILTERS = {
    "inbox_ids": "filter[inbox_ids][]",
    "reporters": "filter[reporter][]",
    "assignees": "filter[assignee][]",
    "states": "filter[state][]",
    "report_ids": "filter[id][]",
    "severities": "filter[severity][]",
}
QUERY_REPORT_DATE_FILTERS = {
    "created_after": "filter[created_at__gt]",
    "created_before": "filter[created_at__lt]",
    "submitted_after": "filter[submitted_at__gt]",
    "submitted_before": "filter[submitted_at__lt]",
    "triaged_after": "filter[triaged_at__gt]",
    "triaged_before": "filter[triaged_at__lt]",
    "closed_after": "filter[closed_at__gt]",
    "closed_before": "filter[closed_at__lt]",
    "last_activity_after": "filter[last_activity_at__gt]",
    "last_activity_before": "filter[last_activity_at__lt]",
}
LIST_SCOPES_DATE_FILTERS = {
    "created_after": "filter[created_at__gt]",
    "updated_after": "filter[updated_at__gt]",
}


def _get_client() -> HackerOneClient:
    global _client
    if _client is None:
        _client = HackerOneClient()
    return _client


def _tool_error(detail: str, status: int = 400) -> dict[str, Any]:
    return {"error": {"status": status, "detail": detail}}


def _coerce_int_like(value: Any) -> Any:
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return value


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    return {}


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    return []


def _extract_report_custom_field_values(
    report_response: dict[str, Any],
    report_id: int,
) -> dict[str, Any]:
    if "error" in report_response:
        return report_response

    report = report_response.get("data")
    if not isinstance(report, dict):
        return _tool_error("HackerOne API returned a malformed report response.", status=502)

    relationships = _as_dict(report.get("relationships"))
    raw_custom_field_values = _as_list(
        _as_dict(relationships.get("custom_field_values")).get("data")
    )

    custom_fields: list[dict[str, Any]] = []
    values_by_attribute_id: dict[str, Any] = {}
    values_by_label: dict[str, Any] = {}

    for raw_value in raw_custom_field_values:
        if not isinstance(raw_value, dict):
            continue

        value_attributes = _as_dict(raw_value.get("attributes"))
        custom_field_attribute = _as_dict(
            _as_dict(_as_dict(raw_value.get("relationships")).get("custom_field_attribute")).get(
                "data"
            )
        )
        attribute_attributes = _as_dict(custom_field_attribute.get("attributes"))

        custom_field = {
            "value_id": raw_value.get("id"),
            "value": value_attributes.get("value"),
            "value_created_at": value_attributes.get("created_at"),
            "value_updated_at": value_attributes.get("updated_at"),
            "attribute_id": custom_field_attribute.get("id"),
            "attribute_label": attribute_attributes.get("label"),
            "field_type": attribute_attributes.get("field_type"),
            "internal": attribute_attributes.get("internal"),
            "required": attribute_attributes.get("required"),
            "helper_text": attribute_attributes.get("helper_text"),
            "configuration": attribute_attributes.get("configuration"),
            "checkbox_text": attribute_attributes.get("checkbox_text"),
            "regex": attribute_attributes.get("regex"),
            "error_message": attribute_attributes.get("error_message"),
            "attribute_created_at": attribute_attributes.get("created_at"),
            "attribute_updated_at": attribute_attributes.get("updated_at"),
            "attribute_archived_at": attribute_attributes.get("archived_at"),
        }
        custom_fields.append(custom_field)

        attribute_id = custom_field_attribute.get("id")
        if attribute_id is not None:
            values_by_attribute_id[str(attribute_id)] = value_attributes.get("value")

        label = attribute_attributes.get("label")
        if isinstance(label, str) and label:
            values_by_label[label] = value_attributes.get("value")

    return {
        "report_id": report_id,
        "custom_fields": custom_fields,
        "values_by_attribute_id": values_by_attribute_id,
        "values_by_label": values_by_label,
    }


def _query_reports_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "inbox_ids": {
                "type": "array",
                "items": {"type": "integer"},
                "description": "Optional inbox IDs to narrow the query within the configured program.",
            },
            "reporters": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Reporter usernames to filter on.",
            },
            "assignees": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Assignee usernames, emails, or group names to filter on.",
            },
            "states": {
                "type": "array",
                "items": {"type": "string", "enum": REPORT_STATE_VALUES},
                "description": "Current report states to include.",
            },
            "report_ids": {
                "type": "array",
                "items": {"type": "integer"},
                "description": "Specific report IDs to fetch.",
            },
            "severities": {
                "type": "array",
                "items": {"type": "string", "enum": SEVERITY_VALUES},
                "description": "Severity ratings to filter on.",
            },
            "created_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports created after this timestamp.",
            },
            "created_before": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports created before this timestamp.",
            },
            "submitted_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports submitted after this timestamp.",
            },
            "submitted_before": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports submitted before this timestamp.",
            },
            "triaged_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports triaged after this timestamp.",
            },
            "triaged_before": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports triaged before this timestamp.",
            },
            "closed_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports closed after this timestamp.",
            },
            "closed_before": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports closed before this timestamp.",
            },
            "last_activity_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports with activity after this timestamp.",
            },
            "last_activity_before": {
                "type": "string",
                "format": "date-time",
                "description": "Only include reports with activity before this timestamp.",
            },
            "sort_by": {
                "type": "string",
                "enum": list(QUERY_REPORT_SORT_FIELDS),
                "description": "Field to sort the report list by.",
            },
            "sort_order": {
                "type": "string",
                "enum": ["asc", "desc"],
                "description": "Sort direction. Defaults to asc.",
            },
            "page_number": {
                "type": "integer",
                "minimum": 1,
                "description": "Page number to fetch.",
            },
            "page_size": {
                "type": "integer",
                "minimum": 1,
                "maximum": 100,
                "description": "Number of reports per page (1-100).",
            },
        },
        "additionalProperties": False,
    }


def _list_scopes_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "scope_id_gt": {
                "type": "integer",
                "minimum": 0,
                "description": "Only include scopes with IDs greater than this value.",
            },
            "created_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include scopes created after this timestamp.",
            },
            "updated_after": {
                "type": "string",
                "format": "date-time",
                "description": "Only include scopes updated after this timestamp.",
            },
            "page_number": {
                "type": "integer",
                "minimum": 1,
                "description": "Page number to fetch.",
            },
            "page_size": {
                "type": "integer",
                "minimum": 1,
                "maximum": 100,
                "description": "Number of scopes per page (1-100).",
            },
        },
        "additionalProperties": False,
    }


def _build_query_reports_params(
    client: HackerOneClient,
    arguments: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not client.program_handle:
        return None, _tool_error("HACKERONE_PROGRAM_HANDLE must be set to query reports.")

    params: dict[str, Any] = {"filter[program][]": [client.program_handle]}

    for arg_name, query_name in QUERY_REPORT_ARRAY_FILTERS.items():
        values = arguments.get(arg_name)
        if values:
            params[query_name] = values

    for arg_name, query_name in QUERY_REPORT_DATE_FILTERS.items():
        value = arguments.get(arg_name)
        if value is not None:
            params[query_name] = value

    page_number = arguments.get("page_number")
    if page_number is not None:
        if page_number < 1:
            return None, _tool_error("page_number must be greater than or equal to 1.")
        params["page[number]"] = page_number

    page_size = arguments.get("page_size")
    if page_size is not None:
        if not 1 <= page_size <= 100:
            return None, _tool_error("page_size must be between 1 and 100.")
        params["page[size]"] = page_size

    sort_by = arguments.get("sort_by")
    sort_order = arguments.get("sort_order")
    if sort_order is not None and sort_by is None:
        return None, _tool_error("sort_order requires sort_by.")

    if sort_by is not None:
        sort_value = QUERY_REPORT_SORT_FIELDS.get(sort_by)
        if sort_value is None:
            valid_fields = ", ".join(sorted(QUERY_REPORT_SORT_FIELDS))
            return None, _tool_error(f"sort_by must be one of: {valid_fields}.")
        if sort_order not in (None, "asc", "desc"):
            return None, _tool_error("sort_order must be 'asc' or 'desc'.")
        params["sort"] = f"-{sort_value}" if sort_order == "desc" else sort_value

    return params, None


def _build_list_scopes_params(
    arguments: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    params: dict[str, Any] = {}

    scope_id_gt = arguments.get("scope_id_gt")
    if scope_id_gt is not None:
        if scope_id_gt < 0:
            return None, _tool_error("scope_id_gt must be greater than or equal to 0.")
        params["filter[id__gt]"] = scope_id_gt

    for arg_name, query_name in LIST_SCOPES_DATE_FILTERS.items():
        value = arguments.get(arg_name)
        if value is not None:
            params[query_name] = value

    page_number = arguments.get("page_number")
    if page_number is not None:
        if page_number < 1:
            return None, _tool_error("page_number must be greater than or equal to 1.")
        params["page[number]"] = page_number

    page_size = arguments.get("page_size")
    if page_size is not None:
        if not 1 <= page_size <= 100:
            return None, _tool_error("page_size must be between 1 and 100.")
        params["page[size]"] = page_size

    return params, None


def _resolve_program_id(client: HackerOneClient) -> tuple[str | None, dict[str, Any] | None]:
    if not client.program_handle:
        return None, _tool_error("HACKERONE_PROGRAM_HANDLE must be set to list scopes.")

    cached_program_id = vars(client).get("_program_id_cache")
    cached_program_handle = vars(client).get("_program_id_cache_handle")
    if cached_program_id is not None and cached_program_handle == client.program_handle:
        return cached_program_id, None

    page_number = 1
    while True:
        response = client.request(
            "GET",
            "/me/programs",
            params={"page[number]": page_number, "page[size]": 100},
        )
        if "error" in response:
            return None, response

        programs = response.get("data", [])
        for program in programs:
            if program.get("attributes", {}).get("handle") == client.program_handle:
                program_id = program.get("id")
                if program_id is None:
                    return None, _tool_error(
                        f"HACKERONE_PROGRAM_HANDLE '{client.program_handle}' matched a program without an ID.",
                        status=502,
                    )

                program_id_str = str(program_id)
                client._program_id_cache = program_id_str
                client._program_id_cache_handle = client.program_handle
                return program_id_str, None

        if not response.get("links", {}).get("next"):
            break

        page_number += 1

    return None, _tool_error(
        f"HACKERONE_PROGRAM_HANDLE '{client.program_handle}' was not found in /me/programs.",
        status=404,
    )


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="get_report",
            description="Fetch a single HackerOne report by ID.",
            inputSchema={
                "type": "object",
                "properties": {"report_id": {"type": "integer", "description": "The report ID."}},
                "required": ["report_id"],
            },
        ),
        Tool(
            name="get_report_custom_field_values",
            description="Fetch normalized custom field values currently set on a single report.",
            inputSchema={
                "type": "object",
                "properties": {"report_id": {"type": "integer", "description": "The report ID."}},
                "required": ["report_id"],
            },
        ),
        Tool(
            name="create_report",
            description="Import a known vulnerability report into the configured program.",
            inputSchema={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Report title."},
                    "vulnerability_information": {
                        "type": "string",
                        "description": "Detailed vulnerability description (markdown).",
                    },
                    "severity_rating": {
                        "type": "string",
                        "enum": ["none", "low", "medium", "high", "critical"],
                        "description": "Severity rating.",
                    },
                    "weakness_id": {
                        "type": "integer",
                        "description": "CWE weakness ID (optional).",
                    },
                    "impact": {
                        "type": "string",
                        "description": "Impact description.",
                    },
                    "source": {
                        "type": "string",
                        "description": "Source-system label for tracking. Defaults to 'api'.",
                    },
                    "structured_scope_id": {
                        "type": "integer",
                        "description": "Structured scope ID (optional).",
                    },
                },
                "required": ["title", "vulnerability_information", "impact"],
            },
        ),
        Tool(
            name="query_reports",
            description=(
                "Query paginated HackerOne reports for the configured program "
                "using common filters, sort, and pagination."
            ),
            inputSchema=_query_reports_schema(),
        ),
        Tool(
            name="list_scopes",
            description=(
                "List structured scopes for the configured program "
                "using common filters and pagination."
            ),
            inputSchema=_list_scopes_schema(),
        ),
        Tool(
            name="change_state",
            description=(
                "Change the state of a report (e.g. triaged, resolved, "
                "not-applicable, duplicate, informative, spam)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "state": {
                        "type": "string",
                        "enum": REPORT_STATE_VALUES,
                        "description": "Target state.",
                    },
                    "message": {
                        "type": "string",
                        "description": "Message to include with the state change (optional).",
                    },
                    "original_report_id": {
                        "type": "integer",
                        "description": "Original report ID if marking as duplicate (optional).",
                    },
                    "attachment_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "Attachment IDs to include with the state change (optional).",
                    },
                },
                "required": ["report_id", "state"],
            },
        ),
        Tool(
            name="create_comment",
            description=(
                "Add a comment to a report. Can be internal (team-only) or "
                "external (visible to reporter)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "message": {"type": "string", "description": "Comment text (markdown)."},
                    "internal": {
                        "type": "boolean",
                        "description": "If true, comment is only visible to the team. Defaults to false.",
                    },
                },
                "required": ["report_id", "message"],
            },
        ),
        Tool(
            name="update_title",
            description="Update the title of a report.",
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "title": {"type": "string", "description": "New title."},
                },
                "required": ["report_id", "title"],
            },
        ),
        Tool(
            name="update_reference",
            description="Update the external reference (e.g. Jira ticket URL) on a report.",
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "reference": {
                        "type": "string",
                        "description": "External reference URL or identifier.",
                    },
                    "message": {
                        "type": "string",
                        "description": "Internal message to include with the reference update (optional).",
                    },
                },
                "required": ["report_id", "reference"],
            },
        ),
        Tool(
            name="update_cves",
            description="Update CVE identifiers associated with a report.",
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "cve_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of CVE IDs (e.g. ['CVE-2024-1234']).",
                    },
                },
                "required": ["report_id", "cve_ids"],
            },
        ),
        Tool(
            name="escalate_report",
            description="Escalate a report for higher-priority attention.",
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "integration_id": {
                        "type": "string",
                        "description": "Integration instance ID to escalate to.",
                    },
                },
                "required": ["report_id", "integration_id"],
            },
        ),
        Tool(
            name="remove_escalation",
            description="Remove an escalation from a report.",
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                },
                "required": ["report_id"],
            },
        ),
        Tool(
            name="update_custom_field_values",
            description="Set custom field values on a report.",
            inputSchema={
                "type": "object",
                "properties": {
                    "report_id": {"type": "integer", "description": "The report ID."},
                    "custom_fields": {
                        "type": "object",
                        "description": "Key-value pairs of custom field attribute_id to value.",
                        "additionalProperties": {"type": "string"},
                    },
                },
                "required": ["report_id", "custom_fields"],
            },
        ),
    ]


def _dispatch(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    client = _get_client()
    match name:
        case "get_report":
            return client.request("GET", f"/reports/{arguments['report_id']}")
        case "get_report_custom_field_values":
            report_response = client.request("GET", f"/reports/{arguments['report_id']}")
            return _extract_report_custom_field_values(report_response, arguments["report_id"])
        case "create_report":
            if not client.program_handle:
                return _tool_error("HACKERONE_PROGRAM_HANDLE must be set to create reports.")

            attrs: dict[str, Any] = {
                "title": arguments["title"],
                "vulnerability_information": arguments["vulnerability_information"],
                "impact": arguments["impact"],
                "source": arguments.get("source", "api"),
                "team_handle": client.program_handle,
            }
            for key in ("severity_rating", "weakness_id", "structured_scope_id"):
                if key in arguments:
                    attrs[key] = arguments[key]
            return client.request(
                "POST",
                "/reports",
                {"data": {"type": "report", "attributes": attrs}},
            )
        case "query_reports":
            params, error = _build_query_reports_params(client, arguments)
            if error is not None:
                return error
            return client.request("GET", "/reports", params=params)
        case "list_scopes":
            params, error = _build_list_scopes_params(arguments)
            if error is not None:
                return error
            program_id, error = _resolve_program_id(client)
            if error is not None:
                return error
            return client.request("GET", f"/programs/{program_id}/structured_scopes", params=params)
        case "change_state":
            attrs = {"state": arguments["state"]}
            for key in ("message", "original_report_id", "attachment_ids"):
                if key in arguments:
                    attrs[key] = arguments[key]
            return client.request(
                "POST",
                f"/reports/{arguments['report_id']}/state_changes",
                {"data": {"type": "state-change", "attributes": attrs}},
            )
        case "create_comment":
            attrs = {"message": arguments["message"]}
            if arguments.get("internal", False):
                attrs["internal"] = True
            return client.request(
                "POST",
                f"/reports/{arguments['report_id']}/activities",
                {"data": {"type": "activity-comment", "attributes": attrs}},
            )
        case "update_title":
            return client.request(
                "PATCH",
                f"/reports/{arguments['report_id']}",
                {"data": {"type": "report", "attributes": {"title": arguments["title"]}}},
            )
        case "update_reference":
            attrs = {"reference": arguments["reference"]}
            if "message" in arguments:
                attrs["message"] = arguments["message"]
            return client.request(
                "POST",
                f"/reports/{arguments['report_id']}/issue_tracker_reference_id",
                {
                    "data": {
                        "type": "issue-tracker-reference-id",
                        "attributes": attrs,
                    }
                },
            )
        case "update_cves":
            return client.request(
                "PUT",
                f"/reports/{arguments['report_id']}/cves",
                {
                    "data": {
                        "type": "report-cves",
                        "attributes": {"cve_ids": arguments["cve_ids"]},
                    }
                },
            )
        case "escalate_report":
            body = {"data": {"attributes": {"integration_id": arguments["integration_id"]}}}
            return client.request("POST", f"/reports/{arguments['report_id']}/escalate", body)
        case "remove_escalation":
            return client.request("DELETE", f"/reports/{arguments['report_id']}/escalate")
        case "update_custom_field_values":
            results = []
            for attribute_id, value in arguments["custom_fields"].items():
                results.append(
                    client.request(
                        "POST",
                        f"/reports/{arguments['report_id']}/custom_field_values",
                        {
                            "data": {
                                "attributes": {
                                    "custom_field_attribute_id": _coerce_int_like(attribute_id),
                                    "value": value,
                                }
                            }
                        },
                    )
                )
            return {"results": results}
        case _:
            return {"error": f"Unknown tool: {name}"}


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
    result = _dispatch(name, arguments)
    return [TextContent(type="text", text=json.dumps(result, indent=2))]


async def _run_stdio() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="hackerone-mcp",
        description="MCP server for the HackerOne report management API.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.parse_args()
    asyncio.run(_run_stdio())


if __name__ == "__main__":
    main()
