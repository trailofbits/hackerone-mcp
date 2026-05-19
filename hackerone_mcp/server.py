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


def _get_client() -> HackerOneClient:
    global _client
    if _client is None:
        _client = HackerOneClient()
    return _client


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
            name="create_report",
            description="Submit a new vulnerability report to the program.",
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
                        "description": "Impact description (optional).",
                    },
                },
                "required": ["title", "vulnerability_information"],
            },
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
                        "enum": [
                            "new",
                            "triaged",
                            "needs-more-info",
                            "resolved",
                            "not-applicable",
                            "informative",
                            "duplicate",
                            "spam",
                        ],
                        "description": "Target state.",
                    },
                    "message": {
                        "type": "string",
                        "description": "Message to include with the state change (optional).",
                    },
                    "duplicate_of_id": {
                        "type": "integer",
                        "description": "Original report ID if marking as duplicate (optional).",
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
                    "integration_name": {
                        "type": "string",
                        "description": "Name of the integration to escalate to (e.g. 'jira', 'servicenow').",
                    },
                },
                "required": ["report_id"],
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
        case "create_report":
            attrs: dict[str, Any] = {
                "title": arguments["title"],
                "vulnerability_information": arguments["vulnerability_information"],
                "source": "api",
                "team_handle": client.program_handle,
            }
            for key in ("severity_rating", "weakness_id", "impact"):
                if key in arguments:
                    attrs[key] = arguments[key]
            return client.request(
                "POST",
                "/reports",
                {"data": {"type": "report", "attributes": attrs}},
            )
        case "change_state":
            attrs = {"state": arguments["state"]}
            for key in ("message", "duplicate_of_id"):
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
            return client.request(
                "POST",
                f"/reports/{arguments['report_id']}/issue_tracker_reference_id",
                {
                    "data": {
                        "type": "issue-tracker-reference-id",
                        "attributes": {"reference": arguments["reference"]},
                    }
                },
            )
        case "update_cves":
            return client.request(
                "PATCH",
                f"/reports/{arguments['report_id']}",
                {
                    "data": {
                        "type": "report",
                        "attributes": {"cve_ids": arguments["cve_ids"]},
                    }
                },
            )
        case "escalate_report":
            body: dict[str, Any] = {"data": {"type": "escalation", "attributes": {}}}
            if "integration_name" in arguments:
                body["data"]["attributes"]["integration_name"] = arguments["integration_name"]
            return client.request("POST", f"/reports/{arguments['report_id']}/escalations", body)
        case "remove_escalation":
            return client.request("DELETE", f"/reports/{arguments['report_id']}/escalations")
        case "update_custom_field_values":
            custom_field_values = [
                {"attribute_id": k, "value": v} for k, v in arguments["custom_fields"].items()
            ]
            return client.request(
                "PATCH",
                f"/reports/{arguments['report_id']}",
                {
                    "data": {
                        "type": "report",
                        "attributes": {"custom_field_values": custom_field_values},
                    }
                },
            )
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
