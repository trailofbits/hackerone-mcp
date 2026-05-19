"""Live harness for exercising query_reports through the MCP server."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

import anyio
import mcp.types as types
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from hackerone_mcp.server import QUERY_REPORT_SORT_FIELDS, REPORT_STATE_VALUES, SEVERITY_VALUES

REQUIRED_ENV_VARS = (
    "HACKERONE_API_USERNAME",
    "HACKERONE_API_TOKEN",
    "HACKERONE_PROGRAM_HANDLE",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hackerone-mcp-query-reports-harness",
        description=(
            "Start the local hackerone-mcp server and exercise the query_reports "
            "tool against a live HackerOne program."
        ),
    )
    parser.add_argument(
        "--page-size",
        type=int,
        default=5,
        help="Number of reports to request. Defaults to 5.",
    )
    parser.add_argument(
        "--page-number",
        type=int,
        default=1,
        help="Page number to request. Defaults to 1.",
    )
    parser.add_argument(
        "--sort-by",
        choices=sorted(QUERY_REPORT_SORT_FIELDS),
        default="created_at",
        help="Sort field to use. Defaults to created_at.",
    )
    sort_group = parser.add_mutually_exclusive_group()
    sort_group.add_argument(
        "--asc",
        dest="sort_order",
        action="store_const",
        const="asc",
        help="Sort in ascending order.",
    )
    sort_group.add_argument(
        "--desc",
        dest="sort_order",
        action="store_const",
        const="desc",
        help="Sort in descending order.",
    )
    parser.set_defaults(sort_order="desc")
    parser.add_argument(
        "--state",
        dest="states",
        action="append",
        choices=REPORT_STATE_VALUES,
        help="Filter by report state. May be supplied more than once.",
    )
    parser.add_argument(
        "--severity",
        dest="severities",
        action="append",
        choices=SEVERITY_VALUES,
        help="Filter by severity. May be supplied more than once.",
    )
    parser.add_argument(
        "--report-id",
        dest="report_ids",
        action="append",
        type=int,
        help="Filter by report ID. May be supplied more than once.",
    )
    parser.add_argument(
        "--reporter",
        dest="reporters",
        action="append",
        help="Filter by reporter username. May be supplied more than once.",
    )
    parser.add_argument(
        "--assignee",
        dest="assignees",
        action="append",
        help="Filter by assignee username, email, or group name. May be supplied more than once.",
    )
    parser.add_argument(
        "--inbox-id",
        dest="inbox_ids",
        action="append",
        type=int,
        help="Filter by inbox ID. May be supplied more than once.",
    )
    parser.add_argument(
        "--created-after", help="Only include reports created after this RFC3339 timestamp."
    )
    parser.add_argument(
        "--created-before", help="Only include reports created before this RFC3339 timestamp."
    )
    parser.add_argument(
        "--submitted-after", help="Only include reports submitted after this RFC3339 timestamp."
    )
    parser.add_argument(
        "--submitted-before", help="Only include reports submitted before this RFC3339 timestamp."
    )
    parser.add_argument(
        "--triaged-after", help="Only include reports triaged after this RFC3339 timestamp."
    )
    parser.add_argument(
        "--triaged-before", help="Only include reports triaged before this RFC3339 timestamp."
    )
    parser.add_argument(
        "--closed-after", help="Only include reports closed after this RFC3339 timestamp."
    )
    parser.add_argument(
        "--closed-before", help="Only include reports closed before this RFC3339 timestamp."
    )
    parser.add_argument(
        "--last-activity-after",
        help="Only include reports with activity after this RFC3339 timestamp.",
    )
    parser.add_argument(
        "--last-activity-before",
        help="Only include reports with activity before this RFC3339 timestamp.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=30.0,
        help="Timeout for the MCP tool call. Defaults to 30 seconds.",
    )
    parser.add_argument(
        "--min-results",
        type=int,
        default=0,
        help="Fail if fewer than this many reports are returned. Defaults to 0.",
    )
    parser.add_argument(
        "--summary-limit",
        type=int,
        default=5,
        help="Maximum number of reports to show in the summary output. Defaults to 5.",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Print the raw JSON payload instead of a summary.",
    )
    return parser


def collect_required_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    source = env if env is not None else os.environ
    values: dict[str, str] = {}
    missing: list[str] = []

    for key in REQUIRED_ENV_VARS:
        value = source.get(key, "").strip()
        if value:
            values[key] = value
        else:
            missing.append(key)

    if missing:
        missing_list = ", ".join(missing)
        raise ValueError(f"Missing required HackerOne environment variables: {missing_list}")

    return values


def build_query_reports_arguments(args: argparse.Namespace) -> dict[str, Any]:
    arguments: dict[str, Any] = {
        "page_size": args.page_size,
        "page_number": args.page_number,
        "sort_by": args.sort_by,
        "sort_order": args.sort_order,
    }

    optional_fields = (
        "inbox_ids",
        "reporters",
        "assignees",
        "states",
        "report_ids",
        "severities",
        "created_after",
        "created_before",
        "submitted_after",
        "submitted_before",
        "triaged_after",
        "triaged_before",
        "closed_after",
        "closed_before",
        "last_activity_after",
        "last_activity_before",
    )
    for field in optional_fields:
        value = getattr(args, field)
        if value not in (None, [], ""):
            arguments[field] = value

    return arguments


def validate_query_reports_tool(tool: types.Tool) -> None:
    properties = tool.inputSchema.get("properties", {})
    forbidden = {"program", "programs"} & set(properties)
    if forbidden:
        forbidden_list = ", ".join(sorted(forbidden))
        raise ValueError(
            f"query_reports unexpectedly exposes caller-controlled program fields: {forbidden_list}"
        )


def parse_call_tool_payload(result: types.CallToolResult) -> dict[str, Any]:
    if result.isError:
        raise ValueError("MCP call_tool returned an error response.")

    for item in result.content:
        if isinstance(item, types.TextContent):
            return json.loads(item.text)

    raise ValueError("query_reports returned no text payload.")


def summarize_response(payload: dict[str, Any], summary_limit: int) -> str:
    if "error" in payload:
        return f"query_reports returned an error payload:\n{json.dumps(payload, indent=2)}"

    reports = payload.get("data", [])
    links = payload.get("links", {})
    lines = [f"Returned {len(reports)} reports."]

    if links:
        available_links = ", ".join(sorted(k for k, v in links.items() if v))
        if available_links:
            lines.append(f"Pagination links: {available_links}")

    for report in reports[:summary_limit]:
        report_id = report.get("id", "<unknown>")
        attributes = report.get("attributes", {})
        title = attributes.get("title", "<untitled>")
        state = attributes.get("state", "<unknown>")
        created_at = attributes.get("created_at", "<unknown>")
        severity = _extract_severity(report)
        severity_label = f", severity={severity}" if severity else ""
        lines.append(f"- #{report_id} [{state}] {title} (created_at={created_at}{severity_label})")

    return "\n".join(lines)


def _extract_severity(report: dict[str, Any]) -> str | None:
    relationships = report.get("relationships", {})
    severity = relationships.get("severity", {}).get("data")
    if not isinstance(severity, dict):
        return None
    return severity.get("attributes", {}).get("rating")


async def _run_harness(args: argparse.Namespace) -> int:
    env = collect_required_env()
    server = StdioServerParameters(
        command=sys.executable,
        args=["-m", "hackerone_mcp.server"],
        env=env,
    )

    async with stdio_client(server) as (read_stream, write_stream):
        session = ClientSession(read_stream, write_stream)
        async with session:
            await session.initialize()
            tools = await session.list_tools()
            query_tool = next((tool for tool in tools.tools if tool.name == "query_reports"), None)
            if query_tool is None:
                print("query_reports is not advertised by the MCP server.", file=sys.stderr)
                return 1

            validate_query_reports_tool(query_tool)
            query_args = build_query_reports_arguments(args)
            result = await session.call_tool(
                "query_reports",
                query_args,
                read_timeout_seconds=timedelta(seconds=args.timeout_seconds),
            )

    payload = parse_call_tool_payload(result)
    if "error" in payload:
        print(json.dumps(payload, indent=2), file=sys.stderr)
        return 1

    reports = payload.get("data", [])
    if len(reports) < args.min_results:
        print(
            f"query_reports returned {len(reports)} reports, expected at least {args.min_results}.",
            file=sys.stderr,
        )
        print(json.dumps(payload, indent=2), file=sys.stderr)
        return 1

    if args.raw:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Program: {env['HACKERONE_PROGRAM_HANDLE']}")
        print(f"Arguments: {json.dumps(query_args, indent=2)}")
        print(summarize_response(payload, args.summary_limit))

    return 0


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        raise SystemExit(anyio.run(_run_harness, args))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
