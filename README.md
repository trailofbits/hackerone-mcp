# HackerOne MCP Server

A [Model Context Protocol](https://modelcontextprotocol.io) server that exposes
[HackerOne](https://docs.hackerone.com/en/articles/8404400-hackerone-api)'s
report-management API as MCP tools. Drop it into Codex, Claude Code, or any
other MCP-compatible client to triage, comment on, and update HackerOne reports
from inside your agent.

## Tools

| Tool | What it does |
|---|---|
| `get_report` | Fetch a single report by ID |
| `get_report_custom_field_values` | Read the custom field values currently set on a single report |
| `create_report` | Import a known vulnerability into the configured program |
| `query_reports` | Query paginated reports for the configured program with common filters, sort, and paging |
| `list_scopes` | List structured scopes for the configured program with filters and paging |
| `change_state` | Move a report between states (triaged, resolved, duplicate, …) |
| `create_comment` | Add an internal or external comment |
| `update_title` | Rename a report |
| `update_reference` | Set the issue-tracker reference (e.g. Jira URL) |
| `update_cves` | Attach CVE IDs |
| `escalate_report` / `remove_escalation` | Manage escalations |
| `update_custom_field_values` | Set custom field values |

`query_reports` and `list_scopes` always scope results to
`HACKERONE_PROGRAM_HANDLE`; callers cannot override the program through tool
arguments. `query_reports` supports inbox IDs, reporter, assignee, state,
report ID, severity, created / submitted / triaged / closed / last-activity
time windows, sorting, and pagination. `list_scopes` supports pagination plus
created / updated / ID filters for structured scopes.
`get_report_custom_field_values` returns a normalized view of the custom fields
that are currently set on a report, keyed both by attribute ID and by label.

## Prerequisites

1. **HackerOne customer API credentials** — created from your HackerOne
   organization or program settings.
   - You need an API username (the identifier shown next to the token, not your
     login name) and the token itself.
   - The token must be authorized for the program you want to operate on.
2. **A program handle** — the team handle in the program URL
   (`hackerone.com/<handle>`). This is used for `create_report` and to scope
   all `query_reports` and `list_scopes` results. For testing, create a free
   sandbox program at
   [hackerone.com/teams/new/sandbox](https://hackerone.com/teams/new/sandbox).
3. **[uv](https://docs.astral.sh/uv/getting-started/installation/)** installed
   locally (`brew install uv` on macOS).

## Install

The server runs straight from the repo via `uvx`; nothing to clone or build.

### Codex CLI

```bash
codex mcp add hackerone \
  --env HACKERONE_API_USERNAME=your-api-username \
  --env HACKERONE_API_TOKEN=your-api-token \
  --env HACKERONE_PROGRAM_HANDLE=your-program-handle \
  -- uvx --from git+ssh://git@github.com/trailofbits/hackerone-mcp.git hackerone-mcp
```

### Claude Code

```bash
claude mcp add --transport stdio --scope user hackerone \
  --env HACKERONE_API_USERNAME=your-api-username \
  --env HACKERONE_API_TOKEN=your-api-token \
  --env HACKERONE_PROGRAM_HANDLE=your-program-handle \
  -- uvx --from git+ssh://git@github.com/trailofbits/hackerone-mcp.git hackerone-mcp
```

### Notes on the install command

- This repo has **Internal** visibility, so `uvx` needs authenticated access to
  GitHub. The commands above use `git+ssh://` and assume you have an SSH key
  registered with your GitHub account. To use HTTPS instead, replace the URL
  with `git+https://<your-pat>@github.com/trailofbits/hackerone-mcp.git`.
- If `uvx` isn't on your client's `PATH` (common with GUI clients like Cursor),
  symlink it: `sudo ln -s "$(which uvx)" /usr/local/bin/uvx`.
- To pin a specific version, append `@<tag>` to the URL, e.g.
  `git+ssh://git@github.com/trailofbits/hackerone-mcp.git@v0.1.0`.

## Verifying the install

After registering the server, ask your agent something like:

> Get HackerOne report 12345 and summarize it.

Or:

> Read the custom fields for HackerOne report 12345.

Or:

> Import this known vulnerability into my configured HackerOne program with source `scanner`.

Or:

> List the first 10 triaged HackerOne reports in my configured program.

Or:

> List the first 25 structured scopes in my configured HackerOne program.

Or, from a terminal, exercise the entry point directly:

```bash
HACKERONE_API_USERNAME=... \
HACKERONE_API_TOKEN=... \
HACKERONE_PROGRAM_HANDLE=... \
uvx --from git+ssh://git@github.com/trailofbits/hackerone-mcp.git hackerone-mcp --version
```

## Live query_reports harness

To exercise `query_reports` end-to-end against a real HackerOne program, use the
included harness. It starts the local MCP server over stdio, checks that the
`query_reports` tool is registered, verifies that the schema does not expose a
caller-controlled `program` field, then calls the tool with the filters you
specify.

```bash
HACKERONE_API_USERNAME=... \
HACKERONE_API_TOKEN=... \
HACKERONE_PROGRAM_HANDLE=... \
uv run hackerone-mcp-query-reports-harness \
  --state triaged \
  --page-size 10 \
  --min-results 1
```

Add `--raw` to print the full JSON payload. The harness supports the same
curated filters as the MCP tool, including `--report-id`, `--reporter`,
`--assignee`, `--severity`, `--inbox-id`, and the date-window flags such as
`--created-after` and `--last-activity-before`.

## Local development

```bash
git clone git@github.com:trailofbits/hackerone-mcp.git
cd hackerone-mcp
uv sync --dev
uv run pytest
uv run hackerone-mcp --version
```

To run the server against your local checkout from an MCP client, replace the
`uvx --from git+...` argument with `uvx --from /path/to/hackerone-mcp hackerone-mcp`.

## Security

- Credentials are read from environment variables only — they are never logged
  or persisted by the server.
- All API requests go over HTTPS using the OS trust store.
- Treat your API token as a secret with the same access level as your
  HackerOne user account.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
