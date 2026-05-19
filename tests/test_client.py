"""Tests for the HackerOne API client."""

from __future__ import annotations

import base64
import email.message
import io
import json
import urllib.error
from typing import Any
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from hackerone_mcp.client import HackerOneClient


def _mock_urlopen_response(payload: dict[str, Any]) -> MagicMock:
    fake = MagicMock()
    fake.read.return_value = json.dumps(payload).encode()
    fake.__enter__.return_value = fake
    fake.__exit__.return_value = False
    return fake


def test_auth_header_is_basic_base64() -> None:
    client = HackerOneClient(username="alice", token="secret", program_handle="acme")
    header = client._auth_header()
    assert header.startswith("Basic ")
    decoded = base64.b64decode(header.removeprefix("Basic ")).decode()
    assert decoded == "alice:secret"


def test_get_report_builds_correct_request() -> None:
    client = HackerOneClient(username="u", token="t", program_handle="p")
    response = _mock_urlopen_response({"data": {"id": "123"}})

    with patch("urllib.request.urlopen", return_value=response) as mock_open:
        result = client.request("GET", "/reports/123")

    assert result == {"data": {"id": "123"}}
    sent_req = mock_open.call_args.args[0]
    assert sent_req.full_url == "https://api.hackerone.com/v1/reports/123"
    assert sent_req.get_method() == "GET"
    assert sent_req.get_header("Authorization") is not None
    assert sent_req.data is None


def test_post_serializes_body_and_sets_content_type() -> None:
    client = HackerOneClient(username="u", token="t", program_handle="p")
    response = _mock_urlopen_response({"data": {"id": "9"}})
    body = {"data": {"type": "report", "attributes": {"title": "hi"}}}

    with patch("urllib.request.urlopen", return_value=response) as mock_open:
        client.request("POST", "/reports", body)

    sent_req = mock_open.call_args.args[0]
    assert sent_req.get_method() == "POST"
    assert sent_req.get_header("Content-type") == "application/json"
    assert json.loads(sent_req.data.decode()) == body


def test_http_error_returns_structured_error() -> None:
    client = HackerOneClient(username="u", token="t", program_handle="p")
    err = urllib.error.HTTPError(
        url="https://api.hackerone.com/v1/reports/0",
        code=404,
        msg="Not Found",
        hdrs=email.message.Message(),
        fp=io.BytesIO(b'{"errors":[{"detail":"not found"}]}'),
    )

    with patch("urllib.request.urlopen", side_effect=err):
        result = client.request("GET", "/reports/0")

    assert result == {
        "error": {
            "status": 404,
            "detail": '{"errors":[{"detail":"not found"}]}',
        }
    }


def test_get_request_serializes_query_params_without_body() -> None:
    client = HackerOneClient(username="u", token="t", program_handle="p")
    response = _mock_urlopen_response({"data": []})

    with patch("urllib.request.urlopen", return_value=response) as mock_open:
        result = client.request(
            "GET",
            "/reports",
            params={
                "filter[program][]": ["acme"],
                "filter[state][]": ["triaged", "resolved"],
                "sort": "-reports.created_at",
                "page[number]": 2,
                "page[size]": 50,
            },
        )

    assert result == {"data": []}
    sent_req = mock_open.call_args.args[0]
    parsed_url = urlparse(sent_req.full_url)
    query = parse_qs(parsed_url.query)
    assert parsed_url.path == "/v1/reports"
    assert query["filter[program][]"] == ["acme"]
    assert query["filter[state][]"] == ["triaged", "resolved"]
    assert query["sort"] == ["-reports.created_at"]
    assert query["page[number]"] == ["2"]
    assert query["page[size]"] == ["50"]
    assert sent_req.data is None


def test_env_defaults(monkeypatch) -> None:
    monkeypatch.setenv("HACKERONE_API_USERNAME", "env-user")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "env-token")
    monkeypatch.setenv("HACKERONE_PROGRAM_HANDLE", "env-program")

    client = HackerOneClient()
    assert client.username == "env-user"
    assert client.token == "env-token"
    assert client.program_handle == "env-program"
