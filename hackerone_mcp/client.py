"""Thin HackerOne REST API client built on the stdlib (no extra deps)."""

from __future__ import annotations

import base64
import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

API_BASE = "https://api.hackerone.com/v1"


class HackerOneAPIError(RuntimeError):
    """Raised when the HackerOne API returns a non-2xx response."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"HackerOne API error {status}: {detail}")
        self.status = status
        self.detail = detail


class HackerOneClient:
    """Minimal HackerOne API client.

    Credentials are read from the environment so the server can be started
    by an MCP host without command-line arguments:

    - ``HACKERONE_API_USERNAME`` - API identifier
    - ``HACKERONE_API_TOKEN``    - API token
    - ``HACKERONE_PROGRAM_HANDLE`` - team handle used when creating reports
    """

    def __init__(
        self,
        username: str | None = None,
        token: str | None = None,
        program_handle: str | None = None,
        base_url: str = API_BASE,
    ) -> None:
        self.username = (
            username if username is not None else os.environ.get("HACKERONE_API_USERNAME", "")
        )
        self.token = token if token is not None else os.environ.get("HACKERONE_API_TOKEN", "")
        self.program_handle = (
            program_handle
            if program_handle is not None
            else os.environ.get("HACKERONE_PROGRAM_HANDLE", "")
        )
        self.base_url = base_url
        self._ssl_context = ssl.create_default_context()

    def _auth_header(self) -> str:
        creds = base64.b64encode(f"{self.username}:{self.token}".encode()).decode()
        return f"Basic {creds}"

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Perform a request and return the decoded JSON body.

        On HTTP errors, returns ``{"error": {"status": ..., "detail": ...}}``
        so callers (and the LLM) get a structured response instead of an
        exception. Network/transport failures still raise.
        """
        url = f"{self.base_url}{path}"
        if params:
            query = urllib.parse.urlencode(params, doseq=True)
            url = f"{url}?{query}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", self._auth_header())
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")

        try:
            with urllib.request.urlopen(req, context=self._ssl_context) as resp:  # noqa: S310 - https only
                raw = resp.read().decode()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode() if exc.fp else ""
            return {"error": {"status": exc.code, "detail": detail}}

        if not raw:
            return {}
        return json.loads(raw)
