"""Zero-dependency MCP (Model Context Protocol) JSON-RPC stdio firewall proxy.

Sits transparently between any MCP client and any upstream MCP stdio server:
- Intercepts ``tools/call`` requests, evaluates policy, injection, taint, budget & redaction.
- Blocks ``DENY`` / ``REVIEW`` calls with standards-compliant JSON-RPC error responses.
- Automatically redacts secret/PII fields when policy allows ``REDACT``.
- Tags upstream ``tools/call`` results as ``EXTERNAL_DATA`` in the session taint tracker so
  indirect prompt injections returned by MCP tools cannot trigger privileged follow-up calls.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from typing import Any, TextIO

from cguard.intercept.guard import CGuard
from cguard.types import Decision, ToolCall, TrustLevel

JSONRPC_DENIED = -32001
JSONRPC_REVIEW = -32002


class MCPFirewallProxy:
    """In-process & stdio proxy enforcing CGuard on MCP JSON-RPC 2.0 messages."""

    def __init__(
        self,
        guard: CGuard,
        *,
        session_id: str = "mcp_session",
        taint_upstream_results: bool = True,
    ) -> None:
        self.guard = guard
        self.session_id = session_id
        self.taint_upstream_results = taint_upstream_results
        self._session = guard.session(session_id)
        self._pending_calls: dict[Any, str] = {}
        self._lock = threading.Lock()

    def filter_client_message(self, message: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client -> server JSON-RPC message.

        Returns ``(forwarded_message, synthetic_error_response)``. Exactly one is non-None.
        """
        method = message.get("method")
        msg_id = message.get("id")

        if method != "tools/call":
            return message, None

        params = message.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {"_raw": arguments}

        call = ToolCall(
            name=tool_name,
            arguments=arguments,
            session_id=self.session_id,
            metadata={"protocol": "mcp", "rpc_id": msg_id},
        )
        verdict = self.guard.check_tool_call(call, tracker=self._session.taint)

        if verdict.decision in (Decision.DENY, Decision.REVIEW):
            err_code = JSONRPC_DENIED if verdict.decision == Decision.DENY else JSONRPC_REVIEW
            error_resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {
                    "code": err_code,
                    "message": f"cguard {verdict.decision.value}: {verdict.reason}",
                    "data": verdict.to_dict(),
                },
            }
            return None, error_resp

        forwarded = dict(message)
        if verdict.decision == Decision.REDACT and isinstance(verdict.redacted_payload, dict):
            new_params = dict(params)
            new_params["arguments"] = verdict.redacted_payload
            forwarded["params"] = new_params

        if msg_id is not None:
            with self._lock:
                self._pending_calls[msg_id] = tool_name

        return forwarded, None

    def filter_server_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """Inspect a server -> client JSON-RPC response and taint returned tool content."""
        msg_id = message.get("id")
        with self._lock:
            tool_name = self._pending_calls.pop(msg_id, None) if msg_id is not None else None

        if tool_name and self.taint_upstream_results and "result" in message:
            result = message["result"]
            self._session.taint.record(
                result,
                trust=TrustLevel.EXTERNAL_DATA,
                source=f"mcp:{tool_name}",
                tags={"mcp_tool_output"},
            )
            # Also scan returned tool output for embedded prompt injection markers
            inj = self.guard.injector.scan_object(result)
            if inj.detected:
                self._session.taint.record(
                    result,
                    trust=TrustLevel.UNTRUSTED,
                    source=f"mcp:{tool_name}",
                    tags={"suspected_injection"},
                )
        return message

    def run_stdio(
        self,
        upstream_cmd: list[str],
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Spawn ``upstream_cmd`` and proxy newline-delimited JSON-RPC stdio traffic."""
        client_in = stdin or sys.stdin
        client_out = stdout or sys.stdout
        write_lock = threading.Lock()

        def emit(obj: dict[str, Any]) -> None:
            line = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
            with write_lock:
                client_out.write(line + "\n")
                client_out.flush()

        proc = subprocess.Popen(
            upstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            text=True,
            bufsize=1,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def pump_upstream() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    with write_lock:
                        client_out.write(line)
                        client_out.flush()
                    continue
                emit(self.filter_server_message(msg))

        reader = threading.Thread(target=pump_upstream, daemon=True)
        reader.start()

        try:
            for line in client_in:
                raw = line.strip()
                if not raw:
                    continue
                try:
                    msg = json.loads(raw)
                except json.JSONDecodeError:
                    proc.stdin.write(line)
                    proc.stdin.flush()
                    continue
                forwarded, err = self.filter_client_message(msg)
                if err is not None:
                    emit(err)
                elif forwarded is not None:
                    proc.stdin.write(json.dumps(forwarded, separators=(",", ":"), ensure_ascii=False) + "\n")
                    proc.stdin.flush()
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
            code = proc.wait(timeout=5)
            reader.join(timeout=2)
        return code
