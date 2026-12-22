"""Zero-dependency HTTP/JSON sidecar server exposing cguard checks over localhost/VPC."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cguard.grounding.verifier import GroundingVerifier
from cguard.intercept.guard import CGuard
from cguard.taint.injection import InjectionDetector
from cguard.types import ToolCall


def create_server(
    guard: CGuard,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    api_token: str | None = None,
    max_body_bytes: int = 1_048_576,
) -> ThreadingHTTPServer:
    """Build a ThreadingHTTPServer serving cguard REST endpoints."""

    class Handler(BaseHTTPRequestHandler):
        server_version = "cguard/0.1.0"

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            if not api_token:
                return True
            header = self.headers.get("Authorization", "")
            return header == f"Bearer {api_token}"

        def _read_json(self) -> dict[str, Any] | None:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError:
                self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                return None
            if length < 0 or length > max_body_bytes:
                self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
                return None
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": "INVALID_JSON", "message": str(exc)})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"error": "EXPECTED_JSON_OBJECT"})
                return None
            return data

        def do_GET(self) -> None:
            path = self.path.split("?")[0]
            if path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "policy_id": guard.policy.policy_id,
                        "policy_version": guard.policy.version,
                    },
                )
                return
            if not self._authorized():
                self._send_json(401, {"error": "UNAUTHORIZED"})
                return
            if path == "/v1/policy":
                self._send_json(200, guard.policy.to_dict())
                return
            if path == "/v1/ledger/verify":
                if guard.ledger is None:
                    self._send_json(404, {"error": "NO_LEDGER_CONFIGURED"})
                    return
                rep = guard.ledger.verify_integrity()
                self._send_json(200 if rep.valid else 409, rep.to_dict())
                return
            self._send_json(404, {"error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._authorized():
                self._send_json(401, {"error": "UNAUTHORIZED"})
                return
            path = self.path.split("?")[0]
            body = self._read_json()
            if body is None:
                return

            try:
                if path == "/v1/evaluate":
                    call = ToolCall.from_dict(body)
                    verdict = guard.check_tool_call(call, dry_run=bool(body.get("dry_run", False)))
                    self._send_json(200, verdict.to_dict())
                    return

                if path == "/v1/check-output":
                    verdict = guard.check_output(
                        body.get("output", ""),
                        session_id=str(body.get("session_id", "default")),
                        schema=body.get("schema"),
                        allow_json_repair=bool(body.get("allow_json_repair", True)),
                        evidence=body.get("evidence"),
                        min_grounding_score=float(body.get("min_grounding_score", 0.75)),
                    )
                    self._send_json(200, verdict.to_dict())
                    return

                if path == "/v1/ground":
                    rep = GroundingVerifier(
                        min_grounding_score=float(body.get("min_grounding_score", 0.75))
                    ).verify(str(body.get("output", "")), body.get("evidence", []))
                    self._send_json(200, rep.to_dict())
                    return

                if path == "/v1/scan-injection":
                    rep = InjectionDetector(
                        threshold=float(body.get("threshold", guard.policy.injection_threshold))
                    ).scan_text(str(body.get("text", "")))
                    self._send_json(200, rep.to_dict())
                    return

                if path == "/v1/redact":
                    res = guard.scrubber.scrub(body.get("payload", ""))
                    self._send_json(200, res.to_dict())
                    return
            except (KeyError, ValueError, TypeError) as exc:
                self._send_json(400, {"error": "BAD_REQUEST", "message": str(exc)})
                return

            self._send_json(404, {"error": "NOT_FOUND"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ThreadingHTTPServer((host, port), Handler)
