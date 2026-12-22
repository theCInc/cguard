"""Append-only SHA-256 hash-chained SQLite & JSONL audit ledger with tamper detection."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cguard.errors import LedgerIntegrityError
from cguard.redaction.scrubber import Scrubber
from cguard.types import ToolCall, Verdict, canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class LedgerEvent:
    seq: int
    event_type: str
    session_id: str
    timestamp: float
    payload: dict[str, Any]
    verdict: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "event_type": self.event_type,
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "payload": self.payload,
            "verdict": self.verdict,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True, slots=True)
class IntegrityReport:
    valid: bool
    checked_events: int
    head_hash: str
    broken_at_seq: int | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_events": self.checked_events,
            "head_hash": self.head_hash,
            "broken_at_seq": self.broken_at_seq,
            "reason": self.reason,
        }


def compute_entry_hash(
    *,
    seq: int,
    event_type: str,
    session_id: str,
    timestamp: float,
    payload: dict[str, Any],
    verdict: dict[str, Any],
    prev_hash: str,
) -> str:
    body = canonical_json(
        {
            "seq": seq,
            "event_type": event_type,
            "session_id": session_id,
            "timestamp": round(timestamp, 6),
            "payload": payload,
            "verdict": verdict,
            "prev_hash": prev_hash,
        }
    )
    return sha256_hex(body)


class AuditLedger:
    """Thread-safe hash-chained SQLite audit ledger supporting replay export & verification."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        redact_before_store: bool = True,
        scrubber: Scrubber | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        self._redact = redact_before_store
        self._scrubber = scrubber or Scrubber()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    payload_json TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events (session_id, seq)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events (event_type, seq)"
            )

    def _head(self) -> tuple[int, str]:
        row = self._conn.execute(
            "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if not row:
            return 0, GENESIS_HASH
        return int(row["seq"]), str(row["entry_hash"])

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        verdict: Verdict | dict[str, Any],
        *,
        session_id: str = "default",
        timestamp: float | None = None,
    ) -> LedgerEvent:
        ts = round(time.time() if timestamp is None else timestamp, 6)
        safe_payload = self._scrubber.scrub(payload).value if self._redact else payload
        v_dict = verdict.to_dict() if isinstance(verdict, Verdict) else dict(verdict)
        safe_verdict = self._scrubber.scrub(v_dict).value if self._redact else v_dict

        with self._lock, self._conn:
            last_seq, prev_hash = self._head()
            seq = last_seq + 1
            entry_hash = compute_entry_hash(
                seq=seq,
                event_type=event_type,
                session_id=session_id,
                timestamp=ts,
                payload=safe_payload,
                verdict=safe_verdict,
                prev_hash=prev_hash,
            )
            self._conn.execute(
                """
                INSERT INTO audit_events
                    (seq, event_type, session_id, timestamp, payload_json, verdict_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq,
                    event_type,
                    session_id,
                    ts,
                    canonical_json(safe_payload),
                    canonical_json(safe_verdict),
                    prev_hash,
                    entry_hash,
                ),
            )
        return LedgerEvent(
            seq=seq,
            event_type=event_type,
            session_id=session_id,
            timestamp=ts,
            payload=safe_payload,
            verdict=safe_verdict,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def record_tool_call(self, call: ToolCall, verdict: Verdict) -> LedgerEvent:
        return self.append(
            "tool_call",
            call.to_dict(),
            verdict,
            session_id=call.session_id,
            timestamp=call.timestamp,
        )

    def query(
        self,
        *,
        session_id: str | None = None,
        event_type: str | None = None,
        limit: int = 1000,
    ) -> list[LedgerEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, limit))
        rows = self._conn.execute(
            f"SELECT * FROM audit_events {where} ORDER BY seq ASC LIMIT ?",
            params,
        ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def verify_integrity(self, *, raise_on_error: bool = False) -> IntegrityReport:
        """Walk the entire SHA-256 chain to detect modified, deleted, or reordered records."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        expected_seq = 1
        head = GENESIS_HASH

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                rep = IntegrityReport(
                    valid=False,
                    checked_events=expected_seq - 1,
                    head_hash=head,
                    broken_at_seq=seq,
                    reason=f"Sequence gap detected: expected seq {expected_seq}, got {seq}",
                )
                if raise_on_error:
                    raise LedgerIntegrityError(rep.reason, details=rep.to_dict())
                return rep

            prev_hash = str(row["prev_hash"])
            if prev_hash != expected_prev:
                rep = IntegrityReport(
                    valid=False,
                    checked_events=seq - 1,
                    head_hash=head,
                    broken_at_seq=seq,
                    reason=f"prev_hash mismatch at seq {seq}",
                )
                if raise_on_error:
                    raise LedgerIntegrityError(rep.reason, details=rep.to_dict())
                return rep

            payload = json.loads(row["payload_json"])
            verdict = json.loads(row["verdict_json"])
            recomputed = compute_entry_hash(
                seq=seq,
                event_type=str(row["event_type"]),
                session_id=str(row["session_id"]),
                timestamp=float(row["timestamp"]),
                payload=payload,
                verdict=verdict,
                prev_hash=prev_hash,
            )
            stored_hash = str(row["entry_hash"])
            if recomputed != stored_hash:
                rep = IntegrityReport(
                    valid=False,
                    checked_events=seq - 1,
                    head_hash=head,
                    broken_at_seq=seq,
                    reason=f"entry_hash mismatch at seq {seq} (record tampered)",
                )
                if raise_on_error:
                    raise LedgerIntegrityError(rep.reason, details=rep.to_dict())
                return rep

            expected_prev = stored_hash
            head = stored_hash
            expected_seq += 1

        return IntegrityReport(valid=True, checked_events=len(rows), head_hash=head)

    def export_jsonl(self, dest_path: str | Path) -> int:
        events = self.query(limit=1_000_000)
        p = Path(dest_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as f:
            for ev in events:
                f.write(canonical_json(ev.to_dict()) + "\n")
        return len(events)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            total = int(self._conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0])
            _, head = self._head()
            by_type = dict(
                self._conn.execute(
                    "SELECT event_type, COUNT(*) FROM audit_events GROUP BY event_type"
                ).fetchall()
            )
        return {"total_events": total, "head_hash": head, "by_type": by_type}

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> LedgerEvent:
        return LedgerEvent(
            seq=int(row["seq"]),
            event_type=str(row["event_type"]),
            session_id=str(row["session_id"]),
            timestamp=float(row["timestamp"]),
            payload=json.loads(row["payload_json"]),
            verdict=json.loads(row["verdict_json"]),
            prev_hash=str(row["prev_hash"]),
            entry_hash=str(row["entry_hash"]),
        )
