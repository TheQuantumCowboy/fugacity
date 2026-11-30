"""The flight recorder: sessions (spec 2.02) and the event chain (2.03, 2.06).

A Recorder writes one session to one JSON Lines file:

  line 1   the session record (who the agent acts for, which profile,
           the authorization). ended_at is null here, because the file is
           append-only and the end time isn't known yet. The real end time
           goes in the session.end event.
  line 2+  events, one per line, seq 0, 1, 2, ... with no gaps.

Each event's prev_hash is the hash of the line before it. Event 0 points to
the hash of the session record. Change any earlier line and every hash after
it stops matching, which is what verify detects.

Usage:

    with Recorder.start("session.jsonl", profile=..., principal_id=...,
                        authorization=...) as rec:
        rec.record("input.external", "agent", {...})
        ...
    # leaving the "with" block writes session.end ("done", or "error" if
    # an exception escaped)

There is deliberately no way to edit, delete or rewrite events. The file is
opened in "create new" mode (an existing file is never overwritten), lines
are only ever appended, and each line is flushed to disk before record()
returns.

Rules 2.04.B-D guard: a commitment or payment made by our side (actor agent,
human or system) is refused unless its payload lists, under
"limits_checked", earlier limit.check events from this session that cleared
it, and those checks are not stale (see ClearanceLedger). Commitments and
payments recorded with actor "counterparty" are the other side's actions
entering our record, so they are not guarded. A rejection or withdrawal with
"fee": null creates no obligation and is exempt (2.04.D). A refused action is
itself recorded as an "error" event before the exception is raised.
"""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass

from .formats import (
    SPEC_VERSION,
    Amount,
    FormatError,
    canonical_json,
    hash_object,
    is_timestamp,
    is_uuid7,
    new_id,
    now_timestamp,
    parse_timestamp,
    sha256_of_text,
)
from .profile import Profile

EVENT_TYPES = (
    "session.start",
    "session.end",
    "model.call",
    "tool.request",
    "tool.result",
    "input.external",
    "approval.request",
    "approval.decision",
    "limit.check",
    "commitment",
    "payment",
    "error",
)
ACTORS = ("agent", "human", "system", "counterparty")
END_REASONS = ("done", "error", "limit", "human_stop")
LIMIT_RESULTS = ("pass", "block", "approval_required")
APPROVAL_DECISIONS = ("approved", "denied")

# Event types that can bind the principal or move money (2.04.B).
GUARDED_EVENT_TYPES = ("commitment", "payment")

# Commitment kinds that are exempt from 2.04.B when their fee is null (2.04.D).
NO_OBLIGATION_KINDS = ("rejection", "withdrawal")


class RecorderError(Exception):
    """The recorder refused a request or could not write."""


class ClearanceError(RecorderError):
    """A commitment or payment was not cleared by earlier limit checks (2.04.B)."""


@dataclass(frozen=True)
class Authorization:
    """What the principal authorized for this session (2.02).

    Example: Authorization(purpose="Buy one refurbished laptop",
                           max_spend=Amount("500.00", "USD"),
                           expires_at="2026-11-30T21:00:00.000Z",
                           summary="One refurbished laptop, $500 max, 24 hours.")
    """

    purpose: str
    max_spend: Amount
    expires_at: str
    summary: str

    def __post_init__(self):
        for name in ("purpose", "summary"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise RecorderError(f"authorization.{name} must be a non-empty string")
        if not isinstance(self.max_spend, Amount):
            raise RecorderError('authorization.max_spend must be an Amount, e.g. Amount("500.00", "USD")')
        if not is_timestamp(self.expires_at):
            raise RecorderError("authorization.expires_at must be an RFC 3339 UTC millisecond timestamp")

    def to_dict(self) -> dict:
        return {
            "purpose": self.purpose,
            "max_spend": self.max_spend.to_dict(),
            "expires_at": self.expires_at,
            "summary": self.summary,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Authorization":
        return cls(
            purpose=data["purpose"],
            max_spend=Amount.from_dict(data["max_spend"]),
            expires_at=data["expires_at"],
            summary=data["summary"],
        )


def event_hash(event: dict) -> str:
    """Hash of an event envelope, leaving out its signature (2.06.B)."""
    return hash_object({k: v for k, v in event.items() if k != "signature"})


class ClearanceLedger:
    """A running tally of a session that decides whether a commitment or
    payment is cleared by earlier limit checks (spec 2.04.B, C and D).

    Feed it every event in order with observe(). Before writing a commitment
    or payment, ask problems(); an empty list means it is cleared. The
    recorder uses this while writing, and verify.py replays a saved file
    through it, so both apply exactly the same rules:

      - The action lists its clearing checks under "limits_checked", each as
        {"event_id": ..., "limit_id": ..., "result": ...} matching an earlier
        limit.check in this session.
      - Each check passed, or returned "approval_required" and a human then
        approved it. A "block" can never be overridden.
      - No check is stale: our side has made no payment since the check.
      - No check has already cleared another commitment (or, for a payment,
        another payment). One check can clear one acceptance and the one
        payment that settles it.
      - The action's own timestamp is before the authorization's expiry.
      - A rejection or withdrawal states its fee. With "fee": null it creates
        no obligation and needs no checks; with a fee it is checked like any
        other commitment.
    """

    def __init__(self, expires_at: str):
        self.expires_at = expires_at
        self.checks = {}  # limit.check event_id -> {"limit_id", "result", "payments_before"}
        self.approved = set()  # check event_ids that a human approved
        self.payments = 0  # payments made by our side so far
        self.cleared_a_commitment = set()  # check event_ids already used by a commitment
        self.cleared_a_payment = set()  # check event_ids already used by a payment

    @staticmethod
    def is_guarded(event_type: str, actor: str, payload: dict) -> bool:
        """True if this event needs clearing limit checks before it."""
        if event_type not in GUARDED_EVENT_TYPES or actor == "counterparty":
            return False
        if (event_type == "commitment" and payload.get("kind") in NO_OBLIGATION_KINDS
                and "fee" in payload and payload["fee"] is None):
            return False
        return True

    def problems(self, event_type: str, actor: str, payload: dict, timestamp: str) -> list:
        """Reasons this event may NOT be written now (empty list = fine)."""
        if (event_type == "commitment" and actor != "counterparty"
                and payload.get("kind") in NO_OBLIGATION_KINDS and "fee" not in payload):
            return [f"a {payload['kind']} must state its fee: null if it creates no payment "
                    f"or obligation, otherwise the amount (2.04.D)"]
        if not self.is_guarded(event_type, actor, payload):
            return []

        problems = []
        if not is_timestamp(timestamp) or parse_timestamp(timestamp) >= parse_timestamp(self.expires_at):
            problems.append(f"the session authorization expired at {self.expires_at}")

        entries = payload.get("limits_checked")
        if not isinstance(entries, list) or not entries:
            problems.append("payload has no limits_checked list naming the limit.check events that cleared it")
            return problems

        already_used = self.cleared_a_commitment if event_type == "commitment" else self.cleared_a_payment
        for i, entry in enumerate(entries):
            where = f"limits_checked[{i}]"
            if not isinstance(entry, dict):
                problems.append(f"{where} is not an object")
                continue
            check_id = entry.get("event_id")
            check = self.checks.get(check_id)
            if check is None:
                problems.append(f"{where} refers to {check_id!r}, which is not an earlier limit.check in this session")
                continue
            limit_id = check["limit_id"]
            if entry.get("limit_id") != limit_id or entry.get("result") != check["result"]:
                problems.append(f"{where} does not match the limit.check it refers to")
                continue
            if check["payments_before"] < self.payments:
                problems.append(f"{where}: the check of {limit_id!r} is stale (a payment was made after it); check again")
            if check_id in already_used:
                problems.append(f"{where}: the check of {limit_id!r} already cleared another {event_type}")
            if check["result"] == "block":
                problems.append(f"{where}: limit {limit_id!r} blocked this action")
            elif check["result"] == "approval_required" and check_id not in self.approved:
                problems.append(f"{where}: limit {limit_id!r} requires approval, and no human approved it")
        return problems

    def observe(self, event: dict) -> None:
        """Update the tally with an event that has been written."""
        event_type, actor = event.get("event_type"), event.get("actor")
        payload = event.get("payload")
        if not isinstance(payload, dict):
            return
        if event_type == "limit.check":
            self.checks[event.get("event_id")] = {
                "limit_id": payload.get("limit_id"),
                "result": payload.get("result"),
                "payments_before": self.payments,
            }
        elif event_type == "approval.decision":
            check = self.checks.get(payload.get("limit_check_event_id"))
            if (actor == "human" and payload.get("decision") == "approved"
                    and check is not None and check["result"] == "approval_required"):
                self.approved.add(payload["limit_check_event_id"])
        elif self.is_guarded(event_type, actor, payload):
            entries = payload.get("limits_checked")
            ids = [e.get("event_id") for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []
            if event_type == "commitment":
                self.cleared_a_commitment.update(ids)
            else:
                self.cleared_a_payment.update(ids)
                self.payments += 1


class Recorder:
    """Records one session. Create it with Recorder.start(...), not Recorder()."""

    def __init__(self, *_args, **_kwargs):
        raise RecorderError("use Recorder.start(...) to open a session")

    # -- opening a session ----------------------------------------------------

    @classmethod
    def start(
        cls,
        path,
        *,
        profile: Profile,
        principal_id: str,
        authorization: Authorization,
        parent_session_id: str | None = None,
    ) -> "Recorder":
        """Create a new session file at path and write the session record and
        the session.start event. Refuses to overwrite an existing file."""
        if not isinstance(profile, Profile):
            raise RecorderError("profile must be a Profile")
        if not profile.hash_matches():
            raise RecorderError("profile_hash does not match the profile's contents; refusing to start")
        if not isinstance(principal_id, str) or not principal_id.strip():
            raise RecorderError("principal_id must be a non-empty string")
        if not isinstance(authorization, Authorization):
            raise RecorderError("authorization must be an Authorization")
        if parent_session_id is not None and not is_uuid7(parent_session_id):
            raise RecorderError("parent_session_id must be a UUIDv7")

        session = {
            "spec_version": SPEC_VERSION,
            "session_id": new_id(),
            "profile_id": profile.profile_id,
            "principal_id": principal_id,
            "deployer_id": profile.deployer_id,
            "started_at": now_timestamp(),
            "ended_at": None,
            "authorization": authorization.to_dict(),
        }
        if parent_session_id is not None:
            session["parent_session_id"] = parent_session_id

        try:
            file = open(path, "xb")  # "x" = create new; fails if the file exists
        except FileExistsError:
            raise RecorderError(f"{path} already exists; a session file is never overwritten") from None

        rec = object.__new__(cls)  # skip __init__, which only exists to block Recorder()
        rec._file = file
        rec._path = path
        rec._lock = threading.Lock()
        rec._profile = profile
        rec._session = session
        rec._next_seq = 0
        rec._head_hash = hash_object(session)
        rec._open = True
        rec._broken = False
        rec._ledger = ClearanceLedger(authorization.expires_at)

        with rec._lock:
            rec._write_line(canonical_json(session))
            rec._append(
                "session.start",
                "system",
                {"profile": profile.to_dict(), "authorization": authorization.to_dict()},
            )
        return rec

    # -- recording events -----------------------------------------------------

    def record(self, event_type: str, actor: str, payload: dict) -> dict:
        """Append one event and return a copy of what was written.

        Use start() and end() for session.start and session.end.
        """
        if event_type in ("session.start", "session.end"):
            raise RecorderError(f"{event_type} is written by start()/end(), not record()")
        with self._lock:
            return self._append(event_type, actor, payload)

    def end(self, reason: str = "done") -> dict:
        """Write session.end and close the file. No events can follow it."""
        if reason not in END_REASONS:
            raise RecorderError(f"end reason must be one of {END_REASONS}")
        with self._lock:
            event = self._append("session.end", "system", {"reason": reason, "ended_at": now_timestamp()})
            self._open = False
            self._file.close()
            return event

    # -- read-only information ---------------------------------------------------

    @property
    def path(self):
        return self._path

    @property
    def session_id(self) -> str:
        return self._session["session_id"]

    @property
    def session(self) -> dict:
        """A copy of the session record as written on line 1."""
        return json.loads(canonical_json(self._session))

    @property
    def profile(self) -> Profile:
        return self._profile

    @property
    def head_hash(self) -> str:
        """Hash of the most recent line: the value an anchor would publish."""
        return self._head_hash

    @property
    def is_open(self) -> bool:
        return self._open

    # -- context manager ------------------------------------------------------------

    def __enter__(self) -> "Recorder":
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._open and not self._broken:
            self.end("error" if exc_type is not None else "done")
        elif self._broken and not self._file.closed:
            self._file.close()
        return False  # never hide the exception

    # -- internals (call only while holding self._lock) -----------------------------------

    def _append(self, event_type: str, actor: str, payload: dict) -> dict:
        if not self._open:
            raise RecorderError("this session has ended; no more events can be recorded")
        if self._broken:
            raise RecorderError("an earlier write failed; this session file can no longer be extended")
        if event_type not in EVENT_TYPES:
            raise RecorderError(f"unknown event_type {event_type!r}")
        if actor not in ACTORS:
            raise RecorderError(f"actor must be one of {ACTORS}")
        if not isinstance(payload, dict):
            raise RecorderError("payload must be a dictionary")
        try:
            # Copy via canonical JSON: checks it is storable (no floats, etc.)
            # and means later changes to the caller's dict can't affect us.
            payload = json.loads(canonical_json(payload))
        except FormatError as exc:
            raise RecorderError(f"payload cannot be recorded: {exc}") from exc

        # The timestamp is fixed before the rules are checked, so the expiry
        # rule is tested against the exact time that will be written.
        timestamp = now_timestamp()
        self._check_rules(event_type, actor, payload, timestamp)

        event = {
            "spec_version": SPEC_VERSION,
            "event_id": new_id(),
            "session_id": self._session["session_id"],
            "seq": self._next_seq,
            "timestamp": timestamp,
            "event_type": event_type,
            "actor": actor,
            "prev_hash": self._head_hash,
            "payload_hash": hash_object(payload),
            "payload": payload,
        }
        line = canonical_json(event)
        self._write_line(line)

        # Only update state once the line is safely on disk.
        self._next_seq += 1
        self._head_hash = event_hash(event)
        self._ledger.observe(event)
        return json.loads(line)

    def _check_rules(self, event_type: str, actor: str, payload: dict, timestamp: str) -> None:
        """Rules checked before an event is written. Raises if one is broken."""
        if event_type == "limit.check":
            if not isinstance(payload.get("limit_id"), str):
                raise RecorderError("limit.check payload needs a limit_id")
            if payload.get("result") not in LIMIT_RESULTS:
                raise RecorderError(f"limit.check result must be one of {LIMIT_RESULTS}")

        elif event_type == "approval.decision":
            if actor != "human":
                raise RecorderError("approval.decision must have actor 'human'")
            if payload.get("decision") not in APPROVAL_DECISIONS:
                raise RecorderError(f"approval.decision decision must be one of {APPROVAL_DECISIONS}")
            if payload.get("limit_check_event_id") not in self._ledger.checks:
                raise RecorderError("approval.decision must name an earlier limit.check in limit_check_event_id")

        elif event_type in GUARDED_EVENT_TYPES:
            problems = self._ledger.problems(event_type, actor, payload, timestamp)
            if problems:
                message = f"{event_type} refused: " + "; ".join(problems)
                # Leave a trace of the refused attempt, then refuse.
                self._append(
                    "error",
                    "system",
                    {
                        "error_class": "ClearanceError",
                        "component": "recorder",
                        "message_hash": sha256_of_text(message),
                        "refused_event_type": event_type,
                        "refused_payload_hash": hash_object(payload),
                    },
                )
                raise ClearanceError(message)

    def _write_line(self, line: bytes) -> None:
        """Append one line and force it to disk. On failure, stop the session."""
        try:
            self._file.write(line + b"\n")
            self._file.flush()
            os.fsync(self._file.fileno())
        except OSError as exc:
            self._broken = True
            raise RecorderError(f"could not write to {self._path}: {exc}") from exc
