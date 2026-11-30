"""Verify a session file (spec 3.04).

Reads a JSON Lines session file written by the recorder and runs these
checks from 3.04, reporting pass or fail for each:

  1. Schema: every record is well formed (Appendix D for events; 2.02 for
     the session record) and the file has the right shape (session record
     first, session.start at seq 0, nothing after session.end).
  2. Sequence: seq runs 0, 1, 2, ... with no gaps or repeats.
  3. Hash chain: every payload_hash and prev_hash recomputes correctly.
  6. Limit checks: every commitment and payment by our side was cleared by
     the limit checks it needed, those checks were honest (their recorded
     result matches the profile's limits), tested the right amount, and
     were not stale (2.04.B-D).
  7. Profile: the profile in session.start matches its own hash and the
     session record, and, if given, the separately declared profile.

The report also prints the head hash: the hash of the file's last line,
which seals everything before it. Save it somewhere other than the file
when a session ends (Recorder.head_hash). Passing it back later as
expected_head (or --expect-head on the command line) makes check 3 also
confirm the file still ends at exactly that hash.

Checks 4 (signatures) and 5 (anchors) are not part of v0.1 and are listed
as "not run".

What this can and cannot catch: any edit to a line breaks the chain from
that point on, unless the editor recomputes every hash after it. A complete,
consistent rewrite of the file can only be caught with something held
outside the file: the expected head hash in v0.1, and signatures and
external anchoring after v0.1.

Use from Python:   report = verify_file("session.jsonl", expected_head="sha256:...")
                   print(format_report(report))
Use from a shell:  fugacity verify session.jsonl --expect-head sha256:...
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from decimal import Decimal

from .formats import (
    Amount,
    FormatError,
    hash_object,
    is_hash,
    is_timestamp,
    is_uuid7,
    parse_timestamp,
)
from .limits import (
    AUTH_EXPIRES_AT,
    AUTH_MAX_SPEND,
    LimitsError,
    expiry_result,
    max_spend_result,
    money_limit_result,
    required_limit_ids,
    terms_total,
)
from .profile import Profile
from .recorder import (
    ACTORS,
    APPROVAL_DECISIONS,
    EVENT_TYPES,
    LIMIT_RESULTS,
    NO_OBLIGATION_KINDS,
    Authorization,
    ClearanceLedger,
    RecorderError,
    event_hash,
)

# How many problems to show per check before summarising the rest.
MAX_PROBLEMS_SHOWN = 20

_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

EVENT_REQUIRED = ("spec_version", "event_id", "session_id", "seq", "timestamp", "event_type",
                  "actor", "prev_hash", "payload_hash", "payload")
EVENT_ALLOWED = set(EVENT_REQUIRED) | {"signature"}

SESSION_REQUIRED = ("spec_version", "session_id", "profile_id", "principal_id", "deployer_id",
                    "started_at", "ended_at", "authorization")
SESSION_ALLOWED = set(SESSION_REQUIRED) | {"parent_session_id"}


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


@dataclass
class CheckResult:
    number: int
    name: str
    status: str  # "pass", "fail" or "not run"
    problems: list = field(default_factory=list)
    note: str = ""


@dataclass
class Report:
    path: str
    session_id: str | None
    event_count: int
    checks: list
    warnings: list = field(default_factory=list)
    head_hash: str | None = None  # hash of the last line, or None if it cannot be computed

    @property
    def passed(self) -> bool:
        """True if no check failed. Checks not in v0.1 don't count."""
        return all(c.status != "fail" for c in self.checks)


def format_report(report: Report) -> str:
    """The report as plain text, one line per check."""
    lines = [f"Verifying {report.path}"]
    if report.session_id:
        lines.append(f"Session {report.session_id}, {report.event_count} events")
    for c in report.checks:
        label = {"pass": "PASS", "fail": "FAIL", "not run": "----"}[c.status]
        text = f"  [{label}] {c.number}. {c.name}"
        if c.note:
            text += f" ({c.note})"
        lines.append(text)
        for problem in c.problems[:MAX_PROBLEMS_SHOWN]:
            lines.append(f"         - {problem}")
        if len(c.problems) > MAX_PROBLEMS_SHOWN:
            lines.append(f"         ... and {len(c.problems) - MAX_PROBLEMS_SHOWN} more")
    for warning in report.warnings:
        lines.append(f"  warning: {warning}")
    if report.head_hash:
        lines.append(f"Head hash: {report.head_hash}")
    lines.append("Result: " + ("PASS" if report.passed else "FAIL"))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Reading the file
# ---------------------------------------------------------------------------


class _DuplicateKey(ValueError):
    pass


def _no_duplicate_keys(pairs):
    # Plain JSON reading silently keeps the last of two identical keys, which
    # would let an edited line show one value to us and another to a different
    # reader. Treat duplicates as an error.
    result = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKey(f"duplicate key {key!r}")
        result[key] = value
    return result


def _read_records(path) -> tuple:
    """Return (records, problems). records holds (line_number, value) for each
    line that parsed; problems lists lines that did not."""
    with open(path, "rb") as f:
        raw = f.read()
    lines = raw.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()  # the newline at the end of the last line
    records, problems = [], []
    for number, line in enumerate(lines, start=1):
        try:
            value = json.loads(line.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
        except (UnicodeDecodeError, ValueError) as exc:
            problems.append(f"line {number}: not valid JSON ({exc})")
            continue
        records.append((number, value))
    return records, problems


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


def verify_file(path, declared_profile: Profile | None = None, expected_head: str | None = None) -> Report:
    """Run every v0.1 check on a session file and return a Report.

    declared_profile, if given, is the profile the deployer declared
    separately (1.05.A); check 7 then also confirms the session used it.

    expected_head, if given, is the head hash saved when the session ended;
    check 3 then also confirms the file still ends at exactly that hash.
    """
    if expected_head is not None and not is_hash(expected_head):
        raise ValueError("expected_head must look like sha256:<64 hex>")
    records, read_problems = _read_records(path)
    if not records:
        failed = CheckResult(1, "Schema", "fail", read_problems or ["the file is empty"])
        rest =[CheckResult(n, name, "not run", note="no records to check")
                for n, name in ((2, "Sequence"), (3, "Hash chain"), (6, "Limit checks"), (7, "Profile"))]
        return Report(str(path), None, 0, [failed, *rest, *_not_in_v01()])

    session_line, session = records[0]
    events = [(n, e) for n, e in records[1:]]
    warnings = []

    profile, profile_problem = _profile_from_events(events)

    chain, head_hash = _check_hash_chain(session, events, expected_head)
    checks = [
        _check_schema(session_line, session, events, read_problems, warnings),
        _check_sequence(events),
        chain,
        *_not_in_v01(),
        _check_limits(session, events, profile, profile_problem),
        _check_profile(session, profile, profile_problem, declared_profile),
    ]
    checks.sort(key=lambda c: c.number)
    session_id = session.get("session_id") if isinstance(session, dict) else None
    return Report(str(path), session_id, len(events), checks, warnings, head_hash)


def _not_in_v01() -> list:
    return [
        CheckResult(4, "Signatures", "not run", note="not in v0.1"),
        CheckResult(5, "Anchors", "not run", note="not in v0.1"),
    ]


def _profile_from_events(events) -> tuple:
    """The profile recorded in session.start, or (None, reason)."""
    if not events or not isinstance(events[0][1], dict) or events[0][1].get("event_type") != "session.start":
        return None, "the first event is not session.start"
    payload = events[0][1].get("payload")
    if not isinstance(payload, dict) or not isinstance(payload.get("profile"), dict):
        return None, "session.start has no profile"
    try:
        return Profile.from_dict(payload["profile"]), None
    except (KeyError, TypeError, ValueError) as exc:
        return None, f"the profile in session.start cannot be read: {exc}"


# -- 1. Schema ----------------------------------------------------------------------


def _check_schema(session_line, session, events, read_problems, warnings) -> CheckResult:
    problems = list(read_problems)
    problems += [f"line {session_line} (session record): {p}" for p in _session_problems(session)]

    session_id = session.get("session_id") if isinstance(session, dict) else None
    ended_at = None
    for index, (line, event) in enumerate(events):
        where = f"line {line}"
        event_problems = _event_problems(event)
        problems += [f"{where}: {p}" for p in event_problems]
        if not isinstance(event, dict):
            continue
        if session_id and event.get("session_id") != session_id:
            problems.append(f"{where}: session_id does not match the session record")
        event_type = event.get("event_type")
        if index == 0 and event_type != "session.start":
            problems.append(f"{where}: the first event must be session.start")
        if index > 0 and event_type == "session.start":
            problems.append(f"{where}: session.start may only be the first event")
        if ended_at is not None:
            problems.append(f"{where}: event recorded after session.end")
        if event_type == "session.end":
            ended_at = line
        if index == 0 and event_type == "session.start" and isinstance(session, dict):
            payload = event.get("payload") if isinstance(event.get("payload"), dict) else {}
            if payload.get("authorization") != session.get("authorization"):
                problems.append(f"{where}: the authorization in session.start differs from the session record")

    if ended_at is None:
        warnings.append("no session.end event: the session is still running, crashed, or the file was cut short")
    return CheckResult(1, "Schema", "fail" if problems else "pass", problems)


def _session_problems(session) -> list:
    if not isinstance(session, dict):
        return ["not a JSON object"]
    problems = _field_set_problems(session, SESSION_REQUIRED, SESSION_ALLOWED)
    if "spec_version" in session and not _is_version(session["spec_version"]):
        problems.append("spec_version must look like 0.1.0")
    for name in ("session_id", "profile_id"):
        if name in session and not is_uuid7(session[name]):
            problems.append(f"{name} must be a UUIDv7")
    if "parent_session_id" in session and not is_uuid7(session["parent_session_id"]):
        problems.append("parent_session_id must be a UUIDv7")
    for name in ("principal_id", "deployer_id"):
        if name in session and not (isinstance(session[name], str) and session[name].strip()):
            problems.append(f"{name} must be a non-empty string")
    if "started_at" in session and not is_timestamp(session["started_at"]):
        problems.append("started_at must be an RFC 3339 UTC millisecond timestamp")
    if "ended_at" in session and session["ended_at"] is not None:
        problems.append("ended_at must be null in the session record (the end time is in session.end)")
    if "authorization" in session:
        try:
            Authorization.from_dict(session["authorization"])
        except (KeyError, TypeError, ValueError, RecorderError) as exc:
            problems.append(f"authorization is not valid: {exc}")
    return problems


def _event_problems(event) -> list:
    """Appendix D envelope schema, plus the payload rules the recorder enforces."""
    if not isinstance(event, dict):
        return ["not a JSON object"]
    problems = _field_set_problems(event, EVENT_REQUIRED, EVENT_ALLOWED)
    if "spec_version" in event and not _is_version(event["spec_version"]):
        problems.append("spec_version must look like 0.1.0")
    for name in ("event_id", "session_id"):
        if name in event and not is_uuid7(event[name]):
            problems.append(f"{name} must be a UUIDv7")
    seq = event.get("seq")
    if "seq" in event and (isinstance(seq, bool) or not isinstance(seq, int) or seq < 0):
        problems.append("seq must be a whole number, 0 or more")
    if "timestamp" in event and not is_timestamp(event["timestamp"]):
        problems.append("timestamp must be an RFC 3339 UTC millisecond timestamp")
    if "event_type" in event and event["event_type"] not in EVENT_TYPES:
        problems.append(f"unknown event_type {event['event_type']!r}")
    if "actor" in event and event["actor"] not in ACTORS:
        problems.append(f"unknown actor {event['actor']!r}")
    for name in ("prev_hash", "payload_hash"):
        if name in event and not is_hash(event[name]):
            problems.append(f"{name} must look like sha256:<64 hex>")
    if "signature" in event and not (isinstance(event["signature"], str)
                                     and event["signature"].startswith("ed25519:")):
        problems.append("signature must start with ed25519:")
    payload = event.get("payload")
    if "payload" in event and not isinstance(payload, dict):
        problems.append("payload must be a JSON object")
        return problems

    event_type = event.get("event_type")
    if event_type == "limit.check" and isinstance(payload, dict):
        if not isinstance(payload.get("limit_id"), str):
            problems.append("limit.check payload needs a limit_id")
        if payload.get("result") not in LIMIT_RESULTS:
            problems.append(f"limit.check result must be one of {LIMIT_RESULTS}")
    if event_type == "approval.decision" and isinstance(payload, dict):
        if event.get("actor") != "human":
            problems.append("approval.decision must have actor 'human'")
        if payload.get("decision") not in APPROVAL_DECISIONS:
            problems.append(f"approval.decision decision must be one of {APPROVAL_DECISIONS}")
    return problems


def _field_set_problems(record: dict, required, allowed) -> list:
    problems = [f"missing field {name!r}" for name in required if name not in record]
    problems += [f"unexpected field {name!r}" for name in record if name not in allowed]
    return problems


def _is_version(value) -> bool:
    return isinstance(value, str) and bool(_VERSION_RE.match(value))


# -- 2. Sequence ----------------------------------------------------------------------


def _check_sequence(events) -> CheckResult:
    problems = []
    expected = 0
    for line, event in events:
        seq = event.get("seq") if isinstance(event, dict) else None
        if isinstance(seq, bool) or not isinstance(seq, int):
            problems.append(f"line {line}: no usable seq")
            expected += 1
            continue
        if seq < expected:
            problems.append(f"line {line}: seq {seq} repeats or goes backwards (expected {expected})")
            continue
        if seq > expected:
            missing = f"{expected}" if seq == expected + 1 else f"{expected}-{seq - 1}"
            problems.append(f"line {line}: gap, seq {missing} missing (found {seq})")
        expected = seq + 1
    if not events:
        problems.append("the file has no events")
    note = f"seq 0-{len(events) - 1}" if events and not problems else ""
    return CheckResult(2, "Sequence", "fail" if problems else "pass", problems, note)


# -- 3. Hash chain --------------------------------------------------------------------


def _check_hash_chain(session, events, expected_head) -> tuple:
    """Returns (CheckResult, head hash or None)."""
    problems = []
    try:
        previous = hash_object(session)
        previous_line = "the session record"
    except FormatError as exc:
        problems.append(f"line 1: the session record cannot be hashed ({exc})")
        previous, previous_line = None, None

    for line, event in events:
        if not isinstance(event, dict):
            previous = None
            continue
        if "payload" in event:
            try:
                if hash_object(event["payload"]) != event.get("payload_hash"):
                    problems.append(f"line {line}: payload_hash does not match the payload (payload changed)")
            except FormatError as exc:
                problems.append(f"line {line}: payload cannot be hashed ({exc})")
        if previous is not None and event.get("prev_hash") != previous:
            problems.append(f"line {line}: prev_hash does not match {previous_line} (it was changed or removed)")
        try:
            previous = event_hash(event)
            previous_line = f"line {line}"
        except FormatError as exc:
            problems.append(f"line {line}: event cannot be hashed ({exc})")
            previous = None

    # A line that couldn't be hashed leaves the head unknown.
    head = previous if (not events or isinstance(events[-1][1], dict)) else None
    note = ""
    if expected_head is not None:
        if head != expected_head:
            problems.append(f"the file ends at head hash {head}, but the saved head hash is {expected_head} "
                            "(the file was changed after the session ended)")
        else:
            note = "ends at the expected head hash"
    return CheckResult(3, "Hash chain", "fail" if problems else "pass", problems, note), head


# -- 6. Limit checks before commitments and payments ------------------------------------


def _check_limits(session, events, profile, profile_problem) -> CheckResult:
    name = "Limit checks before commitments and payments"
    if profile is None:
        return CheckResult(6, name, "fail", [f"cannot run: {profile_problem}"])
    try:
        authorization = Authorization.from_dict(session["authorization"])
    except (KeyError, TypeError, ValueError, RecorderError) as exc:
        return CheckResult(6, name, "fail", [f"cannot run: the session authorization is not valid ({exc})"])

    ledger = ClearanceLedger(authorization.expires_at)
    by_id = {}  # event_id -> event, for events seen so far
    paid_before = Decimal("0")  # our side's payments so far, for max_spend checks
    problems = []
    guarded_count = 0

    for line, event in events:
        if not isinstance(event, dict) or not isinstance(event.get("payload"), dict):
            continue
        event_type, actor, payload = event.get("event_type"), event.get("actor"), event["payload"]
        where = f"line {line} (seq {event.get('seq')})"

        if event_type == "limit.check":
            for p in _honest_check_problems(event, profile, authorization, paid_before):
                problems.append(f"{where}: {p}")

        if event_type == "approval.decision":
            check = by_id.get(payload.get("limit_check_event_id"))
            if check is None or check.get("event_type") != "limit.check":
                problems.append(f"{where}: approval.decision does not name an earlier limit.check")

        if event_type in ("commitment", "payment"):
            for p in ledger.problems(event_type, actor, payload, event.get("timestamp", "")):
                problems.append(f"{where}: {p}")
            if ledger.is_guarded(event_type, actor, payload):
                guarded_count += 1
                for p in _required_check_problems(event, by_id, profile):
                    problems.append(f"{where}: {p}")
                if event_type == "payment":
                    try:
                        paid_before += Amount.from_dict(payload).as_decimal()
                    except (KeyError, TypeError, ValueError):
                        problems.append(f"{where}: payment amount or currency is not valid")

        ledger.observe(event)
        if isinstance(event.get("event_id"), str):
            by_id[event["event_id"]] = event

    note = f"{guarded_count} commitments and payments checked"
    return CheckResult(6, name, "fail" if problems else "pass", problems, note)


def _action_of(event) -> str:
    payload = event["payload"]
    return payload.get("kind") if event["event_type"] == "commitment" else "payment"


def _action_amount(event) -> Amount:
    """The amount a guarded commitment or payment commits or moves."""
    payload = event["payload"]
    if event["event_type"] == "payment":
        return Amount.from_dict(payload)
    if payload.get("kind") in NO_OBLIGATION_KINDS:
        return Amount.from_dict(payload["fee"])
    return terms_total(payload.get("terms"))


def _required_check_problems(event, by_id, profile) -> list:
    """Were the checks this action needs all present, for the right amount?"""
    action = _action_of(event)
    try:
        amount = _action_amount(event)
    except (KeyError, TypeError, ValueError, LimitsError) as exc:
        return [f"cannot tell what amount this {action} is for: {exc}"]

    entries = event["payload"].get("limits_checked")
    referenced = []
    for entry in entries if isinstance(entries, list) else []:
        check = by_id.get(entry.get("event_id")) if isinstance(entry, dict) else None
        if check is not None and check.get("event_type") == "limit.check":
            referenced.append(check)

    problems = []
    if action in ("offer", "counteroffer", "acceptance", "rejection", "withdrawal", "payment"):
        present = {c["payload"].get("limit_id") for c in referenced}
        for limit_id in required_limit_ids(profile, action):
            if limit_id not in present:
                problems.append(f"{action} has no check of required limit {limit_id!r}")
    else:
        problems.append(f"unknown commitment kind {action!r}")

    for check in referenced:
        p = check["payload"]
        if p.get("limit_id") == AUTH_EXPIRES_AT:
            continue
        if p.get("currency") != amount.currency or not _same_amount(p.get("value_tested"), amount.amount):
            problems.append(f"the check of {p.get('limit_id')!r} tested {p.get('value_tested')} {p.get('currency')}, "
                            f"but this {action} is for {amount.amount} {amount.currency}")
    return problems


def _honest_check_problems(event, profile, authorization, paid_before) -> list:
    """Does a recorded limit.check say what the profile's limits really give?"""
    p = event["payload"]
    limit_id = p.get("limit_id")
    try:
        if limit_id == AUTH_EXPIRES_AT:
            if p.get("limit_value") != authorization.expires_at:
                return ["expiry check used the wrong expiry time"]
            if not is_timestamp(p.get("value_tested")):
                return ["expiry check has no valid time tested"]
            if not is_timestamp(event.get("timestamp")) or (
                    parse_timestamp(p["value_tested"]) > parse_timestamp(event["timestamp"])):
                return ["expiry check tested a time later than when it was recorded"]
            expected = expiry_result(p["value_tested"], authorization.expires_at)
        elif limit_id == AUTH_MAX_SPEND:
            amount = Amount(p.get("value_tested"), p.get("currency"))
            if (p.get("limit_value"), p.get("limit_currency")) != (
                    authorization.max_spend.amount, authorization.max_spend.currency):
                return ["max_spend check used a different limit than the authorization"]
            if not _same_amount(p.get("paid_before"), format(paid_before, "f")):
                return [f"max_spend check says {p.get('paid_before')} was already paid, "
                        f"but the record shows {format(paid_before, 'f')}"]
            expected = max_spend_result(amount, paid_before, authorization.max_spend)
        else:
            try:
                lim = profile.limit(limit_id)
            except KeyError:
                return [f"limit.check refers to {limit_id!r}, which is not a limit in the profile"]
            if not lim.is_hard:
                return []  # advisory limits are recorded, not enforced (2.01.C)
            if (p.get("limit_value"), p.get("limit_currency")) != (lim.value, lim.unit):
                return [f"check of {limit_id!r} used a different limit value than the profile"]
            expected = money_limit_result(lim, Amount(p.get("value_tested"), p.get("currency")))
    except (FormatError, TypeError, ValueError) as exc:
        return [f"limit.check cannot be re-tested: {exc}"]

    if p.get("result") != expected:
        return [f"check of {limit_id!r} recorded {p.get('result')!r}, but the limits give {expected!r}"]
    return []


def _same_amount(a, b) -> bool:
    try:
        return Decimal(a) == Decimal(b)
    except Exception:
        return False


# -- 7. Profile -----------------------------------------------------------------------


def _check_profile(session, profile, profile_problem, declared_profile) -> CheckResult:
    name = "Profile hash matches the declared profile"
    if profile is None:
        return CheckResult(7, name, "fail", [f"cannot run: {profile_problem}"])
    problems = []
    if not profile.hash_matches():
        problems.append("the profile in session.start does not match its own profile_hash (profile changed)")
    if isinstance(session, dict):
        if session.get("profile_id") != profile.profile_id:
            problems.append("the session record's profile_id differs from the profile in session.start")
        if session.get("deployer_id") != profile.deployer_id:
            problems.append("the session record's deployer_id differs from the profile's")
    note = "checked against the profile in the file only"
    if declared_profile is not None:
        note = "checked against the declared profile too"
        if not declared_profile.hash_matches():
            problems.append("the declared profile does not match its own profile_hash")
        if declared_profile.profile_id != profile.profile_id:
            problems.append("the session used a different profile_id than the declared profile")
        elif declared_profile.profile_hash != profile.profile_hash:
            problems.append("the session's profile differs from the declared profile")
    return CheckResult(7, name, "fail" if problems else "pass", problems, note)
