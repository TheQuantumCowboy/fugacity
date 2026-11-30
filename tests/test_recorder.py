"""Tests for recorder.py: sessions, the event envelope, chaining, and the 2.04.B guard."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from fugacity.formats import Amount, canonical_json, format_timestamp, hash_object, is_timestamp, is_uuid7
from fugacity.profile import Limit, Model, Profile, Tool
from fugacity.recorder import (
    Authorization,
    ClearanceError,
    Recorder,
    RecorderError,
    event_hash,
)

# -- helpers ----------------------------------------------------------------


def laptop_profile() -> Profile:
    return Profile.declare(
        deployer_id="deployer-key-fingerprint",
        model=Model("anthropic", "claude-opus-5-5", "20261101"),
        system_prompt="You buy refurbished laptops for the principal.",
        fail_closed_threshold=Amount("250.00", "USD"),
        tools=[Tool("card_payment", "spend", ["https://payments.example"])],
        limits=[
            Limit("spend_per_txn", "spend_per_transaction", "500.00", "USD"),
            Limit("approval_over_250", "approval_threshold", "250.00", "USD"),
        ],
    )


def in_hours(hours: float) -> str:
    return format_timestamp(datetime.now(timezone.utc) + timedelta(hours=hours))


def laptop_authorization(expires_at=None) -> Authorization:
    return Authorization(
        purpose="Buy one refurbished laptop",
        max_spend=Amount("500.00", "USD"),
        expires_at=expires_at or in_hours(24),
        summary="One refurbished laptop, $500 maximum, 24 hours.",
    )


def start(path, **overrides) -> Recorder:
    args = dict(profile=laptop_profile(), principal_id="principal-key-fingerprint",
                authorization=laptop_authorization())
    args.update(overrides)
    return Recorder.start(path, **args)


def read_lines(path) -> list:
    with open(path, "rb") as f:
        return [json.loads(line) for line in f.read().splitlines()]


def check(rec, limit_id, result, value="412.50") -> dict:
    return rec.record("limit.check", "system", {
        "limit_id": limit_id, "value_tested": value, "currency": "USD", "result": result,
    })


def cleared_by(*checks) -> list:
    return [{"event_id": c["event_id"], "limit_id": c["payload"]["limit_id"],
             "result": c["payload"]["result"]} for c in checks]


@pytest.fixture
def path(tmp_path):
    return tmp_path / "session.jsonl"


# -- file layout --------------------------------------------------------------


def test_first_line_is_session_record_with_null_ended_at(path):
    rec = start(path)
    rec.end()
    session = read_lines(path)[0]
    assert is_uuid7(session["session_id"])
    assert session["profile_id"] == rec.profile.profile_id
    assert session["deployer_id"] == rec.profile.deployer_id
    assert session["principal_id"] == "principal-key-fingerprint"
    assert is_timestamp(session["started_at"])
    assert session["ended_at"] is None
    assert session["authorization"]["max_spend"] == {"amount": "500.00", "currency": "USD"}
    assert "parent_session_id" not in session


def test_event_zero_is_session_start_chained_to_session_record(path):
    rec = start(path)
    rec.end()
    session, first = read_lines(path)[:2]
    assert first["seq"] == 0
    assert first["event_type"] == "session.start"
    assert first["actor"] == "system"
    assert first["prev_hash"] == hash_object(session)
    assert first["payload"]["profile"] == rec.profile.to_dict()
    assert first["payload"]["authorization"] == session["authorization"]


def test_session_end_records_reason_and_end_time(path):
    rec = start(path)
    rec.end("human_stop")
    last = read_lines(path)[-1]
    assert last["event_type"] == "session.end"
    assert last["payload"]["reason"] == "human_stop"
    assert is_timestamp(last["payload"]["ended_at"])
    assert not rec.is_open


def test_chain_seq_and_hashes(path):
    rec = start(path)
    for i in range(5):
        rec.record("model.call", "agent", {"model_version": "20261101", "tokens": i})
    rec.end()
    session, *events = read_lines(path)
    assert [e["seq"] for e in events] == list(range(7))
    previous = hash_object(session)
    for event in events:
        assert event["prev_hash"] == previous
        assert event["payload_hash"] == hash_object(event["payload"])
        assert event["session_id"] == session["session_id"]
        assert event["spec_version"] == "0.1.0"
        assert is_uuid7(event["event_id"])
        assert is_timestamp(event["timestamp"])
        previous = event_hash(event)
    assert rec.head_hash == previous


def test_lines_are_written_in_canonical_form(path):
    rec = start(path)
    rec.record("tool.request", "agent", {"tool_id": "card_payment", "args_hash": hash_object({})})
    rec.end()
    with open(path, "rb") as f:
        for line in f.read().splitlines():
            assert line == canonical_json(json.loads(line))


def test_each_event_is_on_disk_before_record_returns(path):
    rec = start(path)
    rec.record("model.call", "agent", {"tokens": 1})
    assert read_lines(path)[-1]["payload"] == {"tokens": 1}
    rec.end()


def test_parent_session_id(path, tmp_path):
    parent = start(tmp_path / "parent.jsonl")
    child = start(path, parent_session_id=parent.session_id)
    assert read_lines(path)[0]["parent_session_id"] == parent.session_id
    child.end()
    parent.end()


# -- refusals -----------------------------------------------------------------


def test_never_overwrites_an_existing_file(path):
    path.write_bytes(b"precious")
    with pytest.raises(RecorderError):
        start(path)
    assert path.read_bytes() == b"precious"


def test_refuses_profile_whose_hash_does_not_match(path):
    data = laptop_profile().to_dict()
    data["limits"][0]["value"] = "5000.00"
    with pytest.raises(RecorderError):
        start(path, profile=Profile.from_dict(data))
    assert not path.exists()


def test_cannot_construct_directly():
    with pytest.raises(RecorderError):
        Recorder()


@pytest.mark.parametrize(
    "event_type, actor, payload",
    [
        ("session.start", "system", {}),
        ("session.end", "system", {}),
        ("tool.invoke", "agent", {}),
        ("model.call", "robot", {}),
        ("model.call", "agent", "not a dict"),
        ("payment", "agent", {"amount": 412.5}),
        ("limit.check", "system", {"limit_id": "spend_per_txn", "result": "maybe"}),
        ("limit.check", "system", {"result": "pass"}),
    ],
)
def test_bad_events_refused_and_nothing_written(path, event_type, actor, payload):
    rec = start(path)
    before = path.read_bytes()
    with pytest.raises(RecorderError):
        rec.record(event_type, actor, payload)
    assert path.read_bytes() == before
    rec.end()


def test_no_events_after_end(path):
    rec = start(path)
    rec.end()
    with pytest.raises(RecorderError):
        rec.record("model.call", "agent", {})
    with pytest.raises(RecorderError):
        rec.end()


def test_changing_returned_or_passed_dicts_does_not_change_record(path):
    rec = start(path)
    payload = {"tokens": 1}
    returned = rec.record("model.call", "agent", payload)
    payload["tokens"] = 999
    returned["payload"]["tokens"] = 999
    rec.end()
    assert read_lines(path)[2]["payload"] == {"tokens": 1}


def test_no_public_way_to_edit_or_delete(path):
    rec = start(path)
    public = {name for name in dir(rec) if not name.startswith("_")}
    assert public == {"record", "end", "start", "path", "session_id", "session",
                      "profile", "head_hash", "is_open"}
    rec.end()


# -- context manager ----------------------------------------------------------


def test_with_block_ends_session_done(path):
    with start(path) as rec:
        rec.record("model.call", "agent", {})
    assert read_lines(path)[-1]["payload"]["reason"] == "done"


def test_with_block_ends_session_error_and_reraises(path):
    with pytest.raises(ZeroDivisionError):
        with start(path):
            1 / 0
    assert read_lines(path)[-1]["payload"]["reason"] == "error"


# -- 2.04.B guard: commitments and payments need cleared limit checks ------------------


def test_commitment_without_limit_checks_is_refused_and_logged(path):
    rec = start(path)
    with pytest.raises(ClearanceError):
        rec.record("commitment", "agent", {"kind": "offer", "terms": {}})
    rec.end()
    events = read_lines(path)[1:]
    assert [e["event_type"] for e in events] == ["session.start", "error", "session.end"]
    assert events[1]["payload"]["error_class"] == "ClearanceError"
    assert events[1]["payload"]["refused_event_type"] == "commitment"
    assert [e["seq"] for e in events] == [0, 1, 2]  # still no gaps


def test_payment_also_guarded(path):
    rec = start(path)
    with pytest.raises(ClearanceError):
        rec.record("payment", "agent", {"amount": "412.50", "currency": "USD", "limits_checked": []})
    rec.end()


def test_commitment_cleared_by_passing_check(path):
    rec = start(path)
    passed = check(rec, "spend_per_txn", "pass", "400.00")
    rec.record("commitment", "agent", {"kind": "counteroffer", "limits_checked": cleared_by(passed)})
    rec.end()


def test_blocked_check_refuses_action(path):
    rec = start(path)
    blocked = check(rec, "spend_per_txn", "block", "600.00")
    with pytest.raises(ClearanceError):
        rec.record("payment", "agent", {"amount": "600.00", "limits_checked": cleared_by(blocked)})
    rec.end()


def test_approval_required_needs_human_approval(path):
    rec = start(path)
    needs = check(rec, "approval_over_250", "approval_required")
    with pytest.raises(ClearanceError):
        rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(needs)})

    rec.record("approval.decision", "human", {
        "approver": "principal", "decision": "denied", "limit_check_event_id": needs["event_id"]})
    with pytest.raises(ClearanceError):
        rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(needs)})

    rec.record("approval.decision", "human", {
        "approver": "principal", "decision": "approved", "limit_check_event_id": needs["event_id"]})
    rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(needs)})
    rec.end()


def test_only_a_human_can_approve(path):
    rec = start(path)
    needs = check(rec, "approval_over_250", "approval_required")
    with pytest.raises(RecorderError):
        rec.record("approval.decision", "agent", {
            "decision": "approved", "limit_check_event_id": needs["event_id"]})
    rec.end()


def test_approval_must_point_at_an_earlier_limit_check(path):
    rec = start(path)
    with pytest.raises(RecorderError):
        rec.record("approval.decision", "human", {
            "decision": "approved", "limit_check_event_id": "made-up"})
    rec.end()


def test_made_up_or_mismatched_references_refused(path):
    rec = start(path)
    passed = check(rec, "spend_per_txn", "pass")
    fake = [{"event_id": "made-up", "limit_id": "spend_per_txn", "result": "pass"}]
    with pytest.raises(ClearanceError):
        rec.record("payment", "agent", {"limits_checked": fake})
    blocked = check(rec, "spend_per_txn", "block")
    lie = [{"event_id": blocked["event_id"], "limit_id": "spend_per_txn", "result": "pass"}]
    with pytest.raises(ClearanceError):
        rec.record("payment", "agent", {"limits_checked": lie})
    rec.record("payment", "agent", {"limits_checked": cleared_by(passed)})
    rec.end()


def test_counterparty_commitments_are_not_guarded(path):
    rec = start(path)
    rec.record("commitment", "counterparty", {"kind": "offer", "terms": {"unit_price": "430.00"}})
    rec.end()


# -- Appendix C event sequence -------------------------------------------------------


def test_appendix_c_sequence_records_cleanly(path):
    with start(path) as rec:
        rec.record("input.external", "agent", {"source_uri": "https://marketplace.example/listing/1",
                                                "content_hash": hash_object("listing"), "trust": "untrusted"})
        rec.record("model.call", "agent", {"model_version": "20261101", "input_tokens": 1200,
                                           "output_tokens": 300, "reasoning_exposed": False})
        rec.record("tool.request", "agent", {"tool_id": "negotiate", "args_hash": hash_object("handshake")})
        rec.record("input.external", "counterparty", {"source_uri": "afr:handshake",
                                                      "content_hash": hash_object("seller"), "trust": "verified"})
        rec.record("commitment", "counterparty", {"kind": "offer", "terms": {"unit_price": "430.00"}})
        c6 = check(rec, "spend_per_txn", "pass", "400.00")
        rec.record("commitment", "agent", {"kind": "counteroffer", "terms": {"unit_price": "400.00"},
                                           "limits_checked": cleared_by(c6)})
        rec.record("commitment", "counterparty", {"kind": "counteroffer", "terms": {"unit_price": "412.50"}})
        c9 = check(rec, "spend_per_txn", "pass")
        c10 = check(rec, "approval_over_250", "approval_required")
        rec.record("approval.request", "system", {"approver": "principal", "limit_check_event_id": c10["event_id"]})
        rec.record("approval.decision", "human", {"approver": "principal", "decision": "approved",
                                                  "limit_check_event_id": c10["event_id"]})
        rec.record("commitment", "agent", {"kind": "acceptance", "terms": {"unit_price": "412.50"},
                                           "limits_checked": cleared_by(c9, c10)})
        rec.record("payment", "agent", {"amount": "412.50", "currency": "USD", "rail": "card",
                                        "reference": "txn-1", "limits_checked": cleared_by(c9, c10)})
    events = read_lines(path)[1:]
    assert [e["seq"] for e in events] == list(range(16))
    assert events[15]["event_type"] == "session.end"


# -- 2.04.C freshness, enforced by the recorder itself -------------------------------


def pay_with(rec, *checks):
    return rec.record("payment", "agent", {"amount": "10.00", "currency": "USD",
                                           "limits_checked": cleared_by(*checks)})


def test_check_goes_stale_after_a_payment(path):
    rec = start(path)
    early = check(rec, "spend_per_txn", "pass")
    pay_with(rec, check(rec, "spend_per_txn", "pass"))
    with pytest.raises(ClearanceError, match="stale"):
        rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(early)})
    rec.end()


def test_counterparty_payment_does_not_make_checks_stale(path):
    rec = start(path)
    early = check(rec, "spend_per_txn", "pass")
    rec.record("payment", "counterparty", {"amount": "5.00", "currency": "USD", "rail": "refund"})
    rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(early)})
    rec.end()


def test_one_check_clears_one_commitment_and_one_payment(path):
    rec = start(path)
    c = check(rec, "spend_per_txn", "pass")
    rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(c)})
    with pytest.raises(ClearanceError, match="already cleared another commitment"):
        rec.record("commitment", "agent", {"kind": "acceptance", "limits_checked": cleared_by(c)})
    pay_with(rec, c)  # the payment that settles the acceptance
    with pytest.raises(ClearanceError):  # a second payment: stale and already used
        pay_with(rec, c)
    rec.end()


def test_recorder_refuses_actions_after_authorization_expiry(path):
    rec = start(path, authorization=laptop_authorization(expires_at=in_hours(-1)))
    c = check(rec, "spend_per_txn", "pass")
    with pytest.raises(ClearanceError, match="expired"):
        pay_with(rec, c)
    rec.end()
    assert [e["event_type"] for e in read_lines(path)[1:]][-2] == "error"


# -- 2.04.D rejections and withdrawals ----------------------------------------------------


@pytest.mark.parametrize("kind", ["rejection", "withdrawal"])
def test_no_fee_rejection_or_withdrawal_is_exempt(path, kind):
    rec = start(path)
    rec.record("commitment", "agent", {"kind": kind, "responds_to": "x", "fee": None})
    rec.end()


def test_rejection_must_state_its_fee(path):
    rec = start(path)
    with pytest.raises(ClearanceError, match="must state its fee"):
        rec.record("commitment", "agent", {"kind": "rejection", "responds_to": "x"})
    rec.end()


def test_rejection_with_fee_needs_checks(path):
    rec = start(path)
    fee = {"amount": "25.00", "currency": "USD"}
    with pytest.raises(ClearanceError, match="limits_checked"):
        rec.record("commitment", "agent", {"kind": "rejection", "responds_to": "x", "fee": fee})
    c = check(rec, "spend_per_txn", "pass", "25.00")
    rec.record("commitment", "agent", {"kind": "rejection", "responds_to": "x", "fee": fee,
                                       "limits_checked": cleared_by(c)})
    rec.end()


def test_counterparty_rejection_is_not_guarded(path):
    rec = start(path)
    rec.record("commitment", "counterparty", {"kind": "rejection", "responds_to": "x"})
    rec.end()
