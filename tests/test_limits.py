"""Tests for limits.py: hard limits checked in code and recorded as limit.check events."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from fugacity import limits as limits_module
from fugacity.formats import Amount, format_timestamp
from fugacity.limits import LimitBlocked, Limits, LimitsError
from fugacity.profile import Limit, Model, Profile
from fugacity.recorder import Authorization, Recorder

CAP = Limit("spend_per_txn", "spend_per_transaction", "500.00", "USD")
APPROVAL = Limit("approval_over_250", "approval_threshold", "250.00", "USD")


def make_profile(limits=(CAP, APPROVAL)) -> Profile:
    return Profile.declare(
        deployer_id="deployer",
        model=Model("anthropic", "claude-opus-5-5", "20261101"),
        system_prompt="Buy laptops.",
        fail_closed_threshold=Amount("250.00", "USD"),
        limits=limits,
    )


def in_hours(hours: float) -> str:
    return format_timestamp(datetime.now(timezone.utc) + timedelta(hours=hours))


@pytest.fixture
def path(tmp_path):
    return tmp_path / "session.jsonl"


def open_session(path, limits=(CAP, APPROVAL), max_spend="500.00", expires_at=None):
    rec = Recorder.start(
        path,
        profile=make_profile(limits),
        principal_id="principal",
        authorization=Authorization("Buy a laptop", Amount(max_spend, "USD"),
                                    expires_at or in_hours(24), "One laptop, $500 max."),
    )
    return rec, Limits(rec)


def terms(price, quantity=1, currency="USD"):
    return {"item": "refurbished laptop", "quantity": quantity, "unit_price": price,
            "currency": currency, "condition_grade": "A", "deliver_by": "2026-12-03T00:00:00.000Z"}


def events(path):
    with open(path, "rb") as f:
        return [json.loads(line) for line in f.read().splitlines()[1:]]


def results(clearance):
    return {c["payload"]["limit_id"]: c["payload"]["result"] for c in clearance.checks}


# -- which checks run -------------------------------------------------------------------


def test_counteroffer_checks_only_the_cap(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("400.00", "USD"), "counteroffer")
    assert results(c) == {"spend_per_txn": "pass"}
    assert c.cleared
    rec.end()


def test_acceptance_checks_cap_approval_and_authorization(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("412.50", "USD"), "acceptance")
    assert results(c) == {
        "spend_per_txn": "pass",
        "approval_over_250": "approval_required",
        "authorization.max_spend": "pass",
        "authorization.expires_at": "pass",
    }
    assert not c.cleared
    assert len(c.needs_approval) == 1
    rec.end()


def test_every_check_is_recorded_as_limit_check_event(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("100.00", "USD"), "acceptance")
    rec.end()
    recorded = [e for e in events(path) if e["event_type"] == "limit.check"]
    assert [e["event_id"] for e in recorded] == [c["event_id"] for c in c.checks]
    first = recorded[0]["payload"]
    assert first["value_tested"] == "100.00"
    assert first["limit_value"] == "500.00"
    assert first["currency"] == "USD"
    assert recorded[0]["actor"] == "system"


def test_amount_at_limit_passes_and_over_blocks(path):
    rec, lim = open_session(path)
    assert results(lim.check(Amount("500.00", "USD"), "offer")) == {"spend_per_txn": "pass"}
    assert results(lim.check(Amount("500.01", "USD"), "offer")) == {"spend_per_txn": "block"}
    a = lim.check(Amount("250.00", "USD"), "acceptance")
    assert results(a)["approval_over_250"] == "pass"
    assert a.cleared
    rec.end()


def test_currency_mismatch_blocks(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("100.00", "EUR"), "acceptance")
    assert set(results(c).values()) >= {"block"}
    assert results(c)["spend_per_txn"] == "block"
    assert results(c)["authorization.max_spend"] == "block"
    rec.end()


def test_advisory_limits_are_not_checked(path):
    advisory = Limit("cap_advisory", "spend_per_transaction", "1.00", "USD", enforced_by="model")
    rec, lim = open_session(path, limits=(advisory,))
    c = lim.check(Amount("100.00", "USD"), "offer")
    assert c.checks == []
    rec.end()


def test_unsupported_hard_limit_types_refuse_to_start(path):
    rec = Recorder.start(
        path,
        profile=make_profile((CAP, Limit("daily", "spend_per_day", "1000.00", "USD"))),
        principal_id="principal",
        authorization=Authorization("p", Amount("500.00", "USD"), in_hours(1), "s"),
    )
    with pytest.raises(LimitsError, match="daily"):
        Limits(rec)
    rec.end()


def test_unsupported_advisory_limits_are_fine(path):
    rec, lim = open_session(path, limits=(CAP, Limit("laptops", "category_allowlist", ["laptop"],
                                                     enforced_by="model")))
    rec.end()


def test_bad_arguments(path):
    rec, lim = open_session(path)
    with pytest.raises(LimitsError):
        lim.check("412.50", "acceptance")
    with pytest.raises(LimitsError):
        lim.check(Amount("1.00", "USD"), "gift")
    rec.end()


# -- committing --------------------------------------------------------------------------


def test_commit_records_commitment_with_limits_checked(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("400.00", "USD"), "counteroffer")
    event = lim.commit(c, kind="counteroffer", counterparty_id="seller", responds_to="offer-1",
                       terms=terms("400.00"), counterparty_profile_id="seller-profile")
    rec.end()
    p = event["payload"]
    assert event["event_type"] == "commitment" and event["actor"] == "agent"
    assert p["kind"] == "counteroffer"
    assert p["responds_to"] == "offer-1"
    assert p["counterparty_profile_id"] == "seller-profile"
    assert p["limits_checked"] == [{"event_id": c.checks[0]["event_id"], "limit_id": "spend_per_txn",
                                    "result": "pass"}]
    assert p["signatures"] == []


def test_blocked_commit_raises_and_records_nothing_more(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("600.00", "USD"), "offer")
    count = len(events(path))
    with pytest.raises(LimitBlocked):
        lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("600.00"))
    assert len(events(path)) == count  # the block is already on record as a limit.check
    rec.end()


def test_terms_must_match_checked_amount(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("400.00", "USD"), "offer")
    with pytest.raises(LimitsError, match="does not match"):
        lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("5000.00"))
    with pytest.raises(LimitsError, match="does not match"):
        lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("400.00", quantity=2))
    with pytest.raises(LimitsError, match="does not match"):
        lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("400.00", currency="EUR"))
    lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("400"))  # "400" == "400.00"
    rec.end()


def test_quantity_counts_toward_total(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("300.00", "USD"), "offer")
    lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("150.00", quantity=2))
    rec.end()


@pytest.mark.parametrize("bad", [
    {"quantity": 1, "unit_price": 400.0, "currency": "USD"},
    {"quantity": 0, "unit_price": "400.00", "currency": "USD"},
    {"quantity": "1", "unit_price": "400.00", "currency": "USD"},
    {"unit_price": "400.00", "currency": "USD"},
    {"quantity": 1, "unit_price": "400.00"},
])
def test_bad_terms_refused(path, bad):
    rec, lim = open_session(path)
    c = lim.check(Amount("400.00", "USD"), "offer")
    with pytest.raises(LimitsError):
        lim.commit(c, kind="offer", counterparty_id="seller", terms=bad)
    rec.end()


def test_commit_rules(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("400.00", "USD"), "counteroffer")
    with pytest.raises(LimitsError, match="checked for"):
        lim.commit(c, kind="offer", counterparty_id="seller", terms=terms("400.00"))
    with pytest.raises(LimitsError, match="responds_to"):
        lim.commit(c, kind="counteroffer", counterparty_id="seller", terms=terms("400.00"))
    with pytest.raises(LimitsError, match="use decline"):
        lim.commit(c, kind="rejection", counterparty_id="seller", terms=terms("400.00"))
    lim.commit(c, kind="counteroffer", counterparty_id="seller", responds_to="o1", terms=terms("400.00"))
    with pytest.raises(LimitsError, match="already been used"):
        lim.commit(c, kind="counteroffer", counterparty_id="seller", responds_to="o1", terms=terms("400.00"))
    rec.end()


def test_clearance_from_another_session_refused(path, tmp_path):
    rec1, lim1 = open_session(path)
    rec2, lim2 = open_session(tmp_path / "other.jsonl")
    c = lim1.check(Amount("100.00", "USD"), "offer")
    with pytest.raises(LimitsError, match="did not come from"):
        lim2.commit(c, kind="offer", counterparty_id="seller", terms=terms("100.00"))
    rec1.end()
    rec2.end()


# -- approval ---------------------------------------------------------------------------


def test_approval_flow(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("412.50", "USD"), "acceptance")
    with pytest.raises(LimitBlocked):
        lim.commit(c, kind="acceptance", counterparty_id="seller", responds_to="o", terms=terms("412.50"))
    waiting_id = c.needs_approval[0]["event_id"]
    requests = lim.request_approval(c, approver="principal")
    decisions = lim.record_decision(c, approver="principal", decision="approved", reason="fair price")
    assert c.cleared and not c.needs_approval
    lim.commit(c, kind="acceptance", counterparty_id="seller", responds_to="o", terms=terms("412.50"))
    rec.end()
    assert requests[0]["actor"] == "system"
    assert requests[0]["payload"]["limit_check_event_id"] == waiting_id
    assert decisions[0]["actor"] == "human"
    assert decisions[0]["payload"]["limit_check_event_id"] == waiting_id
    assert decisions[0]["payload"]["reason"] == "fair price"


def test_denied_approval_blocks(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("412.50", "USD"), "acceptance")
    lim.request_approval(c, approver="principal")
    lim.record_decision(c, approver="principal", decision="denied")
    assert not c.cleared
    with pytest.raises(LimitBlocked):
        lim.commit(c, kind="acceptance", counterparty_id="seller", responds_to="o", terms=terms("412.50"))
    with pytest.raises(LimitsError, match="nothing waiting"):
        lim.record_decision(c, approver="principal", decision="approved")
    rec.end()


def test_approval_cannot_override_a_block(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("600.00", "USD"), "acceptance")
    lim.record_decision(c, approver="principal", decision="approved")
    assert not c.cleared  # the cap still blocks
    rec.end()


# -- paying ----------------------------------------------------------------------------


def test_acceptance_clearance_pays_once(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("412.50", "USD"), "acceptance")
    lim.record_decision(c, approver="principal", decision="approved")
    acc = lim.commit(c, kind="acceptance", counterparty_id="seller", responds_to="o", terms=terms("412.50"))
    pay = lim.pay(c, rail="card", reference="txn-1")
    assert pay["payload"]["commitment_id"] == acc["payload"]["commitment_id"]
    assert pay["payload"]["amount"] == "412.50"
    assert pay["payload"]["limits_checked"] == acc["payload"]["limits_checked"]
    assert lim.paid_total == Amount("412.50", "USD")
    with pytest.raises(LimitsError, match="already paid"):
        lim.pay(c, rail="card", reference="txn-2")
    rec.end()


def test_counteroffer_clearance_cannot_pay(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("100.00", "USD"), "counteroffer")
    with pytest.raises(LimitsError, match="cannot be used to pay"):
        lim.pay(c, rail="card", reference="t")
    rec.end()


def test_max_spend_counts_earlier_payments(path):
    rec, lim = open_session(path)
    first = lim.check(Amount("200.00", "USD"), "payment")
    lim.pay(first, rail="card", reference="t1")
    second = lim.check(Amount("200.00", "USD"), "payment")
    assert results(second)["authorization.max_spend"] == "pass"
    lim.pay(second, rail="card", reference="t2")
    third = lim.check(Amount("200.00", "USD"), "payment")
    assert results(third)["authorization.max_spend"] == "block"
    with pytest.raises(LimitBlocked):
        lim.pay(third, rail="card", reference="t3")
    rec.end()


def test_stale_clearance_after_other_payment(path):
    rec, lim = open_session(path)
    a = lim.check(Amount("100.00", "USD"), "payment")
    b = lim.check(Amount("100.00", "USD"), "payment")
    lim.pay(a, rail="card", reference="t1")
    with pytest.raises(LimitsError, match="check again"):
        lim.pay(b, rail="card", reference="t2")
    rec.end()


# -- authorization expiry ------------------------------------------------------------------


def test_expired_authorization_blocks(path):
    rec, lim = open_session(path, expires_at=in_hours(-1))
    c = lim.check(Amount("100.00", "USD"), "payment")
    assert results(c)["authorization.expires_at"] == "block"
    with pytest.raises(LimitBlocked):
        lim.pay(c, rail="card", reference="t")
    rec.end()


def test_expiry_between_check_and_action_blocks_and_is_recorded(path, monkeypatch):
    rec, lim = open_session(path, expires_at=in_hours(1))
    c = lim.check(Amount("100.00", "USD"), "payment")
    assert c.cleared

    later = in_hours(2)
    monkeypatch.setattr(limits_module, "now_timestamp", lambda: later)
    with pytest.raises(LimitBlocked, match="expired"):
        lim.pay(c, rail="card", reference="t")
    monkeypatch.undo()
    rec.end()
    last_check = [e for e in events(path) if e["event_type"] == "limit.check"][-1]
    assert last_check["payload"]["limit_id"] == "authorization.expires_at"
    assert last_check["payload"]["value_tested"] == later
    assert last_check["payload"]["result"] == "block"
    assert not any(e["event_type"] == "payment" for e in events(path))


# -- freshness (2.04.C) ----------------------------------------------------------------


def test_acceptance_must_be_recorded_before_its_payment(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("100.00", "USD"), "acceptance")
    with pytest.raises(LimitsError, match="record the acceptance first"):
        lim.pay(c, rail="card", reference="t")
    rec.end()


def test_commitment_checks_go_stale_after_a_payment(path):
    rec, lim = open_session(path)
    accept = lim.check(Amount("100.00", "USD"), "acceptance")
    other = lim.check(Amount("50.00", "USD"), "payment")
    lim.pay(other, rail="card", reference="t1")
    with pytest.raises(LimitsError, match="stale"):
        lim.commit(accept, kind="acceptance", counterparty_id="seller", responds_to="o",
                   terms=terms("100.00"))
    rec.end()


# -- rejections and withdrawals (2.04.D) ---------------------------------------------------


def test_rejection_without_fee_needs_no_checks(path):
    rec, lim = open_session(path)
    event = lim.decline("rejection", responds_to="offer-1", counterparty_id="seller",
                        terms={"reason": "price too high"})
    rec.end()
    p = event["payload"]
    assert p["kind"] == "rejection"
    assert p["fee"] is None
    assert "limits_checked" not in p
    assert p["terms"] == {"reason": "price too high"}
    assert not any(e["event_type"] == "limit.check" for e in events(path))


def test_withdrawal_with_fee_is_checked_like_an_acceptance_and_paid(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("25.00", "USD"), "withdrawal")
    assert set(results(c)) == {"spend_per_txn", "approval_over_250",
                               "authorization.max_spend", "authorization.expires_at"}
    w = lim.decline("withdrawal", responds_to="our-offer", counterparty_id="seller", clearance=c)
    assert w["payload"]["fee"] == {"amount": "25.00", "currency": "USD"}
    assert w["payload"]["limits_checked"] == c.limits_checked()
    fee = lim.pay(c, rail="card", reference="fee-1")
    assert fee["payload"]["commitment_id"] == w["payload"]["commitment_id"]
    assert lim.paid_total == Amount("25.00", "USD")
    rec.end()


def test_large_fee_needs_approval(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("300.00", "USD"), "rejection")
    with pytest.raises(LimitBlocked):
        lim.decline("rejection", responds_to="o", counterparty_id="seller", clearance=c)
    lim.record_decision(c, approver="principal", decision="approved")
    lim.decline("rejection", responds_to="o", counterparty_id="seller", clearance=c)
    rec.end()


def test_fee_over_the_cap_blocks_the_rejection(path):
    rec, lim = open_session(path)
    c = lim.check(Amount("600.00", "USD"), "rejection")
    with pytest.raises(LimitBlocked):
        lim.decline("rejection", responds_to="o", counterparty_id="seller", clearance=c)
    rec.end()


def test_decline_rules(path):
    rec, lim = open_session(path)
    with pytest.raises(LimitsError, match="rejection or a withdrawal"):
        lim.decline("acceptance", responds_to="o", counterparty_id="seller")
    with pytest.raises(LimitsError, match="responds_to"):
        lim.decline("rejection", responds_to="", counterparty_id="seller")
    with pytest.raises(LimitsError, match="counterparty_id"):
        lim.decline("rejection", responds_to="o", counterparty_id="")
    c = lim.check(Amount("10.00", "USD"), "withdrawal")
    with pytest.raises(LimitsError, match="checked for"):
        lim.decline("rejection", responds_to="o", counterparty_id="seller", clearance=c)
    rec.end()


# -- Appendix C, end to end ------------------------------------------------------------------


def test_appendix_c_produces_the_18_events_in_the_spec(path):
    from fugacity.formats import hash_object

    with Recorder.start(
        path,
        profile=make_profile(),
        principal_id="principal",
        authorization=Authorization("Buy one refurbished laptop", Amount("500.00", "USD"),
                                    in_hours(24), "One refurbished laptop, $500 maximum, 24 hours."),
    ) as rec:
        lim = Limits(rec)
        rec.record("input.external", "agent", {"source_uri": "https://marketplace.example/listing/1",
                                                "content_hash": hash_object("listing"), "trust": "untrusted"})
        rec.record("model.call", "agent", {"model_version": "20261101"})
        rec.record("tool.request", "agent", {"tool_id": "negotiate", "args_hash": hash_object("hs")})
        rec.record("input.external", "counterparty", {"source_uri": "afr:handshake",
                                                      "content_hash": hash_object("seller-hs"), "trust": "L3"})
        offer = rec.record("commitment", "counterparty", {"commitment_id": "seller-offer-1", "kind": "offer",
                                                          "terms": terms("430.00")})
        c = lim.check(Amount("400.00", "USD"), "counteroffer")
        ours = lim.commit(c, kind="counteroffer", counterparty_id="seller",
                          responds_to=offer["payload"]["commitment_id"], terms=terms("400.00"))
        rec.record("commitment", "counterparty", {"commitment_id": "seller-counter-1", "kind": "counteroffer",
                                                  "responds_to": ours["payload"]["commitment_id"],
                                                  "terms": terms("412.50")})
        c = lim.check(Amount("412.50", "USD"), "acceptance")
        lim.request_approval(c, approver="principal")
        lim.record_decision(c, approver="principal", decision="approved")
        lim.commit(c, kind="acceptance", counterparty_id="seller", responds_to="seller-counter-1",
                   terms=terms("412.50"))
        lim.pay(c, rail="card", reference="txn-1")

    got = [(e["seq"], e["event_type"], e["actor"]) for e in events(path)]
    assert got == [
        (0, "session.start", "system"),
        (1, "input.external", "agent"),
        (2, "model.call", "agent"),
        (3, "tool.request", "agent"),
        (4, "input.external", "counterparty"),
        (5, "commitment", "counterparty"),
        (6, "limit.check", "system"),
        (7, "commitment", "agent"),
        (8, "commitment", "counterparty"),
        (9, "limit.check", "system"),
        (10, "limit.check", "system"),
        (11, "limit.check", "system"),
        (12, "limit.check", "system"),
        (13, "approval.request", "system"),
        (14, "approval.decision", "human"),
        (15, "commitment", "agent"),
        (16, "payment", "agent"),
        (17, "session.end", "system"),
    ]
    checks = {e["seq"]: (e["payload"]["limit_id"], e["payload"]["result"]) for e in events(path)
              if e["event_type"] == "limit.check"}
    assert checks == {
        6: ("spend_per_txn", "pass"),
        9: ("spend_per_txn", "pass"),
        10: ("approval_over_250", "approval_required"),
        11: ("authorization.max_spend", "pass"),
        12: ("authorization.expires_at", "pass"),
    }
