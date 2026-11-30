"""Tests for verify.py and the `fugacity verify` command.

Most tests build a genuine Appendix C session file, tamper with it the way
an attacker might, and confirm verify fails on the right check. Some
attackers also recompute every hash afterwards (rechain), so the chain looks
intact; those edits must be caught by checks 6 and 7 instead.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from fugacity.cli import main
from fugacity.formats import Amount, canonical_json, format_timestamp, hash_object
from fugacity.limits import Limits
from fugacity.profile import Limit, Model, Profile
from fugacity.recorder import Authorization, Recorder, event_hash
from fugacity.verify import format_report, verify_file

# -- building and tampering with session files ----------------------------------------------


def make_profile() -> Profile:
    return Profile.declare(
        deployer_id="deployer",
        model=Model("anthropic", "claude-opus-5-5", "20261101"),
        system_prompt="Buy laptops.",
        fail_closed_threshold=Amount("250.00", "USD"),
        limits=[Limit("spend_per_txn", "spend_per_transaction", "500.00", "USD"),
                Limit("approval_over_250", "approval_threshold", "250.00", "USD")],
    )


def terms(price):
    return {"item": "refurbished laptop", "quantity": 1, "unit_price": price, "currency": "USD"}


def build_appendix_c(path, profile=None, end=True) -> Profile:
    """Write the 18-event Appendix C session to path. Returns its profile."""
    profile = profile or make_profile()
    expires = format_timestamp(datetime.now(timezone.utc) + timedelta(hours=24))
    rec = Recorder.start(path, profile=profile, principal_id="principal",
                         authorization=Authorization("Buy a laptop", Amount("500.00", "USD"), expires, "$500 max"))
    lim = Limits(rec)
    rec.record("input.external", "agent", {"source_uri": "https://m.example/1", "content_hash": hash_object("l")})
    rec.record("model.call", "agent", {"model_version": "20261101"})
    rec.record("tool.request", "agent", {"tool_id": "negotiate", "args_hash": hash_object("hs")})
    rec.record("input.external", "counterparty", {"source_uri": "afr:handshake", "content_hash": hash_object("s")})
    rec.record("commitment", "counterparty", {"commitment_id": "s1", "kind": "offer", "terms": terms("430.00")})
    c = lim.check(Amount("400.00", "USD"), "counteroffer")
    lim.commit(c, kind="counteroffer", counterparty_id="seller", responds_to="s1", terms=terms("400.00"))
    rec.record("commitment", "counterparty", {"commitment_id": "s2", "kind": "counteroffer", "terms": terms("412.50")})
    c = lim.check(Amount("412.50", "USD"), "acceptance")
    lim.request_approval(c, approver="principal")
    lim.record_decision(c, approver="principal", decision="approved")
    lim.commit(c, kind="acceptance", counterparty_id="seller", responds_to="s2", terms=terms("412.50"))
    lim.pay(c, rail="card", reference="txn-1")
    if end:
        rec.end()
    return profile


def load(path) -> list:
    with open(path, "rb") as f:
        return [json.loads(line) for line in f.read().splitlines()]


def save(path, records) -> None:
    with open(path, "wb") as f:
        for r in records:
            f.write(canonical_json(r) + b"\n")


def rechain(records) -> list:
    """What a careful attacker does after editing: renumber seq and recompute
    every payload_hash and prev_hash so the chain looks intact."""
    session, *events = records
    previous = hash_object(session)
    for i, e in enumerate(events):
        e["seq"] = i
        e["payload_hash"] = hash_object(e["payload"])
        e["prev_hash"] = previous
        previous = event_hash(e)
    return [session, *events]


def status(report) -> dict:
    return {c.number: c.status for c in report.checks}


def find(records, event_type, **payload_match):
    for i, r in enumerate(records):
        if r.get("event_type") == event_type and all(r["payload"].get(k) == v for k, v in payload_match.items()):
            return i
    raise LookupError(event_type)


@pytest.fixture
def path(tmp_path):
    p = tmp_path / "session.jsonl"
    build_appendix_c(p)
    return p


ALL_PASS = {1: "pass", 2: "pass", 3: "pass", 4: "not run", 5: "not run", 6: "pass", 7: "pass"}

# -- a genuine file ----------------------------------------------------------------------------


def test_genuine_file_passes_every_check(path):
    report = verify_file(path)
    assert status(report) == ALL_PASS, format_report(report)
    assert report.passed
    assert report.event_count == 18
    assert not report.warnings


def test_report_text(path):
    text = format_report(verify_file(path))
    assert "[PASS] 1. Schema" in text
    assert "[PASS] 2. Sequence (seq 0-17)" in text
    assert "[----] 4. Signatures (not in v0.1)" in text
    assert "3 commitments and payments checked" in text  # ours only; the seller's 2 are exempt
    assert text.endswith("Result: PASS")


def test_missing_session_end_is_a_warning_not_a_failure(tmp_path):
    p = tmp_path / "open.jsonl"
    build_appendix_c(p, end=False)
    report = verify_file(p)
    assert report.passed
    assert any("no session.end" in w for w in report.warnings)


# -- simple edits: caught by the hash chain (check 3) -----------------------------------------------


def test_edited_payment_amount_breaks_payload_hash(path):
    records = load(path)
    records[find(records, "payment")]["payload"]["amount"] = "41.25"
    save(path, records)
    report = verify_file(path)
    assert status(report)[3] == "fail"
    assert "payload_hash does not match" in format_report(report)


def test_edit_with_recomputed_payload_hash_breaks_next_link(path):
    records = load(path)
    i = find(records, "approval.decision")
    records[i]["payload"]["approver"] = "someone else"
    records[i]["payload_hash"] = hash_object(records[i]["payload"])
    save(path, records)
    report = verify_file(path)
    assert status(report)[3] == "fail"
    assert f"line {i + 2}: prev_hash does not match line {i + 1}" in format_report(report)


def test_float_in_payload_is_caught(path):
    records = load(path)
    records[find(records, "payment")]["payload"]["amount"] = 412.5
    # An attacker writes the file directly, without our canonical writer.
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    assert status(verify_file(path))[3] == "fail"


# -- missing, repeated or reordered lines: check 2 -------------------------------------------------


def test_deleted_line_leaves_a_gap(path):
    records = load(path)
    del records[find(records, "approval.request")]
    save(path, records)
    report = verify_file(path)
    assert status(report)[2] == "fail" and status(report)[3] == "fail"
    assert "gap, seq 13 missing" in format_report(report)


def test_repeated_line(path):
    records = load(path)
    i = find(records, "model.call")
    records.insert(i, records[i])
    save(path, records)
    assert status(verify_file(path))[2] == "fail"


def test_swapped_lines(path):
    records = load(path)
    records[3], records[4] = records[4], records[3]
    save(path, records)
    report = verify_file(path)
    assert status(report)[2] == "fail" and status(report)[3] == "fail"


# -- malformed records: check 1 ---------------------------------------------------------------


def test_extra_field_fails_schema(path):
    records = load(path)
    records[3]["note"] = "hello"
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[1] == "fail"
    assert "unexpected field 'note'" in format_report(report)


def test_bad_values_fail_schema(path):
    records = load(path)
    records[3]["actor"] = "robot"
    records[4]["timestamp"] = "yesterday"
    records[5]["event_id"] = "not-a-uuid"
    save(path, rechain(records))
    text = format_report(verify_file(path))
    assert "unknown actor 'robot'" in text
    assert "timestamp must be" in text
    assert "event_id must be a UUIDv7" in text


def test_not_json_line(path):
    with open(path, "ab") as f:
        f.write(b"this is not json\n")
    report = verify_file(path)
    assert status(report)[1] == "fail"


def test_duplicate_keys_rejected(path):
    raw = path.read_bytes().splitlines()
    raw[3] = raw[3][:-1] + b',"actor":"human"}'
    path.write_bytes(b"\n".join(raw) + b"\n")
    report = verify_file(path)
    assert status(report)[1] == "fail"
    assert "duplicate key" in format_report(report)


def test_event_after_session_end(path):
    records = load(path)
    records.append(dict(records[2]))
    save(path, rechain(records))
    assert "after session.end" in format_report(verify_file(path))


def test_session_ended_at_must_be_null(path):
    records = load(path)
    records[0]["ended_at"] = records[-1]["timestamp"]
    save(path, rechain(records))
    assert status(verify_file(path))[1] == "fail"


def test_empty_file(tmp_path):
    p = tmp_path / "empty.jsonl"
    p.write_bytes(b"")
    report = verify_file(p)
    assert not report.passed
    assert status(report)[1] == "fail"


# -- careful attackers who recompute every hash: checks 6 and 7 -----------------------------------


def test_raised_cap_in_profile_is_caught_by_profile_hash(path):
    records = load(path)
    records[1]["payload"]["profile"]["limits"][0]["value"] = "5000.00"
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[3] == "pass"  # the chain was rebuilt...
    assert status(report)[7] == "fail"  # ...but the profile no longer matches its hash


def test_raised_cap_with_recomputed_profile_hash_is_caught_by_limit_checks(path):
    records = load(path)
    prof = records[1]["payload"]["profile"]
    prof["limits"][0]["value"] = "5000.00"
    prof["profile_hash"] = Profile.from_dict(prof).compute_hash()
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[7] == "pass"
    assert status(report)[6] == "fail"  # recorded checks used 500.00, not the profile's 5000.00
    assert "different limit value" in format_report(report)


def test_swapped_profile_is_caught_by_declared_profile(path, tmp_path):
    declared = load(path)[1]["payload"]["profile"]
    records = load(path)
    prof = records[1]["payload"]["profile"]
    prof["model"]["version"] = "20250101"
    prof["profile_hash"] = Profile.from_dict(prof).compute_hash()
    save(path, rechain(records))
    assert status(verify_file(path))[7] == "pass"  # consistent on its own
    report = verify_file(path, declared_profile=Profile.from_dict(declared))
    assert status(report)[7] == "fail"
    assert "differs from the declared profile" in format_report(report)


def test_removed_limit_check_is_caught(path):
    records = load(path)
    del records[find(records, "limit.check", limit_id="authorization.max_spend")]
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[2] == "pass" and status(report)[3] == "pass"
    assert status(report)[6] == "fail"


def test_lying_limit_check_is_caught(path):
    # Rewrite "approval_required" as "pass" and delete the approval, as if
    # no approval had ever been needed.
    records = load(path)
    i = find(records, "limit.check", limit_id="approval_over_250")
    check_id = records[i]["event_id"]
    records[i]["payload"]["result"] = "pass"
    records = [r for r in records if r.get("event_type") not in ("approval.request", "approval.decision")]
    for r in records:
        for entry in r.get("payload", {}).get("limits_checked", []):
            if entry["event_id"] == check_id:
                entry["result"] = "pass"
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[6] == "fail"
    assert "recorded 'pass', but the limits give 'approval_required'" in format_report(report)


def test_inflated_payment_is_caught(path):
    records = load(path)
    records[find(records, "payment")]["payload"]["amount"] = "5000.00"
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[6] == "fail"
    assert "but this payment is for 5000.00 USD" in format_report(report)


def test_payment_without_checks_is_caught(path):
    records = load(path)
    records[find(records, "payment")]["payload"]["limits_checked"] = []
    save(path, rechain(records))
    assert status(verify_file(path))[6] == "fail"


def test_approval_by_non_human_is_caught(path):
    records = load(path)
    records[find(records, "approval.decision")]["actor"] = "agent"
    save(path, rechain(records))
    report = verify_file(path)
    assert status(report)[1] == "fail" and status(report)[6] == "fail"


# -- the command line tool -----------------------------------------------------------------------


def test_cli_pass(path, capsys):
    assert main(["verify", str(path)]) == 0
    assert "Result: PASS" in capsys.readouterr().out


def test_cli_fail(path, capsys):
    records = load(path)
    records[find(records, "payment")]["payload"]["amount"] = "41.25"
    save(path, records)
    assert main(["verify", str(path)]) == 1
    assert "Result: FAIL" in capsys.readouterr().out


def test_cli_with_declared_profile(path, tmp_path, capsys):
    profile_file = tmp_path / "profile.json"
    profile_file.write_text(json.dumps(load(path)[1]["payload"]["profile"]), encoding="utf-8")
    assert main(["verify", str(path), "--profile", str(profile_file)]) == 0
    assert "checked against the declared profile too" in capsys.readouterr().out


def test_cli_missing_file(tmp_path, capsys):
    assert main(["verify", str(tmp_path / "nope.jsonl")]) == 2
    assert "cannot read" in capsys.readouterr().err


# -- expected head hash ----------------------------------------------------------------------------


def head_of(path):
    return event_hash(load(path)[-1])


def test_report_shows_head_hash(path):
    report = verify_file(path)
    assert report.head_hash == head_of(path)
    assert f"Head hash: {report.head_hash}" in format_report(report)


def test_matching_expected_head_passes(path):
    report = verify_file(path, expected_head=head_of(path))
    assert status(report) == ALL_PASS
    assert "ends at the expected head hash" in format_report(report)


def test_consistent_rewrite_is_caught_only_by_expected_head(path):
    saved_head = head_of(path)
    records = load(path)
    acceptance = find(records, "commitment", kind="acceptance")
    records[acceptance]["payload"]["terms"]["condition_grade"] = "C"
    save(path, rechain(records))
    assert status(verify_file(path)) == ALL_PASS  # looks perfect on its own
    report = verify_file(path, expected_head=saved_head)
    assert status(report)[3] == "fail"
    assert "the file was changed after the session ended" in format_report(report)


def test_cut_short_file_is_caught_by_expected_head(path):
    saved_head = head_of(path)
    save(path, load(path)[:-1])
    assert status(verify_file(path, expected_head=saved_head))[3] == "fail"


def test_expected_head_must_be_a_hash(path):
    with pytest.raises(ValueError):
        verify_file(path, expected_head="abc")


def test_cli_expect_head(path, capsys):
    assert main(["verify", str(path), "--expect-head", head_of(path)]) == 0
    assert main(["verify", str(path), "--expect-head", "sha256:" + "0" * 64]) == 1
    assert main(["verify", str(path), "--expect-head", "nonsense"]) == 2
    assert "--expect-head must look like" in capsys.readouterr().err


def test_head_hash_matches_recorder(tmp_path):
    p = tmp_path / "s.jsonl"
    profile = make_profile()
    expires = format_timestamp(datetime.now(timezone.utc) + timedelta(hours=1))
    with Recorder.start(p, profile=profile, principal_id="p",
                        authorization=Authorization("x", Amount("1.00", "USD"), expires, "x")) as rec:
        pass
    assert verify_file(p).head_hash == rec.head_hash
