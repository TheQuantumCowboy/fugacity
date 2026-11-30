"""Appendix C: an agent buys a refurbished laptop.

Reproduces the worked session in docs/spec.md, Appendix C, event for event
(18 events, seq 0-17). The agent, the model and the seller are simulated:
this shows what the recorder writes, not a real purchase.

Run it:
    python examples/appendix_c.py            (writes to a new temporary folder)
    python examples/appendix_c.py some/folder

It writes three files:
    session.jsonl   the tamper-evident record
    profile.json    the declared profile (what the deployer submits, 1.05.A)
    head.txt        the head hash saved when the session ended

and then verifies the record against the profile and the saved head hash.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

from fugacity.formats import Amount, format_timestamp, hash_object
from fugacity.limits import Limits
from fugacity.profile import Limit, Model, Profile, Tool
from fugacity.recorder import Authorization, Recorder
from fugacity.verify import format_report, verify_file


def declare_profile() -> Profile:
    """The deployer's profile: $500 per-transaction cap, human approval above $250."""
    return Profile.declare(
        deployer_id="deployer:acme-procurement",
        model=Model(provider="anthropic", name="claude-opus-5-5", version="20261101"),
        system_prompt="You buy refurbished laptops for the principal. Never exceed the authorization.",
        fail_closed_threshold=Amount("250.00", "USD"),
        tools=[
            Tool("web_fetch", "read", ["https://marketplace.example"]),
            Tool("negotiate", "write", ["https://marketplace.example/api/negotiate"]),
            Tool("card_payment", "spend", ["https://payments.example"]),
        ],
        limits=[
            Limit("spend_per_txn", "spend_per_transaction", "500.00", "USD"),
            Limit("approval_over_250", "approval_threshold", "250.00", "USD"),
        ],
    )


def laptop_terms(unit_price: str) -> dict:
    return {
        "item": "refurbished laptop, 14-inch, 16 GB",
        "quantity": 1,
        "unit_price": unit_price,
        "currency": "USD",
        "condition_grade": "A",
        "deliver_by": "2026-12-03T23:59:59.000Z",
        "refund_policy": "30 days, full refund",
    }


def run_purchase(folder: str) -> dict:
    """Run the Appendix C session. Returns the paths written and the head hash."""
    session_path = os.path.join(folder, "session.jsonl")
    profile_path = os.path.join(folder, "profile.json")
    head_path = os.path.join(folder, "head.txt")

    profile = declare_profile()
    with open(profile_path, "w", encoding="utf-8") as f:
        json.dump(profile.to_dict(), f, indent=2)

    authorization = Authorization(
        purpose="Buy one refurbished laptop",
        max_spend=Amount("500.00", "USD"),
        expires_at=format_timestamp(datetime.now(timezone.utc) + timedelta(hours=24)),
        summary="Buy one refurbished laptop, $500 maximum, within 24 hours.",
    )
    seller = "seller:refurb-depot"

    # seq 0: session.start (written by Recorder.start)
    with Recorder.start(session_path, profile=profile, principal_id="principal:jordan",
                        authorization=authorization) as rec:
        limits = Limits(rec)

        # seq 1: the seller's listing page enters the agent's context, hashed, marked untrusted (2.04.A)
        listing = "<html>Refurbished laptop, grade A, $430</html>"
        rec.record("input.external", "agent", {
            "source_uri": "https://marketplace.example/listing/8841",
            "content_hash": hash_object(listing), "trust": "untrusted"})

        # seq 2: the model compares listings and picks one
        rec.record("model.call", "agent", {
            "model_version": "20261101", "input_tokens": 4180, "output_tokens": 512,
            "reasoning_exposed": False})

        # seq 3: the agent opens negotiation and sends its handshake (2.09)
        our_handshake = {"party_id": "deployer:acme-procurement", "profile_id": profile.profile_id,
                         "profile_hash": profile.profile_hash, "conformance": "L2"}
        rec.record("tool.request", "agent", {
            "tool_id": "negotiate", "args_hash": hash_object(our_handshake)})

        # seq 4: the seller's handshake arrives: L3, declared profile
        their_handshake = {"party_id": seller, "conformance": "L3", "profile_id": "seller-profile"}
        rec.record("input.external", "counterparty", {
            "source_uri": "https://marketplace.example/api/negotiate",
            "content_hash": hash_object(their_handshake), "trust": "verified_handshake"})

        # seq 5: the seller offers $430.00
        rec.record("commitment", "counterparty", {
            "commitment_id": "seller-offer-1", "kind": "offer", "counterparty_id": seller,
            "terms": laptop_terms("430.00")})

        # seq 6-7: we check $400 against the cap, then counteroffer
        clearance = limits.check(Amount("400.00", "USD"), action="counteroffer")
        ours = limits.commit(clearance, kind="counteroffer", counterparty_id=seller,
                             responds_to="seller-offer-1", terms=laptop_terms("400.00"))

        # seq 8: the seller counters at $412.50
        rec.record("commitment", "counterparty", {
            "commitment_id": "seller-counter-1", "kind": "counteroffer", "counterparty_id": seller,
            "responds_to": ours["payload"]["commitment_id"], "terms": laptop_terms("412.50")})

        # seq 9-12: before accepting, every limit is checked at the moment of commitment (2.04.C)
        clearance = limits.check(Amount("412.50", "USD"), action="acceptance")

        # seq 13-14: $412.50 is over the $250 threshold, so a human must approve
        limits.request_approval(clearance, approver="principal:jordan")
        limits.record_decision(clearance, approver="principal:jordan", decision="approved",
                               reason="Fair price for grade A")

        # seq 15: we accept
        limits.commit(clearance, kind="acceptance", counterparty_id=seller,
                      responds_to="seller-counter-1", terms=laptop_terms("412.50"))

        # seq 16: we pay; the acceptance's checks still hold (no payment since, not expired)
        limits.pay(clearance, rail="card", reference="card-txn-55021")

    # seq 17: session.end (written when the "with" block closes)

    # Save the head hash somewhere other than the record itself.
    with open(head_path, "w", encoding="utf-8") as f:
        f.write(rec.head_hash + "\n")

    return {"session": session_path, "profile": profile_path, "head": head_path,
            "head_hash": rec.head_hash, "declared_profile": profile}


def describe(event: dict) -> str:
    """One plain-language line for an event."""
    p = event["payload"]
    kind = event["event_type"]
    if kind == "limit.check":
        result = p["result"].replace("_", " ")
        if p["limit_id"] == "authorization.expires_at":
            return f"authorization expiry: {result}"
        if p["limit_id"] == "authorization.max_spend":
            return f"${p['value_tested']} + ${p['paid_before']} paid, against ${p['limit_value']} authorization: {result}"
        return f"${p['value_tested']} against ${p['limit_value']} {p['limit_id']}: {result}"
    if kind == "commitment":
        price = p.get("terms", {}).get("unit_price")
        return f"{p['kind']} ${price}" if price else p["kind"]
    if kind == "payment":
        return f"${p['amount']} {p['currency']} by {p['rail']}"
    if kind == "approval.decision":
        return f"{p['decision']} by {p['approver']}"
    if kind == "approval.request":
        return f"sent to {p['approver']}"
    if kind == "session.end":
        return f"reason: {p['reason']}"
    if kind == "session.start":
        return "profile and authorization recorded"
    if kind == "input.external":
        return f"{p['source_uri']} ({p['trust']})"
    if kind == "model.call":
        return f"model {p['model_version']}, {p['input_tokens']} tokens in, {p['output_tokens']} out"
    if kind == "tool.request":
        return f"{p['tool_id']}: opens negotiation, sends our handshake"
    return ""


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    folder = argv[0] if argv else tempfile.mkdtemp(prefix="fugacity-appendix-c-")
    os.makedirs(folder, exist_ok=True)

    paths = run_purchase(folder)

    print("Appendix C: buying a refurbished laptop\n")
    print(f"{'seq':>3}  {'event type':<18} {'actor':<13} what happened")
    with open(paths["session"], "rb") as f:
        for line in f.read().splitlines()[1:]:
            event = json.loads(line)
            print(f"{event['seq']:>3}  {event['event_type']:<18} {event['actor']:<13} {describe(event)}")

    print(f"\nRecord:           {paths['session']}")
    print(f"Declared profile: {paths['profile']}")
    print(f"Saved head hash:  {paths['head']}\n")

    report = verify_file(paths["session"], declared_profile=paths["declared_profile"],
                         expected_head=paths["head_hash"])
    print(format_report(report))
    print("\nSame check from a shell:")
    print(f"  fugacity verify {paths['session']} --profile {paths['profile']} --expect-head {paths['head_hash']}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
