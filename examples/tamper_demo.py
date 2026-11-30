"""Tamper demo: what verify catches, what it can't, and how the head hash closes the gap.

Records the Appendix C laptop purchase, saves its head hash, then tampers
with copies of the record in three acts:

  Act 1  A simple edit: the payment amount is changed. Caught by checks 3 and 6.
  Act 2  A careful, consistent rewrite: the agreed condition grade is changed
         from A to C and every hash after it is recomputed. The file passes
         verify on its own.
  Act 3  The same rewritten file, checked against the head hash saved when
         the session ended. Caught.

Run it:
    python examples/tamper_demo.py            (writes to a new temporary folder)
    python examples/tamper_demo.py some/folder
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import textwrap

from appendix_c import run_purchase

from fugacity.formats import canonical_json, hash_object
from fugacity.recorder import event_hash
from fugacity.verify import format_report, verify_file


def load(path) -> list:
    with open(path, "rb") as f:
        return [json.loads(line) for line in f.read().splitlines()]


def save(path, records) -> None:
    with open(path, "wb") as f:
        for record in records:
            f.write(canonical_json(record) + b"\n")


def find(records, event_type, **payload_match) -> int:
    for i, record in enumerate(records):
        if record.get("event_type") == event_type and all(
                record["payload"].get(k) == v for k, v in payload_match.items()):
            return i
    raise LookupError(event_type)


def recompute_every_hash(records) -> list:
    """What a careful attacker does after editing. Nothing here is secret: the
    hashing rules are public, so anyone with write access to the file can do it."""
    session, *events = records
    previous = hash_object(session)
    for event in events:
        event["payload_hash"] = hash_object(event["payload"])
        event["prev_hash"] = previous
        previous = event_hash(event)
    return [session, *events]


def act(number: int, title: str, report, explanation: str) -> None:
    print("=" * 78)
    print(f"ACT {number}: {title}")
    print("=" * 78)
    print(format_report(report))
    print()
    print(textwrap.fill(explanation, width=78))
    print()


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    folder = argv[0] if argv else tempfile.mkdtemp(prefix="fugacity-tamper-")
    os.makedirs(folder, exist_ok=True)

    original = run_purchase(folder)
    saved_head = original["head_hash"]
    print(f"Recorded the Appendix C purchase: {original['session']}")
    print(f"Head hash saved at session end:   {saved_head}\n")

    # -- Act 1: a simple edit ------------------------------------------------
    act1_path = os.path.join(folder, "act1_edited_amount.jsonl")
    records = load(original["session"])
    records[find(records, "payment")]["payload"]["amount"] = "41.25"
    save(act1_path, records)
    report1 = verify_file(act1_path)
    act(1, "change the payment from $412.50 to $41.25", report1,
        "Someone opened the file and changed one number. The payment line no longer "
        "matches its own payload_hash, and the next line's prev_hash no longer matches "
        "the payment line, so check 3 fails. Check 6 fails too: the limit checks that "
        "cleared this payment tested $412.50, not $41.25. A simple edit is caught with "
        "nothing but the file itself.")

    # -- Act 2: a careful, consistent rewrite --------------------------------
    act2_path = os.path.join(folder, "act2_consistent_rewrite.jsonl")
    records = load(original["session"])
    acceptance = find(records, "commitment", kind="acceptance")
    records[acceptance]["payload"]["terms"]["condition_grade"] = "C"
    save(act2_path, recompute_every_hash(records))
    report2 = verify_file(act2_path)
    act(2, "rewrite the agreed grade from A to C, and recompute every hash", report2,
        "This time the attacker changed what was agreed (the laptop's condition grade, "
        "A to C) and then recomputed every hash after it, so the chain is internally "
        "consistent again. The amount didn't change, so the limit checks still match. "
        "Looking only at the file, verify cannot tell this from the real record. A file "
        "can't vouch for itself against someone who can rewrite all of it.")

    # -- Act 3: the saved head hash catches it ----------------------------------
    report3 = verify_file(act2_path, expected_head=saved_head)
    act(3, "check the rewritten file against the head hash saved at session end", report3,
        "The head hash is the hash of the last line, and every line's hash depends on "
        "the line before it, so it seals the whole record. It was saved somewhere else "
        "when the session ended. The rewritten file ends at a different hash, so check 3 "
        "fails. In v0.1 you keep the head hash yourself (or hand it to the other party); "
        "later versions will sign it and publish it to a public log (anchoring), so no "
        "one has to trust whoever kept it.")

    demo_worked = (not report1.passed) and report2.passed and (not report3.passed)
    print("Demo " + ("worked as expected." if demo_worked else "did NOT behave as expected!"))
    print(f"Files: {folder}")
    return 0 if demo_worked else 1


if __name__ == "__main__":
    sys.exit(main())
