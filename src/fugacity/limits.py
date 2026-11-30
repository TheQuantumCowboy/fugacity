"""Hard limits, enforced in code before money is committed or spent.

Spec references: 2.01.B-C (limit types, enforced_by), 2.04.B (checks come
before commitments and payments), 2.05 (commitment record), 3.01.D (checks
happen at the same point the recorder captures the action), 3.05 (a check
that cannot run blocks the action).

How it is used (this mirrors Appendix C):

    limits = Limits(recorder)

    # Our counteroffer of $400: checked against the per-transaction cap.
    c = limits.check(Amount("400.00", "USD"), action="counteroffer")
    limits.commit(c, kind="counteroffer", counterparty_id="seller",
                  responds_to=offer_id, terms={...})

    # Accepting $412.50: cap, approval threshold, and the authorization.
    c = limits.check(Amount("412.50", "USD"), action="acceptance")
    if c.needs_approval:
        limits.request_approval(c, approver="principal")
        limits.record_decision(c, approver="principal", decision="approved")
    limits.commit(c, kind="acceptance", ...)
    limits.pay(c, rail="card", reference="txn-1")

Every individual test is written to the record as a limit.check event, with
result "pass", "block" or "approval_required". commit() and pay() refuse
(raise LimitBlocked) unless every check passed or was approved by a human.

Which checks run:
  - offer, counteroffer: every hard spend_per_transaction limit. These are
    not binding on their own (2.05.A: only a signed acceptance is), so the
    approval threshold is not tested yet.
  - acceptance, payment, and a rejection or withdrawal that carries a fee:
    every hard spend_per_transaction and approval_threshold limit, plus the
    session authorization: total paid in this session must stay within
    max_spend, and the authorization must not have expired.

Rejections and withdrawals (2.04.D):

    limits.decline("rejection", responds_to=offer_id, counterparty_id="seller")
        -> no fee, no obligation: recorded with "fee": null and no checks.

    c = limits.check(Amount("25.00", "USD"), action="withdrawal")
    limits.decline("withdrawal", responds_to=our_offer_id,
                   counterparty_id="seller", clearance=c)
        -> a $25 withdrawal fee is a new obligation: checked like an
           acceptance, and paid afterwards with limits.pay(c, ...).

Freshness (2.04.C): a clearance goes stale if another payment is made after
it was checked, and the recorder refuses any action timestamped after the
authorization's expiry. A clearance for an acceptance (or a fee-carrying
rejection or withdrawal) clears that commitment and then the one payment
that settles it.

v0.1 enforces only spend_per_transaction and approval_threshold from the
profile. If the profile marks any other limit type as enforced_by "code",
Limits refuses to start, because claiming a hard limit nobody enforces would
make the record misleading. Limits enforced by the model are advisory
(2.01.C) and are not checked here.
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation

from .formats import Amount, FormatError, money, new_id, now_timestamp, parse_timestamp
from .profile import APPROVAL_THRESHOLD, SPEND_PER_TRANSACTION
from .recorder import Recorder

SUPPORTED_HARD_LIMIT_TYPES = (SPEND_PER_TRANSACTION, APPROVAL_THRESHOLD)

AUTH_MAX_SPEND = "authorization.max_spend"
AUTH_EXPIRES_AT = "authorization.expires_at"

NON_BINDING_ACTIONS = ("offer", "counteroffer")
# Rejection and withdrawal are only checked when they carry a fee.
BINDING_ACTIONS = ("acceptance", "payment", "rejection", "withdrawal")
ACTIONS = NON_BINDING_ACTIONS + BINDING_ACTIONS

# Actions whose clearance also covers the one payment that settles them.
SETTLED_BY_PAYMENT = ("acceptance", "rejection", "withdrawal")


# ---------------------------------------------------------------------------
# The rules themselves. Limits uses these to decide results, and verify.py
# uses the same functions to confirm recorded results are honest.
# ---------------------------------------------------------------------------


def required_limit_ids(profile, action: str) -> list:
    """The limit checks an action needs, in the order they are run.

    offer / counteroffer: every hard spend_per_transaction limit.
    binding actions: those, every hard approval_threshold limit, then the
    authorization's max_spend and expires_at.
    """
    hard = [lim for lim in profile.limits if lim.is_hard]
    ids = [lim.limit_id for lim in hard if lim.type == SPEND_PER_TRANSACTION]
    if action in BINDING_ACTIONS:
        ids += [lim.limit_id for lim in hard if lim.type == APPROVAL_THRESHOLD]
        ids += [AUTH_MAX_SPEND, AUTH_EXPIRES_AT]
    return ids


def money_limit_result(lim, amount: Amount) -> str:
    """Result of testing an amount against a spend_per_transaction or
    approval_threshold limit. A currency mismatch blocks (3.05)."""
    if amount.currency != lim.unit:
        return "block"
    if amount.as_decimal() > Decimal(lim.value):
        return "block" if lim.type == SPEND_PER_TRANSACTION else "approval_required"
    return "pass"


def max_spend_result(amount: Amount, paid_before: Decimal, max_spend: Amount) -> str:
    """Result of testing an amount, plus what was already paid, against the
    authorization's max_spend. A currency mismatch blocks."""
    if amount.currency != max_spend.currency:
        return "block"
    return "block" if paid_before + amount.as_decimal() > max_spend.as_decimal() else "pass"


def expiry_result(now: str, expires_at: str) -> str:
    """Result of testing a moment against the authorization's expiry."""
    return "pass" if parse_timestamp(now) < parse_timestamp(expires_at) else "block"


class LimitsError(Exception):
    """Limits was used incorrectly (wrong arguments, unsupported profile)."""


class LimitBlocked(LimitsError):
    """An action was stopped because its limit checks did not clear it."""


class Clearance:
    """The result of checking one amount for one action.

    Hand it to commit(), decline() or pay(). It can be used for:
      - offer / counteroffer: one commitment of that kind
      - acceptance: one acceptance, then one payment that settles it
      - rejection / withdrawal with a fee: that one commitment, then one
        payment of the fee
      - payment: one payment
    """

    def __init__(self, owner, amount: Amount, action: str, checks: list, paid_total_at_check: Decimal):
        self._owner = owner
        self.amount = amount
        self.action = action
        self.checks = checks  # the recorded limit.check events, in order
        self._paid_total_at_check = paid_total_at_check
        self._approved_ids = set()
        self._denied_ids = set()
        self._used = set()  # "commitment" and/or "payment"
        self._commitment_id = None  # set once the commitment it cleared is recorded

    @property
    def blocked(self) -> list:
        """limit.check events that blocked."""
        return [c for c in self.checks if c["payload"]["result"] == "block"]

    @property
    def needs_approval(self) -> list:
        """limit.check events that still need a human decision."""
        return [
            c for c in self.checks
            if c["payload"]["result"] == "approval_required"
            and c["event_id"] not in self._approved_ids
            and c["event_id"] not in self._denied_ids
        ]

    @property
    def cleared(self) -> bool:
        """True if every check passed, or needed approval and was approved."""
        for c in self.checks:
            result = c["payload"]["result"]
            if result == "pass":
                continue
            if result == "approval_required" and c["event_id"] in self._approved_ids:
                continue
            return False
        return True

    def limits_checked(self) -> list:
        """The list stored in the commitment or payment payload (2.05)."""
        return [
            {"event_id": c["event_id"], "limit_id": c["payload"]["limit_id"], "result": c["payload"]["result"]}
            for c in self.checks
        ]


class Limits:
    """Checks a session's hard limits and records every check."""

    def __init__(self, recorder: Recorder):
        if not isinstance(recorder, Recorder):
            raise LimitsError("Limits needs a Recorder")
        unsupported = [
            lim.limit_id for lim in recorder.profile.limits
            if lim.is_hard and lim.type not in SUPPORTED_HARD_LIMIT_TYPES
        ]
        if unsupported:
            raise LimitsError(
                f"the profile marks {unsupported} as enforced_by 'code', but this version can only "
                f"enforce {SUPPORTED_HARD_LIMIT_TYPES}. Refusing rather than leaving them unchecked."
            )
        self._rec = recorder
        self._authorization = recorder.session["authorization"]
        self._paid_total = Decimal("0")
        self._paid_currency = self._authorization["max_spend"]["currency"]

    @property
    def paid_total(self) -> Amount:
        """Total paid through pay() in this session."""
        return Amount(format(self._paid_total, "f"), self._paid_currency)

    # -- checking ----------------------------------------------------------------

    def check(self, amount: Amount, action: str) -> Clearance:
        """Test an amount against every limit that applies to this action,
        recording one limit.check event per limit. Returns a Clearance."""
        if not isinstance(amount, Amount):
            raise LimitsError('amount must be an Amount, e.g. Amount("412.50", "USD")')
        if action not in ACTIONS:
            raise LimitsError(f"action must be one of {ACTIONS}")

        checks = []
        for limit_id in required_limit_ids(self._rec.profile, action):
            if limit_id == AUTH_MAX_SPEND:
                checks.append(self._check_max_spend(amount, action))
            elif limit_id == AUTH_EXPIRES_AT:
                checks.append(self._check_expiry(action))
            else:
                checks.append(self._check_money_limit(self._rec.profile.limit(limit_id), amount, action))
        return Clearance(self, amount, action, checks, self._paid_total)

    def _check_money_limit(self, lim, amount: Amount, action: str):
        payload = {
            "limit_id": lim.limit_id,
            "limit_type": lim.type,
            "action": action,
            "value_tested": amount.amount,
            "currency": amount.currency,
            "limit_value": lim.value,
            "limit_currency": lim.unit,
            "result": money_limit_result(lim, amount),
        }
        if amount.currency != lim.unit:
            payload["reason"] = "currency does not match the limit's currency"
        return self._rec.record("limit.check", "system", payload)

    def _check_max_spend(self, amount: Amount, action: str):
        max_spend = Amount.from_dict(self._authorization["max_spend"])
        payload = {
            "limit_id": AUTH_MAX_SPEND,
            "limit_type": "authorization",
            "action": action,
            "value_tested": amount.amount,
            "currency": amount.currency,
            "paid_before": format(self._paid_total, "f"),
            "limit_value": max_spend.amount,
            "limit_currency": max_spend.currency,
            "result": max_spend_result(amount, self._paid_total, max_spend),
        }
        if amount.currency != max_spend.currency:
            payload["reason"] = "currency does not match the authorization's currency"
        return self._rec.record("limit.check", "system", payload)

    def _check_expiry(self, action: str, now: str | None = None):
        now = now or now_timestamp()
        expires_at = self._authorization["expires_at"]
        payload = {
            "limit_id": AUTH_EXPIRES_AT,
            "limit_type": "authorization",
            "action": action,
            "value_tested": now,
            "limit_value": expires_at,
            "result": expiry_result(now, expires_at),
        }
        return self._rec.record("limit.check", "system", payload)

    # -- human approval --------------------------------------------------------------

    def request_approval(self, clearance: Clearance, approver: str, reason: str | None = None) -> list:
        """Record an approval.request for each check that needs approval."""
        self._own(clearance)
        events = []
        for c in clearance.needs_approval:
            payload = {
                "approver": approver,
                "limit_check_event_id": c["event_id"],
                "limit_id": c["payload"]["limit_id"],
                "amount": clearance.amount.amount,
                "currency": clearance.amount.currency,
            }
            if reason:
                payload["reason"] = reason
            events.append(self._rec.record("approval.request", "system", payload))
        return events

    def record_decision(self, clearance: Clearance, approver: str, decision: str, reason: str | None = None) -> list:
        """Record a human's answer (decision "approved" or "denied") for each
        check that needs approval. The event's actor is "human"."""
        self._own(clearance)
        pending = clearance.needs_approval
        if not pending:
            raise LimitsError("this clearance has nothing waiting for approval")
        events = []
        for c in pending:
            payload = {"approver": approver, "decision": decision, "limit_check_event_id": c["event_id"]}
            if reason:
                payload["reason"] = reason
            events.append(self._rec.record("approval.decision", "human", payload))
            if decision == "approved":
                clearance._approved_ids.add(c["event_id"])
            else:
                clearance._denied_ids.add(c["event_id"])
        return events

    # -- acting ------------------------------------------------------------------

    def commit(
        self,
        clearance: Clearance,
        *,
        kind: str,
        counterparty_id: str,
        terms: dict,
        responds_to: str | None = None,
        counterparty_profile_id: str | None = None,
    ) -> dict:
        """Record our offer, counteroffer or acceptance (2.05), if cleared.

        terms must include unit_price (decimal string), quantity (whole
        number) and currency; unit_price x quantity must equal the checked
        amount. Returns the recorded event. For rejections and withdrawals,
        use decline().
        """
        self._own(clearance)
        if kind not in ("offer", "counteroffer", "acceptance"):
            raise LimitsError("commit() records offer, counteroffer or acceptance; use decline() "
                              "for rejection and withdrawal")
        self._check_commitment_basics(clearance, kind, counterparty_id, responds_to)

        total = terms_total(terms)
        # Compare as numbers, so "400" and "400.00" count as the same amount.
        if total.currency != clearance.amount.currency or total.as_decimal() != clearance.amount.as_decimal():
            raise LimitsError(f"terms total {total.amount} {total.currency} does not match the checked amount "
                              f"{clearance.amount.amount} {clearance.amount.currency}")
        self._require_cleared(clearance)

        payload = {"kind": kind, "terms": terms, "limits_checked": clearance.limits_checked()}
        return self._record_commitment(payload, clearance, counterparty_id, responds_to, counterparty_profile_id)

    def decline(
        self,
        kind: str,
        *,
        responds_to: str,
        counterparty_id: str,
        clearance: Clearance | None = None,
        terms: dict | None = None,
        counterparty_profile_id: str | None = None,
    ) -> dict:
        """Record our rejection of their commitment, or withdrawal of ours (2.04.D).

        Without a clearance: no fee and no new obligation. Recorded with
        "fee": null and no limit checks.

        With a clearance (from check(fee, action=kind)): the fee is a new
        obligation, so it must have cleared its checks like an acceptance.
        Pay the fee afterwards with pay(clearance, ...).

        terms is optional here, for anything else worth recording (for
        example {"reason": "price too high"}).
        """
        if kind not in ("rejection", "withdrawal"):
            raise LimitsError("decline() records a rejection or a withdrawal")
        terms = {} if terms is None else terms
        if not isinstance(terms, dict):
            raise LimitsError("terms must be a dictionary")

        if clearance is None:
            if not responds_to:
                raise LimitsError(f"a {kind} must say which commitment it responds_to")
            _require_counterparty(counterparty_id)
            payload = {"kind": kind, "terms": terms, "fee": None}
            return self._record_commitment(payload, None, counterparty_id, responds_to, counterparty_profile_id)

        self._own(clearance)
        self._check_commitment_basics(clearance, kind, counterparty_id, responds_to)
        self._require_cleared(clearance)
        payload = {
            "kind": kind,
            "terms": terms,
            "fee": clearance.amount.to_dict(),
            "limits_checked": clearance.limits_checked(),
        }
        return self._record_commitment(payload, clearance, counterparty_id, responds_to, counterparty_profile_id)

    def pay(self, clearance: Clearance, *, rail: str, reference: str) -> dict:
        """Record a payment of exactly the checked amount, if cleared.

        A clearance for an acceptance (or a rejection or withdrawal with a
        fee) can pay only after that commitment has been recorded, and the
        payment is linked to it by commitment_id. Returns the recorded event.
        """
        self._own(clearance)
        if clearance.action in NON_BINDING_ACTIONS:
            raise LimitsError(f"a clearance for {clearance.action!r} cannot be used to pay; check for 'payment'")
        if clearance.action in SETTLED_BY_PAYMENT and clearance._commitment_id is None:
            raise LimitsError(f"record the {clearance.action} first; its payment settles it")
        if "payment" in clearance._used:
            raise LimitsError("this clearance has already paid once; check again")
        self._require_fresh(clearance)
        self._require_cleared(clearance)

        payload = {
            "amount": clearance.amount.amount,
            "currency": clearance.amount.currency,
            "rail": rail,
            "reference": reference,
            "limits_checked": clearance.limits_checked(),
        }
        if clearance._commitment_id:
            payload["commitment_id"] = clearance._commitment_id
        event = self._rec.record("payment", "agent", payload)
        clearance._used.add("payment")
        self._paid_total += clearance.amount.as_decimal()
        return event

    # -- helpers --------------------------------------------------------------------

    def _own(self, clearance) -> None:
        if not isinstance(clearance, Clearance) or clearance._owner is not self:
            raise LimitsError("this clearance did not come from this Limits object")

    def _check_commitment_basics(self, clearance, kind, counterparty_id, responds_to) -> None:
        if kind != clearance.action:
            raise LimitsError(f"this clearance was checked for {clearance.action!r}, not {kind!r}")
        if kind != "offer" and not responds_to:
            raise LimitsError(f"a {kind} must say which commitment it responds_to")
        if "commitment" in clearance._used:
            raise LimitsError("this clearance has already been used for a commitment; check again")
        _require_counterparty(counterparty_id)
        self._require_fresh(clearance)

    def _record_commitment(self, payload, clearance, counterparty_id, responds_to, counterparty_profile_id):
        payload = {
            "commitment_id": new_id(),
            "counterparty_id": counterparty_id,
            **payload,
            "signatures": [],  # Ed25519 signatures arrive after v0.1
        }
        if responds_to:
            payload["responds_to"] = responds_to
        if counterparty_profile_id:
            payload["counterparty_profile_id"] = counterparty_profile_id
        event = self._rec.record("commitment", "agent", payload)
        if clearance is not None:
            clearance._used.add("commitment")
            clearance._commitment_id = payload["commitment_id"]
        return event

    def _require_fresh(self, clearance: Clearance) -> None:
        """2.04.C: a check goes stale if a payment was made after it."""
        if self._paid_total != clearance._paid_total_at_check:
            raise LimitsError("a payment was made since this was checked, so the checks are stale; check again")

    def _require_cleared(self, clearance: Clearance) -> None:
        if not clearance.cleared:
            failing = [c["payload"]["limit_id"] for c in clearance.checks
                       if c["payload"]["result"] != "pass" and c["event_id"] not in clearance._approved_ids]
            raise LimitBlocked(f"blocked by limit checks: {failing}")
        # The authorization may have expired since the check ran. If so, record
        # a failing expiry check (using the same clock reading) so the record
        # shows why the action was stopped. (The recorder also refuses any
        # action whose own timestamp is past expiry, 2.04.C.)
        now = now_timestamp()
        if parse_timestamp(now) >= parse_timestamp(self._authorization["expires_at"]):
            self._check_expiry(clearance.action, now)
            raise LimitBlocked("the session authorization has expired")


def _require_counterparty(counterparty_id) -> None:
    if not isinstance(counterparty_id, str) or not counterparty_id.strip():
        raise LimitsError("counterparty_id must be a non-empty string")


def terms_total(terms: dict) -> Amount:
    """unit_price x quantity, as an Amount in the terms' currency."""
    if not isinstance(terms, dict):
        raise LimitsError("terms must be a dictionary")
    quantity = terms.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or quantity < 1:
        raise LimitsError("terms.quantity must be a whole number of at least 1")
    try:
        unit_price = Decimal(money(terms.get("unit_price")))
        total = Amount(format(unit_price * quantity, "f"), terms.get("currency"))
    except (FormatError, InvalidOperation) as exc:
        raise LimitsError(f"terms are not valid: {exc}") from exc
    return total
