"""Shared formats used by every part of Fugacity.

Spec references: 2.06 (integrity) and 2.08 (identifiers and formats).

This file is the single place that defines:
  - canonical JSON (the exact bytes we hash)
  - SHA-256 hash strings, written "sha256:<64 hex chars>"
  - UUIDv7 IDs
  - RFC 3339 UTC timestamps with milliseconds
  - money as decimal strings, and ISO 4217 currency codes

Everything else imports from here, so there is only one definition of
"how we hash" or "what a valid ID looks like".
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

SPEC_VERSION = "0.1.0"


class FormatError(ValueError):
    """A value does not follow a format the spec requires."""


# ---------------------------------------------------------------------------
# Canonical JSON (RFC 8785) and hashing
# ---------------------------------------------------------------------------

# Integers bigger than this lose precision in many JSON readers, and RFC 8785
# treats every number as a 64-bit float. Rejecting them keeps hashes portable.
_MAX_SAFE_INT = 2**53 - 1

_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def canonical_json(value) -> bytes:
    """Turn a value into canonical JSON bytes, ready to hash.

    Rules: keys sorted, no extra whitespace, UTF-8. Floats are refused
    outright: money must be a decimal string, and refusing floats everywhere
    means our output matches RFC 8785 exactly for the data we allow.
    """
    prepared = _prepare(value, path="$")
    text = json.dumps(prepared, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return text.encode("utf-8")


def _prepare(value, path: str):
    """Check a value is hashable JSON and put dictionary keys in canonical order."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise FormatError(f"{path}: integer {value} is too large to hash portably")
        return value
    if isinstance(value, float):
        raise FormatError(f"{path}: floats are not allowed; use a decimal string such as \"412.50\"")
    if isinstance(value, (list, tuple)):
        return [_prepare(item, f"{path}[{i}]") for i, item in enumerate(value)]
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise FormatError(f"{path}: dictionary keys must be strings, got {key!r}")
        # RFC 8785 sorts keys by UTF-16 code units. Comparing the UTF-16 bytes
        # gives exactly that order (it differs from plain sorting only for rare
        # characters such as emoji).
        ordered_keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return {key: _prepare(value[key], f"{path}.{key}") for key in ordered_keys}
    raise FormatError(f"{path}: {type(value).__name__} cannot be stored in a record")


def sha256_of_bytes(data: bytes) -> str:
    """SHA-256 of raw bytes, as "sha256:<hex>"."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_text(text: str) -> str:
    """SHA-256 of a text string (encoded as UTF-8), as "sha256:<hex>"."""
    return sha256_of_bytes(text.encode("utf-8"))


def hash_object(value) -> str:
    """SHA-256 of the canonical JSON form of a value, as "sha256:<hex>"."""
    return sha256_of_bytes(canonical_json(value))


def is_hash(value) -> bool:
    """True if value looks like "sha256:" followed by 64 lowercase hex characters."""
    return isinstance(value, str) and bool(_HASH_RE.match(value))


# ---------------------------------------------------------------------------
# IDs (UUIDv7)
# ---------------------------------------------------------------------------


def new_id() -> str:
    """Create a new UUIDv7 (RFC 9562): a random ID that sorts by creation time.

    Layout of the 128 bits:
      48 bits  milliseconds since 1970
       4 bits  version (7)
      12 bits  random
       2 bits  variant (binary 10)
      62 bits  random
    """
    millis = time.time_ns() // 1_000_000
    random_bits = int.from_bytes(os.urandom(10), "big")  # 80 random bits
    rand_a = random_bits >> 68  # top 12 bits
    rand_b = random_bits & ((1 << 62) - 1)  # bottom 62 bits
    value = (millis << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
    return str(uuid.UUID(int=value))


def is_uuid7(value) -> bool:
    """True if value is a lowercase, hyphenated UUID with version 7."""
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return str(parsed) == value and parsed.version == 7 and parsed.variant == uuid.RFC_4122


# ---------------------------------------------------------------------------
# Timestamps (RFC 3339, UTC, milliseconds)
# ---------------------------------------------------------------------------

_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")


def now_timestamp() -> str:
    """The current time, e.g. "2026-11-29T21:14:07.512Z"."""
    return format_timestamp(datetime.now(timezone.utc))


def format_timestamp(moment: datetime) -> str:
    """Format a timezone-aware datetime as RFC 3339 UTC with milliseconds."""
    if moment.tzinfo is None:
        raise FormatError("timestamps must be timezone-aware")
    moment = moment.astimezone(timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def parse_timestamp(value: str) -> datetime:
    """Read a timestamp written by format_timestamp back into a datetime."""
    if not is_timestamp(value):
        raise FormatError(f"not an RFC 3339 UTC millisecond timestamp: {value!r}")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def is_timestamp(value) -> bool:
    """True if value looks like "2026-11-29T21:14:07.512Z" and is a real date and time."""
    if not isinstance(value, str) or not _TIMESTAMP_RE.match(value):
        return False
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------
# Money and currency
# ---------------------------------------------------------------------------

_MONEY_RE = re.compile(r"^\d+(\.\d+)?$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


def money(value) -> str:
    """Check and return an amount as a decimal string, e.g. "412.50".

    Accepts a string, an int, or a Decimal. Floats are refused because
    0.1 + 0.2 is not exactly 0.3 in floating point. Amounts are never
    negative. Strings are returned exactly as given, so "500" and "500.00"
    both stay as written.
    """
    if isinstance(value, bool) or isinstance(value, float):
        raise FormatError(f"money must be a decimal string, not {type(value).__name__}: {value!r}")
    if isinstance(value, int):
        value = Decimal(value)
    if isinstance(value, Decimal):
        if not value.is_finite() or value < 0:
            raise FormatError(f"money must be a finite, non-negative amount: {value!r}")
        return format(value, "f")
    if isinstance(value, str) and _MONEY_RE.match(value):
        return value
    raise FormatError(f"money must look like \"412.50\": {value!r}")


def to_decimal(amount: str) -> Decimal:
    """Turn a money string into a Decimal for exact comparisons."""
    try:
        return Decimal(money(amount))
    except InvalidOperation as exc:  # pragma: no cover - money() already checked the shape
        raise FormatError(f"not a valid amount: {amount!r}") from exc


def currency(code) -> str:
    """Check and return a currency code such as "USD".

    This checks the shape (three capital letters) only. It does not hold
    the full ISO 4217 list, so a made-up code like "ABC" would pass.
    """
    if isinstance(code, str) and _CURRENCY_RE.match(code):
        return code
    raise FormatError(f"currency must be a three-letter ISO 4217 code such as \"USD\": {code!r}")


@dataclass(frozen=True)
class Amount:
    """An amount of money with its currency, e.g. Amount("250.00", "USD").

    Stored in records as {"amount": "250.00", "currency": "USD"}.
    """

    amount: str
    currency: str

    def __post_init__(self):
        object.__setattr__(self, "amount", money(self.amount))
        object.__setattr__(self, "currency", currency(self.currency))

    def as_decimal(self) -> Decimal:
        return Decimal(self.amount)

    def to_dict(self) -> dict:
        return {"amount": self.amount, "currency": self.currency}

    @classmethod
    def from_dict(cls, data: dict) -> "Amount":
        return cls(amount=data["amount"], currency=data["currency"])
