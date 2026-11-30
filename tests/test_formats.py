"""Tests for formats.py: canonical JSON, hashes, IDs, timestamps, money."""

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from fugacity.formats import (
    Amount,
    FormatError,
    canonical_json,
    currency,
    format_timestamp,
    hash_object,
    is_hash,
    is_timestamp,
    is_uuid7,
    money,
    new_id,
    now_timestamp,
    parse_timestamp,
    sha256_of_bytes,
    sha256_of_text,
    to_decimal,
)

# -- canonical JSON ---------------------------------------------------------


def test_keys_sorted_and_no_whitespace():
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_nested_dicts_are_sorted_too():
    assert canonical_json({"z": {"y": 1, "x": 2}}) == b'{"z":{"x":2,"y":1}}'


def test_same_data_in_any_key_order_gives_same_bytes():
    assert canonical_json({"a": 1, "b": 2}) == canonical_json({"b": 2, "a": 1})


def test_non_ascii_written_as_utf8_not_escaped():
    assert canonical_json({"name": "café"}) == '{"name":"café"}'.encode("utf-8")


def test_control_characters_escaped_like_rfc8785():
    assert canonical_json("a\nb\u0001") == b'"a\\nb\\u0001"'


def test_keys_sorted_by_utf16_code_units():
    # RFC 8785 example: by UTF-16, U+1F600 (emoji, starts 0xD83D) sorts
    # before U+FB33 (0xFB33). Plain code point sorting would get this wrong.
    emoji, hebrew = "\U0001f600", "דּ"
    out = canonical_json({hebrew: 1, emoji: 2}).decode("utf-8")
    assert out.index(emoji) < out.index(hebrew)


def test_tuples_become_lists():
    assert canonical_json((1, 2)) == b"[1,2]"


@pytest.mark.parametrize("bad", [0.5, {"price": 412.5}, [1.0], Decimal("1.00"), {1: "x"}, object()])
def test_rejects_values_that_cannot_be_hashed_portably(bad):
    with pytest.raises(FormatError):
        canonical_json(bad)


def test_rejects_integers_too_large_for_json_readers():
    canonical_json(2**53 - 1)
    with pytest.raises(FormatError):
        canonical_json(2**53)


# -- hashes -----------------------------------------------------------------


def test_hash_matches_hashlib_directly():
    expected = "sha256:" + hashlib.sha256(b'{"a":1}').hexdigest()
    assert hash_object({"a": 1}) == expected
    assert sha256_of_bytes(b'{"a":1}') == expected
    assert sha256_of_text('{"a":1}') == expected


def test_known_sha256_value():
    # SHA-256 of the empty string, from FIPS 180-4 test vectors.
    assert sha256_of_bytes(b"") == (
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )


def test_is_hash():
    assert is_hash(hash_object({}))
    assert not is_hash("sha256:abc")
    assert not is_hash("SHA256:" + "a" * 64)
    assert not is_hash("sha256:" + "A" * 64)
    assert not is_hash(None)


# -- IDs --------------------------------------------------------------------


def test_new_id_is_uuid7():
    value = new_id()
    parsed = uuid.UUID(value)
    assert parsed.version == 7
    assert parsed.variant == uuid.RFC_4122
    assert is_uuid7(value)


def test_new_id_embeds_current_time():
    before = datetime.now(timezone.utc).timestamp() * 1000
    millis = uuid.UUID(new_id()).int >> 80
    after = datetime.now(timezone.utc).timestamp() * 1000
    assert before - 1 <= millis <= after + 1


def test_new_ids_are_unique():
    assert len({new_id() for _ in range(1000)}) == 1000


def test_is_uuid7_rejects_other_versions_and_forms():
    assert not is_uuid7(str(uuid.uuid4()))
    assert not is_uuid7(new_id().upper())
    assert not is_uuid7("not-a-uuid")
    assert not is_uuid7(None)


@pytest.mark.skipif(not hasattr(uuid, "uuid7"), reason="uuid.uuid7 needs Python 3.14+")
def test_is_uuid7_accepts_standard_library_uuid7():
    assert is_uuid7(str(uuid.uuid7()))


# -- timestamps -------------------------------------------------------------


def test_now_timestamp_format():
    assert is_timestamp(now_timestamp())


def test_format_timestamp_truncates_to_milliseconds_and_converts_to_utc():
    eastern = timezone(timedelta(hours=-5))
    moment = datetime(2026, 11, 29, 16, 14, 7, 512999, tzinfo=eastern)
    assert format_timestamp(moment) == "2026-11-29T21:14:07.512Z"


def test_format_timestamp_rejects_naive_datetime():
    with pytest.raises(FormatError):
        format_timestamp(datetime(2026, 11, 29))


def test_parse_timestamp_round_trip():
    text = "2026-11-29T21:14:07.512Z"
    assert format_timestamp(parse_timestamp(text)) == text


@pytest.mark.parametrize(
    "bad",
    [
        "2026-11-29T21:14:07Z",  # no milliseconds
        "2026-11-29T21:14:07.512+00:00",  # not Z
        "2026-11-29 21:14:07.512Z",  # space instead of T
        "2026-02-30T00:00:00.000Z",  # no such date
        None,
    ],
)
def test_is_timestamp_rejects_bad_values(bad):
    assert not is_timestamp(bad)


# -- money ------------------------------------------------------------------


def test_money_accepts_strings_ints_and_decimals():
    assert money("412.50") == "412.50"
    assert money("500") == "500"
    assert money(500) == "500"
    assert money(Decimal("412.50")) == "412.50"


@pytest.mark.parametrize("bad", [412.5, True, "-1.00", "1e3", "$5", "", "1.", Decimal("NaN"), Decimal("-1")])
def test_money_rejects_floats_negatives_and_odd_strings(bad):
    with pytest.raises(FormatError):
        money(bad)


def test_to_decimal_is_exact():
    assert to_decimal("0.10") + to_decimal("0.20") == Decimal("0.30")


def test_currency():
    assert currency("USD") == "USD"
    for bad in ["usd", "US", "USDD", None]:
        with pytest.raises(FormatError):
            currency(bad)


def test_amount():
    amount = Amount("250.00", "USD")
    assert amount.to_dict() == {"amount": "250.00", "currency": "USD"}
    assert Amount.from_dict(amount.to_dict()) == amount
    assert amount.as_decimal() == Decimal("250.00")
    with pytest.raises(FormatError):
        Amount(250.0, "USD")
    with pytest.raises(FormatError):
        Amount("250.00", "usd")
