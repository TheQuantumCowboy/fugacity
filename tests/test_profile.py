"""Tests for profile.py: the agent profile declaration (spec 2.01)."""

import dataclasses
import json

import pytest

from fugacity.formats import Amount, canonical_json, sha256_of_text
from fugacity.profile import (
    Certification,
    Limit,
    Model,
    Profile,
    ProfileError,
    Tool,
)


def make_profile(**overrides) -> Profile:
    """The Appendix C profile: $500 per-transaction cap, approval above $250."""
    args = dict(
        deployer_id="deployer-key-fingerprint",
        model=Model("anthropic", "claude-opus-5-5", "20261101"),
        system_prompt="You buy refurbished laptops for the principal.",
        fail_closed_threshold=Amount("250.00", "USD"),
        tools=[
            Tool("web_fetch", "read", ["https://marketplace.example"]),
            Tool("card_payment", "spend", ["https://payments.example"]),
        ],
        limits=[
            Limit("spend_per_txn", "spend_per_transaction", "500.00", "USD"),
            Limit("approval_over_250", "approval_threshold", "250.00", "USD"),
            Limit("laptops_only", "category_allowlist", ["laptop"], enforced_by="model"),
        ],
    )
    args.update(overrides)
    return Profile.declare(**args)


def make_certification(status="self-tested") -> Certification:
    return Certification(status, "fugacity-self-test", "2026-11-29T00:00:00.000Z", "0.1.0")


# -- declaring --------------------------------------------------------------


def test_declare_fills_in_id_time_and_hash():
    profile = make_profile()
    assert profile.hash_matches()
    assert profile.profile_hash.startswith("sha256:")
    assert profile.supersedes is None
    assert profile.spec_version == "0.1.0"


def test_only_the_system_prompt_hash_is_stored():
    prompt = "You buy refurbished laptops for the principal."
    profile = make_profile(system_prompt=prompt)
    assert profile.system_prompt_hash == sha256_of_text(prompt)
    assert prompt not in json.dumps(profile.to_dict())


def test_two_declarations_get_different_ids():
    assert make_profile().profile_id != make_profile().profile_id


def test_limits_hard_or_advisory():
    profile = make_profile()
    assert profile.limit("spend_per_txn").is_hard
    assert not profile.limit("laptops_only").is_hard


def test_lookups():
    profile = make_profile()
    assert profile.tool("card_payment").scope == "spend"
    with pytest.raises(KeyError):
        profile.limit("missing")
    with pytest.raises(KeyError):
        profile.tool("missing")


def test_profile_is_frozen():
    profile = make_profile()
    with pytest.raises(dataclasses.FrozenInstanceError):
        profile.deployer_id = "someone-else"
    assert isinstance(profile.tools, tuple)
    assert isinstance(profile.limits, tuple)


def test_fail_closed_threshold_is_required_and_recorded():
    args = dict(
        deployer_id="d",
        model=Model("anthropic", "claude-opus-5-5", "20261101"),
        system_prompt="p",
    )
    with pytest.raises(TypeError):
        Profile.declare(**args)
    with pytest.raises(ProfileError):
        Profile.declare(**args, fail_closed_threshold="250.00")
    profile = Profile.declare(**args, fail_closed_threshold=Amount("250.00", "USD"))
    assert profile.to_dict()["fail_closed_threshold"] == {"amount": "250.00", "currency": "USD"}


# -- rejecting bad declarations ---------------------------------------------


@pytest.mark.parametrize("version", ["latest", "LATEST", "claude-latest", "stable", "default", "", "  "])
def test_model_version_must_be_pinned(version):
    with pytest.raises(ProfileError):
        Model("anthropic", "claude-opus-5-5", version)


def test_tool_scope_must_be_known():
    with pytest.raises(ProfileError):
        Tool("shell", "admin")


def test_limit_rules():
    with pytest.raises(ProfileError):  # unknown type
        Limit("x", "spend_per_week", "1.00", "USD")
    with pytest.raises(ProfileError):  # float money
        Limit("x", "spend_per_transaction", 500.0, "USD")
    with pytest.raises(ProfileError):  # missing currency
        Limit("x", "spend_per_transaction", "500.00")
    with pytest.raises(ProfileError):  # bad enforced_by
        Limit("x", "spend_per_transaction", "500.00", "USD", enforced_by="hope")
    with pytest.raises(ProfileError):  # allowlist given as a string
        Limit("x", "counterparty_allowlist", "seller-1")


def test_allowlist_gets_default_unit():
    assert Limit("x", "counterparty_allowlist", ["seller-1"]).unit == "counterparty_id"


def test_duplicate_ids_rejected():
    with pytest.raises(ProfileError):
        make_profile(tools=[Tool("a", "read"), Tool("a", "write")])
    with pytest.raises(ProfileError):
        make_profile(
            limits=[
                Limit("cap", "spend_per_transaction", "1.00", "USD"),
                Limit("cap", "spend_per_day", "2.00", "USD"),
            ]
        )


# -- revising (management of change, 2.01.D) --------------------------------


@pytest.mark.parametrize(
    "change",
    [
        {"model": Model("anthropic", "claude-opus-5-5", "20261215")},
        {"system_prompt": "A different prompt."},
        {"tools": [Tool("web_fetch", "read")]},
        {"limits": [Limit("spend_per_txn", "spend_per_transaction", "300.00", "USD")]},
        {"fail_closed_threshold": Amount("100.00", "USD")},
    ],
)
def test_configuration_change_creates_new_profile(change):
    old = make_profile()
    new = old.revise(**change)
    assert new.profile_id != old.profile_id
    assert new.supersedes == old.profile_id
    assert new.profile_hash != old.profile_hash
    assert new.hash_matches()
    assert old.hash_matches()  # the old profile is untouched


def test_revise_drops_certification():
    old = make_profile().with_certification(make_certification())
    new = old.revise(limits=[])
    assert new.certification is None


def test_revise_refuses_certification_and_automatic_fields():
    profile = make_profile()
    for field_name in ["certification", "profile_id", "profile_hash", "supersedes", "effective_at"]:
        with pytest.raises(ProfileError):
            profile.revise(**{field_name: None})
    with pytest.raises(ProfileError):
        profile.revise()


# -- certification (same profile_id) ----------------------------------------


def test_certification_keeps_profile_id_but_changes_hash():
    uncertified = make_profile()
    certified = uncertified.with_certification(make_certification())
    assert certified.profile_id == uncertified.profile_id
    assert certified.effective_at == uncertified.effective_at
    assert certified.supersedes == uncertified.supersedes
    assert certified.profile_hash != uncertified.profile_hash
    assert certified.hash_matches()

    removed = certified.with_certification(None)
    assert removed.profile_id == uncertified.profile_id
    assert removed.profile_hash == uncertified.profile_hash


def test_certification_date_must_be_timestamp():
    with pytest.raises(ProfileError):
        Certification("self-tested", "me", "2026-11-29", "0.1.0")


# -- saving, loading and tamper detection -----------------------------------


def test_round_trip_through_json():
    profile = make_profile().with_certification(make_certification())
    stored = canonical_json(profile.to_dict())
    loaded = Profile.from_dict(json.loads(stored))
    assert loaded == profile
    assert loaded.profile_hash == profile.profile_hash
    assert loaded.hash_matches()


def test_edited_limit_is_detected():
    data = make_profile().to_dict()
    data["limits"][0]["value"] = "5000.00"
    assert not Profile.from_dict(data).hash_matches()


def test_faked_certification_is_detected():
    data = make_profile().to_dict()
    data["certification"] = make_certification("certified").to_dict()
    assert not Profile.from_dict(data).hash_matches()


def test_edited_fail_closed_threshold_is_detected():
    data = make_profile().to_dict()
    data["fail_closed_threshold"]["amount"] = "100000.00"
    assert not Profile.from_dict(data).hash_matches()
