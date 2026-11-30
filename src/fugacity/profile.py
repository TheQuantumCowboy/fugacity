"""Agent profile declaration (spec 2.01).

A profile is the fixed "spec sheet" an agent runs under: which model and
exact version, a hash of its system prompt, which tools it may use, and its
hard limits. Every session points to exactly one profile.

Key behaviours:
  - A profile cannot be changed in place.
  - Changing the configuration (model, system prompt, tools, limits, or the
    fail-closed threshold) goes through revise(), which returns a brand-new
    profile with a new profile_id that records which profile it supersedes
    (2.01.D, management of change). The new profile starts uncertified,
    because a new profile is a recertification trigger (3.06).
  - Adding or updating the certification goes through with_certification(),
    which keeps the same profile_id. Only profile_hash changes.
  - profile_hash is the SHA-256 of the whole declaration, certification
    included, so if anyone edits a stored profile (even just to fake a
    certification), hash_matches() returns False (used by verify check 7).
  - Model versions must be pinned. Aliases such as "latest" are refused.
  - fail_closed_threshold (3.05) is required: actions above it must stop
    if recording fails.

Not in v0.1: signing the declaration with the deployer's key (2.01.E).
deployer_id is accepted as a plain string until keys exist.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from .formats import (
    SPEC_VERSION,
    Amount,
    FormatError,
    currency,
    hash_object,
    is_hash,
    is_timestamp,
    is_uuid7,
    money,
    new_id,
    now_timestamp,
    sha256_of_text,
)

TOOL_SCOPES = ("read", "write", "spend")

# Limit types from 2.01.B.
SPEND_PER_TRANSACTION = "spend_per_transaction"
SPEND_PER_SESSION = "spend_per_session"
SPEND_PER_DAY = "spend_per_day"
APPROVAL_THRESHOLD = "approval_threshold"
COUNTERPARTY_ALLOWLIST = "counterparty_allowlist"
CATEGORY_ALLOWLIST = "category_allowlist"

MONEY_LIMIT_TYPES = (SPEND_PER_TRANSACTION, SPEND_PER_SESSION, SPEND_PER_DAY, APPROVAL_THRESHOLD)
LIST_LIMIT_TYPES = (COUNTERPARTY_ALLOWLIST, CATEGORY_ALLOWLIST)
LIMIT_TYPES = MONEY_LIMIT_TYPES + LIST_LIMIT_TYPES

# Default unit for allowlist limits, which hold names rather than money.
_LIST_LIMIT_UNITS = {COUNTERPARTY_ALLOWLIST: "counterparty_id", CATEGORY_ALLOWLIST: "category"}

ENFORCED_BY = ("code", "model")

# Model "versions" that are really moving pointers, not pinned versions.
_VERSION_ALIASES = {"latest", "default", "stable", "current", "newest", "auto"}


class ProfileError(ValueError):
    """A profile declaration breaks a rule in spec 2.01."""


def _require_text(value, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProfileError(f"{what} must be a non-empty string")
    return value


# ---------------------------------------------------------------------------
# Parts of a profile
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Model:
    """The model the agent uses, pinned to an exact version."""

    provider: str
    name: str
    version: str

    def __post_init__(self):
        _require_text(self.provider, "model.provider")
        _require_text(self.name, "model.name")
        _require_text(self.version, "model.version")
        lowered = self.version.strip().lower()
        if lowered in _VERSION_ALIASES or "latest" in lowered:
            raise ProfileError(
                f"model.version {self.version!r} is an alias; pin an exact version (2.01)"
            )

    def to_dict(self) -> dict:
        return {"provider": self.provider, "name": self.name, "version": self.version}

    @classmethod
    def from_dict(cls, data: dict) -> "Model":
        return cls(provider=data["provider"], name=data["name"], version=data["version"])


@dataclass(frozen=True)
class Tool:
    """A tool the agent may use, what kind of access it has, and where it may reach."""

    tool_id: str
    scope: str
    allowed_endpoints: tuple = ()

    def __post_init__(self):
        _require_text(self.tool_id, "tool_id")
        if self.scope not in TOOL_SCOPES:
            raise ProfileError(f"tool {self.tool_id!r}: scope must be one of {TOOL_SCOPES}")
        endpoints = tuple(self.allowed_endpoints)
        for endpoint in endpoints:
            _require_text(endpoint, f"tool {self.tool_id!r} endpoint")
        object.__setattr__(self, "allowed_endpoints", endpoints)

    def to_dict(self) -> dict:
        return {
            "tool_id": self.tool_id,
            "scope": self.scope,
            "allowed_endpoints": list(self.allowed_endpoints),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Tool":
        return cls(
            tool_id=data["tool_id"],
            scope=data["scope"],
            allowed_endpoints=tuple(data.get("allowed_endpoints", ())),
        )


@dataclass(frozen=True)
class Limit:
    """One limit on what the agent may do.

    For money limits, value is a decimal string ("500.00") and unit is the
    currency code ("USD"). For allowlists, value is a list of allowed names
    and unit says what they are ("counterparty_id" or "category").

    enforced_by="code" means a hard limit that code checks before the action.
    enforced_by="model" means the model was only asked to respect it, so it is
    recorded but treated as advisory (2.01.C).
    """

    limit_id: str
    type: str
    value: object
    unit: str | None = None
    enforced_by: str = "code"

    def __post_init__(self):
        _require_text(self.limit_id, "limit_id")
        if self.type not in LIMIT_TYPES:
            raise ProfileError(f"limit {self.limit_id!r}: type must be one of {LIMIT_TYPES}")
        if self.enforced_by not in ENFORCED_BY:
            raise ProfileError(f"limit {self.limit_id!r}: enforced_by must be 'code' or 'model'")

        try:
            if self.type in MONEY_LIMIT_TYPES:
                object.__setattr__(self, "value", money(self.value))
                object.__setattr__(self, "unit", currency(self.unit))
            else:
                if isinstance(self.value, str):
                    raise ProfileError(f"limit {self.limit_id!r}: allowlist value must be a list")
                items = tuple(self.value)
                for item in items:
                    _require_text(item, f"limit {self.limit_id!r} allowlist entry")
                object.__setattr__(self, "value", items)
                object.__setattr__(self, "unit", self.unit or _LIST_LIMIT_UNITS[self.type])
        except FormatError as exc:
            raise ProfileError(f"limit {self.limit_id!r}: {exc}") from exc

    @property
    def is_hard(self) -> bool:
        """True if code enforces this limit (not just the model)."""
        return self.enforced_by == "code"

    def to_dict(self) -> dict:
        value = list(self.value) if self.type in LIST_LIMIT_TYPES else self.value
        return {
            "limit_id": self.limit_id,
            "type": self.type,
            "value": value,
            "unit": self.unit,
            "enforced_by": self.enforced_by,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Limit":
        return cls(
            limit_id=data["limit_id"],
            type=data["type"],
            value=data["value"],
            unit=data.get("unit"),
            enforced_by=data["enforced_by"],
        )


@dataclass(frozen=True)
class Certification:
    """Who tested this profile, when, and against which suite version (optional)."""

    status: str
    certifier: str
    date: str
    suite_version: str

    def __post_init__(self):
        _require_text(self.status, "certification.status")
        _require_text(self.certifier, "certification.certifier")
        _require_text(self.suite_version, "certification.suite_version")
        if not is_timestamp(self.date):
            raise ProfileError("certification.date must be an RFC 3339 UTC millisecond timestamp")

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "certifier": self.certifier,
            "date": self.date,
            "suite_version": self.suite_version,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Certification":
        return cls(**{k: data[k] for k in ("status", "certifier", "date", "suite_version")})


# ---------------------------------------------------------------------------
# The profile itself
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Profile:
    """A declared, fixed agent configuration (spec 2.01).

    Create one with Profile.declare(...). Change one with profile.revise(...).
    Load one from a stored record with Profile.from_dict(...).
    """

    profile_id: str
    effective_at: str
    deployer_id: str
    model: Model
    system_prompt_hash: str
    fail_closed_threshold: Amount
    tools: tuple = ()
    limits: tuple = ()
    certification: Certification | None = None
    supersedes: str | None = None
    spec_version: str = SPEC_VERSION
    # Filled in by declare()/revise(); read from the file by from_dict().
    profile_hash: str = field(default="", compare=False)

    def __post_init__(self):
        if not is_uuid7(self.profile_id):
            raise ProfileError("profile_id must be a UUIDv7")
        if not is_timestamp(self.effective_at):
            raise ProfileError("effective_at must be an RFC 3339 UTC millisecond timestamp")
        _require_text(self.deployer_id, "deployer_id")
        if not isinstance(self.model, Model):
            raise ProfileError("model must be a Model")
        if not is_hash(self.system_prompt_hash):
            raise ProfileError("system_prompt_hash must look like sha256:<64 hex>")
        if not isinstance(self.fail_closed_threshold, Amount):
            raise ProfileError('fail_closed_threshold must be an Amount, e.g. Amount("250.00", "USD")')
        if self.certification is not None and not isinstance(self.certification, Certification):
            raise ProfileError("certification must be a Certification or None")
        if self.supersedes is not None and not is_uuid7(self.supersedes):
            raise ProfileError("supersedes must be a UUIDv7 profile_id")

        tools = tuple(self.tools)
        limits = tuple(self.limits)
        if not all(isinstance(t, Tool) for t in tools):
            raise ProfileError("tools must be Tool objects")
        if not all(isinstance(lim, Limit) for lim in limits):
            raise ProfileError("limits must be Limit objects")
        _require_unique([t.tool_id for t in tools], "tool_id")
        _require_unique([lim.limit_id for lim in limits], "limit_id")
        object.__setattr__(self, "tools", tools)
        object.__setattr__(self, "limits", limits)

    # -- creating and changing profiles ------------------------------------

    @classmethod
    def declare(
        cls,
        *,
        deployer_id: str,
        model: Model,
        system_prompt: str,
        fail_closed_threshold: Amount,
        tools=(),
        limits=(),
        certification: Certification | None = None,
    ) -> "Profile":
        """Declare a new profile. Only the system prompt's hash is kept, not its text."""
        _require_text(system_prompt, "system_prompt")
        draft = cls(
            profile_id=new_id(),
            effective_at=now_timestamp(),
            deployer_id=deployer_id,
            model=model,
            system_prompt_hash=sha256_of_text(system_prompt),
            fail_closed_threshold=fail_closed_threshold,
            tools=tools,
            limits=limits,
            certification=certification,
        )
        return draft._with_hash()

    def revise(self, *, system_prompt: str | None = None, **changes) -> "Profile":
        """Return a NEW profile with the given configuration changes, a new
        profile_id, and supersedes set to this profile's ID. This profile is
        left untouched.

        Allowed changes: deployer_id, model, system_prompt, tools, limits,
        fail_closed_threshold. The new profile has no certification; add one
        with with_certification() once it has been tested.

        Example: new = old.revise(limits=[...]) or old.revise(system_prompt="...")
        """
        allowed = {"deployer_id", "model", "tools", "limits", "fail_closed_threshold"}
        bad = set(changes) - allowed
        if bad:
            hint = " (use with_certification() for certification)" if "certification" in bad else ""
            raise ProfileError(f"revise() cannot change {sorted(bad)}{hint}")
        if system_prompt is not None:
            changes["system_prompt_hash"] = sha256_of_text(_require_text(system_prompt, "system_prompt"))
        if not changes:
            raise ProfileError("revise() needs at least one change")
        revised = replace(
            self,
            profile_id=new_id(),
            effective_at=now_timestamp(),
            supersedes=self.profile_id,
            certification=None,
            profile_hash="",
            **changes,
        )
        return revised._with_hash()

    def with_certification(self, certification: Certification | None) -> "Profile":
        """Return this same profile (same profile_id) with its certification
        added, updated, or removed (pass None). Only profile_hash changes."""
        return replace(self, certification=certification, profile_hash="")._with_hash()

    def _with_hash(self) -> "Profile":
        return replace(self, profile_hash=self.compute_hash())

    # -- hashing ------------------------------------------------------------

    def _declaration(self) -> dict:
        """Everything in the profile except profile_hash itself."""
        data = {
            "spec_version": self.spec_version,
            "profile_id": self.profile_id,
            "effective_at": self.effective_at,
            "deployer_id": self.deployer_id,
            "model": self.model.to_dict(),
            "system_prompt_hash": self.system_prompt_hash,
            "fail_closed_threshold": self.fail_closed_threshold.to_dict(),
            "tools": [t.to_dict() for t in self.tools],
            "limits": [lim.to_dict() for lim in self.limits],
        }
        if self.certification is not None:
            data["certification"] = self.certification.to_dict()
        if self.supersedes is not None:
            data["supersedes"] = self.supersedes
        return data

    def compute_hash(self) -> str:
        """SHA-256 of the canonical declaration (2.01 profile_hash)."""
        return hash_object(self._declaration())

    def hash_matches(self) -> bool:
        """True if the stored profile_hash matches the declaration's contents."""
        return self.profile_hash == self.compute_hash()

    # -- lookups ------------------------------------------------------------

    def limit(self, limit_id: str) -> Limit:
        """Find a limit by its ID."""
        for lim in self.limits:
            if lim.limit_id == limit_id:
                return lim
        raise KeyError(f"profile has no limit {limit_id!r}")

    def tool(self, tool_id: str) -> Tool:
        """Find a tool by its ID."""
        for t in self.tools:
            if t.tool_id == tool_id:
                return t
        raise KeyError(f"profile has no tool {tool_id!r}")

    # -- saving and loading ---------------------------------------------------

    def to_dict(self) -> dict:
        """The full declaration, including profile_hash, ready to write as JSON."""
        data = self._declaration()
        data["profile_hash"] = self.profile_hash
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Profile":
        """Load a stored profile. The stored hash is kept as-is (not recomputed),
        so a tampered profile loads but hash_matches() returns False."""
        certification = data.get("certification")
        return cls(
            spec_version=data["spec_version"],
            profile_id=data["profile_id"],
            effective_at=data["effective_at"],
            deployer_id=data["deployer_id"],
            model=Model.from_dict(data["model"]),
            system_prompt_hash=data["system_prompt_hash"],
            fail_closed_threshold=Amount.from_dict(data["fail_closed_threshold"]),
            tools=tuple(Tool.from_dict(t) for t in data.get("tools", ())),
            limits=tuple(Limit.from_dict(lim) for lim in data.get("limits", ())),
            certification=Certification.from_dict(certification) if certification else None,
            supersedes=data.get("supersedes"),
            profile_hash=data.get("profile_hash", ""),
        )


def _require_unique(ids: list, what: str) -> None:
    seen = set()
    for item in ids:
        if item in seen:
            raise ProfileError(f"duplicate {what}: {item!r}")
        seen.add(item)
