# Fugacity

Open source "flight recorder" for AI agents: a tamper-evident, hash-chained record of every action an agent takes. It's the foundation for later work on agent insurance, incident forensics, and loss data. The spec is AFR-ES-001 (Agent Flight Recorder Event Schema), written in CSI three-part format. If `docs/spec.md` exists, it is the source of truth. Section numbers below refer to it.

## Owner context

The owner is a chemical engineer, not a software engineer. Explain changes in plain language, keep code readable over clever, and say what each new file is for. Ask before adding dependencies.

## Current target: v0.1.0

In scope:
- `profile.py`: agent profile declaration (2.01). Pinned model version, tools, hard limits with `enforced_by`. Any change produces a new profile_id.
- `recorder.py`: sessions (2.02) and the event record envelope (2.03). Sequential `seq` with no gaps, `prev_hash` chaining, writes JSON Lines.
- `limits.py`: hard limits enforced in code (spend per transaction, approval threshold). Every check is recorded as a `limit.check` event. A failed check blocks the action.
- `verify.py` plus a `fugacity verify <file>` command line tool. Implements checks 1, 2, 3, 6 and 7 from 3.04 and prints pass/fail per check.
- An example that reproduces the Appendix C laptop purchase, plus a tamper demo showing `verify` catching an edited record.
- Tests with pytest.

Out of scope for v0.1 (planned for later): Ed25519 signatures, external anchoring (Rekor, RFC 3161), encryption and redaction, counterparty handshake, MCP proxy, framework integrations.

## Rules that must not be broken

- Hashing is SHA-256 over canonical JSON (sorted keys, no extra whitespace, UTF-8). Hash strings are formatted `sha256:<64 hex chars>`.
- Event 0's `prev_hash` is the hash of the session record.
- Money is stored as decimal strings, never floats. Currency uses ISO 4217 codes.
- Timestamps are RFC 3339 UTC with milliseconds. IDs are UUIDv7.
- Every `commitment` and `payment` event must be preceded by the `limit.check` events that cleared it (2.04.B).
- Never write custom cryptography. Use Python's standard library (`hashlib`) or established packages only.
- The recorder must not expose any way for an agent to edit or delete past events.
- Standard library only for v0.1 unless the owner approves a dependency.

## Commands

- Run tests: `python -m pytest`
- Build: `python -m build`
- Releases publish to PyPI automatically when a GitHub release is created (`.github/workflows/publish.yml`). Bump `version` in `pyproject.toml` before tagging.
