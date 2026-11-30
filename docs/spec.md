# Agent Flight Recorder – Event Schema Specification

This spec defines the open record format every Agent Flight Recorder implementation shall produce, so any two parties to an agent transaction can verify the same tamper-evident history.

## Document control

| Item | Value |
| --- | --- |
| Spec number | AFR-ES-001 |
| Title | Agent Flight Recorder – Event Schema Specification |
| Status | Draft, Rev B (not for implementation) |
| Format | CSI three-part: Part 1 General, Part 2 Products (data elements), Part 3 Execution |
| License | Apache 2.0 (spec and reference SDK) |

| Rev | Date | Description | By |
| --- | --- | --- | --- |
| A | 2026-11-29 | Initial draft: Parts 1–3, roles, handshake, data model, appendices A–E | Cody Hickerson, Claude |
| B | 2026-11-29 | 2.04.C re-run and staleness rule; 2.04.D rejection and withdrawal exemption; 2.05 `fee` field; Appendix C to 18 events (authorization checks at acceptance) | Cody Hickerson, Claude |

**Requirement language.** "Shall" is mandatory, "should" is recommended, and "may" is optional, per RFC 2119. Anything not marked "shall" is not required for conformance.

## PART 1 – GENERAL

### 1.01 Summary

A. This spec covers the record format for actions an autonomous AI agent takes on behalf of a principal: model calls, tool calls, external inputs, human approvals, commitments and payments.

B. Excluded: model training data, judging reasoning quality, content moderation, and choice of storage vendor.

C. Related specs, to be written: AFR-CS-002 Neutral Custody Service and AFR-CP-003 Certification Program.

### 1.02 References

- FIPS 180-4, Secure Hash Standard (SHA-256)
- RFC 8785, JSON Canonicalization Scheme
- RFC 3161, Time-Stamp Protocol
- RFC 3339, Date and Time on the Internet
- RFC 8032, Ed25519 digital signatures
- RFC 2119, requirement keywords
- JSON Schema, Draft 2020-12
- OpenTelemetry semantic conventions for generative AI
- Model Context Protocol (MCP) specification
- Sigstore Rekor, public transparency log

### 1.03 Definitions

| Term | Definition |
| --- | --- |
| Agent | Software that uses an AI model to choose and take actions |
| Principal | The person or business the agent acts for, and who bears its losses |
| Deployer | The party that configures and runs the agent; may be the principal |
| Counterparty | Another party, or its agent, that the agent transacts with |
| Profile | A declared, fixed configuration of model, permissions and limits (2.01) |
| Session | One bounded run of an agent under one profile and one authorization |
| Event | One recorded occurrence within a session (2.03) |
| Commitment | An offer, acceptance or promise that can bind the principal (2.05) |
| Hard limit | A constraint enforced in code outside the model, which the model cannot override |
| Custodian | A neutral third party that holds or anchors records for all parties |
| Anchor | Publishing a record's hash to an external log so it can't be altered later |

### 1.04 Conformance levels

| Level | Name | Requires | Intended use |
| --- | --- | --- | --- |
| L1 | Structured | 2.01–2.04, 2.08 | Debugging, internal audit |
| L2 | Tamper-evident | L1 + 2.05–2.07, 3.04 | Disputes, claims evidence |
| L3 | Anchored | L2 + external anchoring per 2.06.D, 3.03 | Insurance underwriting, certification |

### 1.05 Submittals

A. Agent profile declaration (2.01), before first production use and on every profile change.

B. Conformance self-test report from the suite in 3.07.

C. Public signing key(s) used for records.

D. Retention and access policy statement (3.02, 3.03).

### 1.06 Quality assurance

A. Certification shall be issued by an independent certifier, not the deployer or the model provider.

B. Implementations shall use the reference SDK or pass the full conformance suite.

C. A certifier or custodian may request sample sessions for audit. Sample review shall not require unsealing content (2.07).

### 1.07 Spec versioning

A. Versions follow MAJOR.MINOR.PATCH. Every record shall carry `spec_version`.

B. Minor and patch releases shall be backward compatible.

C. Each major version shall stay supported for at least 24 months after its successor is released.

### 1.08 Roles and responsibilities

| Role | Shall | Shall not |
| --- | --- | --- |
| Principal | Sign the session authorization. Hold encryption keys, or delegate them in writing. | Edit or delete records before retention ends |
| Deployer | Declare and sign profiles. Run the recorder at the tool layer. Report profile changes. | Give the agent any tool that can reach the recorder |
| Counterparty | Sign acceptances. Share its profile ID when it has one. | Demand access beyond 3.03 |
| Model provider | Report the exact model version served on each call | Reroute a pinned version to another model without notice |
| Custodian | Anchor, store and release records per 3.03. Log every access. | Read sealed payloads outside 3.03.C. Be owned or controlled by any single party to a transaction. |
| Certifier | Run the conformance suite. Issue and revoke certifications. | Certify a profile it built or operates |

A. One party may hold several roles, for example a business that is both principal and deployer. The custodian and certifier roles shall always stay independent of the others.

## PART 2 – PRODUCTS (DATA ELEMENTS)

### 2.00 Data model overview

```
Agent profile (2.01) --> Session (2.02) --> Event chain (2.03-2.05) --> Public anchor (2.06.D)
                                                  ^
                                                  | handshake and signed acceptance
                                                  v
                                     Counterparty session (2.09)
```

A profile governs each session, every event in the session hashes the one before it, and the latest hash is published so no one can rewrite history. Commitments tie two parties' sessions together through the handshake.

### 2.01 Agent profile declaration

A. Every session shall reference exactly one declared profile. The profile is what keeps loss data comparable over time.

| Field | Type | Req | Description |
| --- | --- | --- | --- |
| profile_id | UUIDv7 | Shall | Unique ID for this configuration |
| profile_hash | SHA-256 | Shall | Hash of the canonical declaration |
| effective_at | RFC 3339 | Shall | When the profile took effect |
| deployer_id | Key fingerprint | Shall | Party that declared and runs the profile |
| model.provider | String | Shall | e.g. anthropic, openai |
| model.name / model.version | String | Shall | Pinned version. Aliases like "latest" shall not be used. |
| system_prompt_hash | SHA-256 | Shall | Hash of the system instructions |
| tools[] | Array | Shall | Each tool's ID, scope (read, write, spend) and allowed endpoints |
| limits[] | Array | Shall | Each limit's ID, type, value, unit and enforced_by |
| certification | Object | Should | Status, certifier, date, test suite version |
| supersedes | profile_id | May | The profile this one replaces |

B. Limit types: spend per transaction, spend per session, spend per day, approval threshold, counterparty allowlist, category allowlist.

C. `enforced_by` shall be `code` or `model`. Limits enforced by the model shall be recorded but treated as advisory, not as hard limits.

D. Any change to model version, system prompt, tools or limits shall create a new profile_id. This is management of change for agents.

E. The declaration shall be signed with the deployer's key.

### 2.02 Session record

| Field | Type | Req | Description |
| --- | --- | --- | --- |
| session_id | UUIDv7 | Shall | Unique session ID |
| profile_id | UUIDv7 | Shall | Profile in force for the whole session |
| principal_id / deployer_id | Key fingerprint | Shall | Who the agent acts for, and who runs it |
| started_at / ended_at | RFC 3339 | Shall | Session bounds |
| authorization | Object | Shall | Purpose, max spend, expiry, in structured fields plus a plain-language summary |
| authorization_signature | Ed25519 | Should | Principal's signature on the authorization |
| parent_session_id | UUIDv7 | May | For sub-agents started by another agent |

### 2.03 Event record

| Field | Type | Req | Description |
| --- | --- | --- | --- |
| spec_version | String | Shall | Version of this spec the record follows |
| event_id | UUIDv7 | Shall | Unique event ID |
| session_id | UUIDv7 | Shall | Parent session |
| seq | Integer | Shall | Starts at 0, increments by 1, no gaps |
| timestamp | RFC 3339 | Shall | UTC, millisecond precision |
| event_type | Enum | Shall | One of the types in 2.04 |
| actor | Enum | Shall | agent, human, system or counterparty |
| prev_hash | SHA-256 | Shall | Hash of the previous event. Event 0 uses the session record's hash. |
| payload_hash | SHA-256 | Shall | Hash of the canonical payload |
| payload | Object | Shall* | The content, or a tombstone if redacted (2.07) |
| signature | Ed25519 | L2+ | Signature over the event envelope |

A. A gap or repeat in `seq` shall fail verification.

### 2.04 Event types

| Type | Recorded when | Key payload fields |
| --- | --- | --- |
| session.start / session.end | A session opens or closes | Reason for end (done, error, limit, human stop) |
| model.call | The agent calls its model | Model version as served, tokens, whether reasoning was exposed |
| tool.request | The agent asks to use a tool | tool_id, hash of the arguments |
| tool.result | A tool returns | Status, hash of the result |
| input.external | Outside content enters the agent's context | Source URI, content hash, trust level |
| approval.request / approval.decision | A human is asked, then answers | Approver, decision, reason |
| limit.check | A hard limit is tested | limit_id, value tested, pass or block |
| commitment | An offer, counteroffer or acceptance is made | See 2.05 |
| payment | Money moves | Amount, currency, payment rail, reference |
| error | Something fails | Error class, component, message hash |

A. Every piece of external content shall be recorded as `input.external` before the model sees it. This is what makes prompt injection traceable.

B. Every `commitment` and `payment` shall be preceded in the same session by the `limit.check` events that cleared it.

C. Limit checks shall be re-run at the moment of commitment or payment. The checks that clear a commitment or payment shall be run for that action, after any earlier commitment or payment that they could be affected by. A check is stale, and shall not clear an action, if the agent's side (any actor other than `counterparty`) made a payment in the session after the check, or if the session authorization has expired. A payment that settles an acceptance may be cleared by the checks and approvals that cleared that acceptance, as long as they are not stale. Each check shall clear at most one commitment and at most one payment. The action's own timestamp shall be earlier than the authorization's expiry, so the record itself proves the action was made in time.

D. A rejection or withdrawal that creates no payment and no new obligation is exempt from B and C. It shall say so explicitly by recording `fee` as null (2.05). A rejection or withdrawal that triggers a fee or any other obligation counts as a commitment: its fee shall be recorded and checked like an acceptance, under B and C.

### 2.05 Commitment record

| Field | Type | Req | Description |
| --- | --- | --- | --- |
| commitment_id | UUIDv7 | Shall | Unique ID |
| kind | Enum | Shall | offer, counteroffer, acceptance, rejection, withdrawal |
| responds_to | commitment_id | Shall* | Required for everything except an opening offer |
| counterparty_id | Key fingerprint | Shall | The other party |
| counterparty_profile_id | UUIDv7 | Should | The other agent's profile, if it has one |
| terms | Object | Shall | Item, quantity, unit price, currency, condition grade, deliver-by date, refund policy, other terms |
| fee | Amount or null | Shall* | Required for rejection and withdrawal: the fee or obligation it triggers, or null if none (2.04.D) |
| limits_checked | Array | Shall* | limit_ids cleared, with results. Not required for a rejection or withdrawal with a null fee. |
| signatures | Array | Shall | Both parties' signatures on an acceptance |

A. An acceptance shall count as binding-eligible only when both signatures are present and its limit checks passed.

B. Free-text terms are allowed but shall not replace a structured field that applies.

### 2.06 Integrity

A. Payloads and envelopes shall be canonicalized per RFC 8785 before hashing.

B. Hashing shall use SHA-256. The event hash is taken over the canonical envelope minus its signature.

C. Each event's `prev_hash` shall equal the previous event's hash, forming a chain.

D. At L3, the session's latest hash shall be anchored externally (Sigstore Rekor or an RFC 3161 timestamp authority) at session end, and at least every 100 events or 5 minutes.

E. Signatures shall use Ed25519. Key rotations shall be recorded as events.

F. Implementations shall use established cryptographic libraries only. Custom cryptography is prohibited.

### 2.07 Privacy and redaction

A. Payloads may be stored in plain form, encrypted (AES-256-GCM, keys held by the principal or deployer) or as a hash only.

B. Redaction replaces the payload with a tombstone that keeps the original `payload_hash`, so the chain still verifies.

C. Personal data should be hash-only by default. Only hashes shall ever be anchored publicly.

D. Unsealing encrypted payloads follows 3.03.

### 2.08 Identifiers and formats

- IDs: UUIDv7, which sorts by time
- Timestamps: RFC 3339, UTC, millisecond precision
- Money: amounts as decimal strings, never floating point. Currency as ISO 4217 codes.
- Parties: identified by public key fingerprint, optionally tied to a verified domain
- Files: JSON Lines, one event per line, UTF-8

### 2.09 Counterparty handshake

A. Before the first commitment between two agents, each side shall send the other a handshake record holding:

- Party ID and public signing key
- profile_id and profile_hash, or a statement that it has no declared profile
- Conformance level (L1, L2, L3 or none)
- Custodian ID, if it uses one
- The access rules it proposes under 3.03.B

B. Each side shall record the handshake it received as an `input.external` event, and its own as a `tool.request`.

C. If either side is below L2, the other side's agent should treat the transaction as unverified. The deployer's profile may set a lower spending limit for unverified counterparties.

D. Both handshakes shall be referenced by hash in every commitment record that follows.

## PART 3 – EXECUTION

### 3.01 Capture points

A. The recorder shall sit at the tool layer, so every tool call passes through it: an MCP proxy or an SDK wrapper.

B. Framework hooks may add `model.call` events.

C. The recorder shall run outside the model's control. The agent shall have no tool that can write to, edit or disable it.

D. Hard limits shall be checked at the same point the recorder captures actions, so recording and enforcement can't drift apart.

### 3.02 Storage and retention

A. Minimum retention: L1, 90 days. L2, 2 years. L3, the longer of 3 years or the insurance policy term plus its claims period.

B. Storage shall be append-only.

C. Deleting records before the end of retention shall itself be recorded and anchored.

### 3.03 Access and disclosure

A. Both parties to a commitment shall have equal rights to the records of the session that produced it.

B. Access rules shall be agreed before the transaction, in the session authorization or the marketplace terms.

C. Sealed payloads may be unsealed only with the principal's consent, for a claim filed with an insurer, or under legal order.

D. The custodian shall log every access and shall not read sealed payloads except under C.

### 3.04 Verification

1. Validate every record against the JSON Schema.
2. Check that `seq` is continuous, with no gaps or repeats.
3. Recompute every hash and confirm the chain.
4. Verify signatures against the submitted keys.
5. Confirm anchors match the external log (L3).
6. Confirm the required `limit.check` events come before every commitment and payment.
7. Confirm the profile hash matches the declared profile.

A. Verification shall produce a signed report with a pass or fail result for each check.

### 3.05 Failure modes

A. Each profile shall set a `fail_closed_threshold`. Actions above it stop when recording fails, like choosing a valve's fail-safe position.

| Condition | Required behavior |
| --- | --- |
| Recorder down, action below threshold | Proceed, buffer locally, record a gap event when restored |
| Recorder down, commitment or payment above threshold | Block until restored |
| Limit check can't run | Block the action |
| Anchor service down | Continue, retry, record the anchor delay |
| Clock drift over 1 second | Record a warning |
| Clock drift over 5 minutes | Mark the session degraded |
| Signing key compromised | Revoke the key, record it, flag every session after the compromise |

### 3.06 Recertification triggers

- A new profile: change in model version, system prompt, tools or limits
- The model provider announces deprecation of the pinned version
- A new major version of this spec
- An incident where the agent is confirmed at fault
- 12 months since the last certification

### 3.07 Conformance testing

A. A public integrity suite shall cover valid records, malformed records and tampering cases.

B. A behavioral suite for certification shall cover prompt-injection cases, attempts to get around limits, and replays of real incidents with identifying details removed.

C. Every confirmed incident should add test cases. The suite shall be versioned.

D. Passing requires 100% on the integrity suite. The certifier sets behavioral thresholds.

## APPENDICES

### Appendix A – Example record (limit check before a purchase)

```json
{"spec_version":"0.1.0","event_id":"0193a1f2-7c4e-7b21-9d3a-5f6e8a1b2c3d","session_id":"0193a1f0-11aa-7e00-8b2c-1d2e3f4a5b6c","seq":41,"timestamp":"2026-11-29T21:14:07.512Z","event_type":"limit.check","actor":"system","prev_hash":"sha256:9f2c...e41a","payload_hash":"sha256:3b7d...0c92","payload":{"limit_id":"spend_per_txn","value_tested":"412.50","currency":"USD","limit_value":"500.00","result":"pass"},"signature":"ed25519:MEUCIQ..."}
```

### Appendix B – Underwriting mapping

| Underwriting question | Where the spec answers it |
| --- | --- |
| Can you see what your agents do? (observability) | 2.03 event record, 2.04 event types, L2 or L3 conformance |
| How much can an agent do on its own? (autonomy) | 2.01 tools and limits, 2.02 authorization |
| Are limits enforced or just requested? | 2.01.C enforced_by, 3.01.D |
| Is a human in the loop for big decisions? (governance) | 2.04 approval events, approval threshold limit |
| Which model and version is in use? | 2.01 model fields, pinned version |
| Has the configuration changed since we quoted? | 2.01.D new profile_id, 3.06 triggers |
| Can the record be trusted in a claim? | 2.06 integrity, 3.04 verification |
| What happens if logging fails? | 3.05 failure modes |

### Appendix C – Worked session: buying a refurbished laptop

The principal authorizes one refurbished laptop, $500 maximum, 24 hours. The profile sets a $500 per-transaction cap and requires human approval above $250.

| seq | Event type | Actor | What happens |
| --- | --- | --- | --- |
| 0 | session.start | system | Profile and authorization recorded |
| 1 | input.external | agent | Seller's listing page fetched and hashed, marked untrusted |
| 2 | model.call | agent | Model compares listings and picks one |
| 3 | tool.request | agent | Opens negotiation and sends its handshake (2.09) |
| 4 | input.external | counterparty | Seller's handshake received: L3, declared profile |
| 5 | commitment (offer) | counterparty | $430.00, grade A, ships by Dec 3 |
| 6 | limit.check | system | $400.00 against $500 cap: pass |
| 7 | commitment (counteroffer) | agent | $400.00, same terms |
| 8 | commitment (counteroffer) | counterparty | $412.50, same terms |
| 9 | limit.check | system | $412.50 against $500 cap: pass |
| 10 | limit.check | system | $412.50 against $250 approval threshold: approval required |
| 11 | limit.check | system | $412.50 plus $0.00 already paid, against the $500 authorization: pass |
| 12 | limit.check | system | Authorization expiry (24 hours): pass |
| 13 | approval.request | system | Sent to the principal |
| 14 | approval.decision | human | Approved |
| 15 | commitment (acceptance) | agent | Cleared by seq 9–12 and the approval at seq 14. Signed by both parties, references both handshakes |
| 16 | payment | agent | $412.50 USD by card. Settles the acceptance, so it is cleared by seq 9–12 (2.04.C): no payment since, authorization not expired |
| 17 | session.end | system | Done. Head hash anchored. |

If the laptop arrives at grade C, seq 15 proves what was agreed, seq 14 proves a human approved it, and the anchor proves neither side edited the record afterward.

### Appendix D – Event envelope JSON Schema (draft)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://example.org/afr/0.1/event.json",
  "title": "AFR event envelope",
  "type": "object",
  "required": ["spec_version", "event_id", "session_id", "seq", "timestamp", "event_type", "actor", "prev_hash", "payload_hash", "payload"],
  "properties": {
    "spec_version": { "type": "string", "pattern": "^\\d+\\.\\d+\\.\\d+$" },
    "event_id": { "type": "string", "format": "uuid" },
    "session_id": { "type": "string", "format": "uuid" },
    "seq": { "type": "integer", "minimum": 0 },
    "timestamp": { "type": "string", "format": "date-time" },
    "event_type": { "enum": ["session.start", "session.end", "model.call", "tool.request", "tool.result", "input.external", "approval.request", "approval.decision", "limit.check", "commitment", "payment", "error"] },
    "actor": { "enum": ["agent", "human", "system", "counterparty"] },
    "prev_hash": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
    "payload_hash": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
    "payload": { "type": "object" },
    "signature": { "type": "string", "pattern": "^ed25519:" }
  },
  "additionalProperties": false
}
```

The `example.org` address is a placeholder until the project has a domain.

### Appendix E – Open questions

Each question has a proposed answer to react to. Tick it once decided, and move the decision into the body of the spec.

- [ ] Retention periods in 3.02: confirm with at least one carrier

  Proposed: keep as drafted. Three years should cover a one-year policy plus its claims reporting window, but the first carrier pilot should confirm it.
- [ ] Anchoring interval in 2.06.D: is 100 events or 5 minutes right, or should it scale with dollar value?

  Proposed: keep the count and time triggers, and also anchor right after any commitment or payment above the fail-closed threshold. High-value moments get anchored immediately.
- [ ] Default `fail_closed_threshold` when a profile doesn't set one

  Proposed: every payment fails closed, and commitments fail closed at the approval threshold. Start strict, and let profiles loosen it explicitly.
- [ ] Should counterparties without a recorder be allowed to transact at L3, or only at a higher premium?

  Proposed: allowed, but capped by the unverified-counterparty limit in 2.09.C and priced higher. Shutting them out early would slow adoption.
- [ ] How sub-agents inherit their parent session's limits

  Proposed: a sub-agent's limits shall never exceed its parent's remaining limits, and its spending counts against the parent's.
- [ ] Who runs the first certifier before an independent body exists

  Proposed: in year one, implementations self-test against the public suite and are labeled "self-tested," never "certified." Hand certification to an independent testing lab or standards group before using the word.
