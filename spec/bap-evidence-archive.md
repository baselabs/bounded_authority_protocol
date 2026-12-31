<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evidence archive

Profile `io.bounded-authority/evidence-archive`, content revision 1. Requirement prefix `REQ-EA-`.

An evidence archive lets a recipient check, offline, that the evidence files they hold are exactly
the files an authority signed for, and read the typed records inside them. An archive is a lineage
of generations. Each generation is one signed inventory plus the parts it names.

Verification proves what the signer declared at capture. It never proves that the signer declared
everything it held, that a recorded effect happened, or that anything is authorized. Continuity
beyond one generation comes from the recipient's own retained checkpoint.

## Common rules

**REQ-EA-JSON.** Inventories and record pages are objects in exact RFC 8785 bytes, closed at every
level, of at most `content_bytes`. Unknown, missing, duplicate and mistyped members refuse. Every
member is present; a member that may have no value is null.

| Term | Value |
|---|---|
| identifier | Nonempty UTF-8 text without control characters, within `identifier_bytes` |
| code | `[a-z]` followed by at most 63 of `[a-z0-9_]` |
| digest | Canonical unpadded base64url of 32 bytes that are not all zero |
| hash | As digest, but all zero is allowed (a chain's genesis predecessor) |
| time | Integer Unix time in microseconds; member names end in `_us` |
| signed time | Integer exactly as signed in an anchor or key transition, in the record's `unit` |
| unit | `seconds` or `microseconds` |

**REQ-EA-OPAQUE.** Every reference is an identifier the producer scopes to the subject. The same
source object keeps the same reference across kinds and generations. Producers MUST NOT put a
organization, account or person identifier in a reference; no verifier can detect one. Values fixed by
signed bytes are exempt, because scoping them would break the signature: chain, anchor, transition
and key identifiers. A producer that must hide those values has to choose opaque ones before signing.

**REQ-EA-UNIT.** The anchored-export contract compares anchor times, transition times and key
windows as integers and does not name their unit. One producer uses one unit for all three. A record
that carries them names it in `unit`, and a caller's pin names its own. Different units refuse
before any comparison. A verifier never converts or guesses.

## Inventory

**REQ-EA-INVENTORY.** An inventory has exactly these members.

| Member | Value |
|---|---|
| `v` | Integer `1` |
| `profile` | The profile identifier |
| `subject` | Identifier of the evidence stream's owner |
| `schedule` | Identifier of the capture schedule |
| `run` | Identifier of the capture run |
| `captured_at_us` | Time of the capture boundary |
| `more` | Boolean; true when the same run continues in the next capture generation |
| `amends` | Null for a capture; the amended generation's assertion digest for an amendment |
| `parts` | Array of 0 to 256 part entries, strictly ascending by the UTF-8 bytes of `ref` |

**REQ-EA-PART.** A part entry has exactly `ref`, `kind`, `digest`, `length` and `records`. `digest`
is plain SHA-256 over the part's complete bytes, so a segment's inventory digest, anchored-export
digest and witnessed digest are the same value. `length` is the byte count. References are unique
within the inventory. A kind has these limits:

| `kind` | Bytes | `length` | `records` |
|---|---|---|---|
| A record kind below | One record page | 1 to `content_bytes` | 1 to 256 |
| `segment` | One anchored export | 1 to `archive_bytes` | Its consumption row count, 1 to `chain_rows` |
| `statement` | Bytes the recipient interprets under another contract | 1 to `content_bytes` | 1 |

A statement's bytes MUST identify their own contract. The profile proves only that they are the
bytes the signer named, so a reader never treats a statement as another contract's signed report.

An empty capture has no parts. It still advances the lineage, which proves that the run happened.

**REQ-EA-SIGN.** The producer signs the inventory with the existing
[content assertion profile](bap-content-assertion-v1.md). No new signature form or `typ` is defined.

| Claim | Value |
|---|---|
| `profile` | The profile identifier |
| `profile_digest` | SHA-256 of the UTF-8 profile identifier |
| `content_digest` | Content digest of the exact inventory bytes |
| `sub` | Unpadded base64url of the lineage digest |

The lineage digest keeps one lineage per subject and schedule:

```text
SHA-256(ASCII("BAP-EVIDENCE-ARCHIVE") || 0x00 || ASCII("LINEAGE") || 0x00 || L(subject) || L(schedule))
```

`L(value)` is the 8-byte big-endian byte length followed by the bytes. `gen` and `prev` carry the
lineage: captures and amendments share one sequence. A signer change does not start a new lineage.

## Record pages

**REQ-EA-PAGE.** A record page has exactly `v` (integer `1`), `profile` (the profile identifier),
`kind` and `records`. `records` is strictly ascending by the UTF-8 bytes of `ref`. `kind` and the
record count equal the inventory entry. Every record has `ref` and exactly the members of its kind.

| `kind` | Other members |
|---|---|
| `decision` | `at_us`; `verdict` (`allow` or `deny`); `reason` (code, null exactly when allowed); `execution` (code); `verification` (code); `grant` and `invocation` (identifier or null); `request`, `binding` and `proof` (digest or null); `binding_kind` (code, null exactly when `binding` is null); `verifier` (null, or an object with identifiers `package`, `profile`, `corpus`, `build` and time `at_us`); `artifact_format` (identifier or null) |
| `outcome` | `decision`; `state` (`completed`, `failed`, `indeterminate`); `effect` (`confirmed`, `not_executed`, `unknown`); `at_us` |
| `revocation` | `target_kind` (`grant` or `issuer_key`); `target`; `at_us`; `effective_at_us` (time or null); `key_fingerprint` (digest or null, null when the target is a grant) |
| `consumption` | `decision`; `chain`; `sequence` (at least 1); `segment` (identifier or null); `commitment` (digest or null) |
| `segment_context` | `segment`; `major` (1, 2 or 3); `unit`; `object_version`; `chain`; `start_anchor`; `end_anchor`; `transitions`; `keys` |
| `anchor` | `major`; `unit`; `compact` |
| `key_transition` | `major`; `unit`; `compact`; `next_key` (one historical public key) |
| `key_epoch` | `chain`; `effective_at_us`; `previous_key`; `next_key` (opaque identifiers) |
| `removal` | `segment`; `chain`; `first_sequence`; `last_sequence`; `row_count`; `previous_hash` (hash); `last_hash` (digest); `digest`; `at_us` |
| `witness` | `part`; `digest`; `witnessed_at_us`; `signature` (unpadded base64url of 64 bytes); `key_fingerprint`; `class` (`operator` or `independent`) |
| `witness_obligation` | `part`; `digest`; `state` (`pending` or `failed`); `at_us` |

**REQ-EA-RECORDS.** `unknown` and `indeterminate` stay as recorded and are never resolved by a
verifier. A decision's `execution` is the state at capture and can move later.
`binding` and `proof` may be keyed commitments; a recipient compares them and never recomputes them.
A revocation's `at_us` and `effective_at_us` can come from different clocks, so no order between them
is required. In a removal, `row_count` equals `last_sequence - first_sequence + 1`. Signed
bytes are the one source of an anchor's or transition's values. A transition's `next_key` adds the
public key and window that its compact names only by ID and fingerprint. A key
epoch has no signature of its own: it is the inventory signer's statement.

**REQ-EA-LINKS.** A decision, grant, part or segment reference MAY name an object in another
generation or one the archive does not carry, so an unresolved reference never refuses. A revocation
therefore appears without any decision or consumption. Within one inventory, a
`segment_context`, `removal`, `witness` or `witness_obligation` that names a part of that inventory
MUST agree with that part's digest where it carries one.

**REQ-EA-SEGMENT-CONTEXT.** `chain`, `start_anchor`, `end_anchor` and `transitions` carry the
members of `V1.ExpectedChain`, `V1.ExpectedAnchor` and `V1.ExpectedKeyTransition` except `bounds`.
`keys` carries 1 to 257 historical public keys (`key_id`, `public_key`, `valid_from`, and
`valid_before`, both signed times, `valid_before` null when unbounded), one more than the
transitions. A page that would exceed `content_bytes` or `total_nodes` holds fewer records; a
segment whose own context cannot fit refuses, so the producer exports a shorter range.

## Verification

**REQ-EA-GENERATION.** `verify_generation` takes the inventory bytes, the assertion and the expected
signer key with its window, issuer, audience, subject, schedule and time. The caller obtains the
signer key outside the archive. A key carried in an archive never selects itself. It checks the
inventory, then the content assertion with every derived and expected value.

**REQ-EA-TIME.** The content assertion requires a current time inside its window, and an archive is
read long after that window closes. The expected time is one of:

- `{:at, seconds}`: the assertion is checked at that caller-trusted time.
- `:asserted`: the assertion is checked at its own `nbf`, and its whole window must still fall
  inside the signer key's window.

Facts report which one was used. `:asserted` cannot expose a retired key used to backdate an
inventory. A recipient who needs that assurance uses a retained checkpoint or an independent witness.
Producers SHOULD use a short assertion window, because closing a signer key's window refuses every
assertion that outlives it.

**REQ-EA-LINEAGE.** `verify_next` takes the facts of two verified generations and applies the content
assertion's successor rules. It also requires:

- an equal subject and schedule;
- after a capture with `more` true, the next capture has the same `run`, and after one with `more`
  false it has a different `run`;
- `captured_at_us` of a capture is not earlier than that of any earlier checked generation.

Amendments MAY stand between two captures. Facts carry the open run and the last capture time so the
second and third rules hold across them. The recipient retains its last accepted facts; a gap, fork
or older head refuses. A producer finishes one run's captures before it starts the next.

A recipient that joins late accepts generation N as its first checkpoint. Facts carry
`history_from`: `verify_generation` sets it to that generation, and `verify_next` returns the later
facts with the earlier value. Only `history_from` equal to 1 means the whole lineage was checked.
When the first checkpoint is an amendment, the run rule starts at the next capture.

**REQ-EA-PARTS.** `verify_parts` takes verified facts and the measured reference, digest and length
of every part the recipient holds. The two sets MUST be equal. A missing, extra, repeated or
different part refuses. `measure_part` computes digest and length over a list of chunks.

**REQ-EA-READ.** `read_records` takes verified facts, a part reference and the part's bytes. It
checks the bytes against the entry before parsing, then returns the typed records.

**REQ-EA-SEGMENT.** `verify_segment` takes verified facts, the part's chunks, its `segment_context`
record, the caller's pinned chain keys and any key transitions. The context names the part. It
checks the chunks against the entry and the context, runs the anchored-export verifier of the
context's `major`, and requires the entry's `records` to equal the verified row count. The context's
`object_version` is the authority's source version. A delivered copy has its own version, which this
profile does not check.

Success returns the anchored-export facts and `start_key`, which says how the segment's first key
relates to the caller's pins:

| `start_key` | Meaning |
|---|---|
| `:pinned` | The key ID and public key equal a pin |
| `:succeeded` | A chain of verified `key_transition` records leads from a pin to the key |
| `:vouched` | Only the inventory signer names the key |

A caller that needs independent chain provenance refuses `:vouched`.

A `segment_context` declares its own key windows, so a pin also limits them. Wherever a pin of the
same major equals any key in `keys` by key ID and public key, that key is valid only inside both
windows, and the pin's unit equals the context's. Every anchor and transition the key signs must
fall inside. A failure refuses the segment and never falls back to `:vouched`.

**REQ-EA-SUCCESSION.** A pin names a key, its window, its `unit` and the identifier of its key chain,
which differs from the consumption chain. The caller supplies the `key_transition` records in order;
they may come from any verified generation. For `:succeeded`:

- each transition verifies under the previous key and names the pin's key chain, major and unit;
- a pin of the same major on any key in the chain limits that key as REQ-EA-SEGMENT states;
- effective times never decrease;
- the last `next_key` equals the segment's first key in key ID and public key; the windows can
  differ, because a producer closes a window after it exports the transition;
- the start anchor's time is not earlier than the last effective time.

A supplied transition chain that fails any rule refuses the segment. It never falls back to
`:vouched`. At most 256 transitions are supplied.

**REQ-EA-WITNESS.** `verify_witness` takes a witness record, the expected part digest and the
caller's pinned witness key. The record's digest equals the expected digest, its fingerprint equals
the pinned key's RFC 7638 fingerprint, and the strict Ed25519 signature covers:

```text
ASCII("BA-WITNESS") || 0x00 || lowercase_hex(digest) || int64be(witnessed_at_us)
```

`class` is the producer's label. A recipient decides from the pinned key whether a witness is
independent.

**REQ-EA-AMENDMENT.** An amendment only adds witness receipts to one earlier capture. It has at
least one part, every part has kind `witness`, `more` is false, `run` and `captured_at_us` equal the
capture's, and `amends` is that capture's assertion digest. `verify_amendment` takes the verified
facts of both generations and every page of the amendment, and requires every record's `part` and
`digest` to match one part of the capture. It returns the records; the caller checks each receipt
with `verify_witness`. The amendment changes no earlier byte. A verified receipt answers only the
obligation for that part.

**REQ-EA-ERRORS.** Every refusal is the same value-free error. All facts and records redact their
values in diagnostic rendering. Facts carry `trust: :not_evaluated` and no authorization result.

## Capacity

One inventory names at most 256 parts, and its own byte ceiling can be reached first. A producer
closes the generation, sets `more` and continues. No ceiling applies to the number of generations.
Every part verifies on its own, so a recipient never holds two segments in memory.

## Conformance

**REQ-EA-CONFORMANCE.** The independent corpus covers every record kind, an empty capture, a
standalone revocation, a run over several generations, a signer change, a late first checkpoint, a
segment key reached by succession, and an amendment. It refuses a missing, extra, repeated,
reordered and substituted part; a changed subject, schedule, run, issuer, audience, key, time,
count, length and digest; a skipped, forked and replayed generation; an amendment that adds another
kind or names another part; a segment under another chain, range or key history; and a succession
with a skipped, reordered, foreign-chain or wrong-unit transition.