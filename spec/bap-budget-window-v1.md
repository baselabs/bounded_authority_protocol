# BAP Budget Window Profile 1

Document status: normative contract for `bap-budget-window/1`, revision 1;
available in package 2.1.0. This specification defines the closed profile.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, and **MAY** are
interpreted as described in BCP 14 only when they appear in all capitals.

## 1. Identity and purpose

A budget-window attestation states that, as of `iat`, issuer `iss` allots `allot` units of
`unit` to the durable draw state named by `aud`, from budget lineage `budget`, for the window
`[window_start, window_end)`, for use with the grant whose exact compact bytes hash to
`grant_digest`, as sequence number `seq` in the lineage. The profile identity is
`bap-budget-window/1`; its suite is `BAP1-Ed25519-SHA256`, using Ed25519 and protected
`alg: "EdDSA"`, payload `v: 1` (`REQ-BW1-CORE-identity`).

The separately named API is `BoundedAuthorityProtocol.BudgetWindow.V1`. Selection MUST be
explicit, never inferred from bytes or retried after another profile fails. This profile and
every existing contract-major, loopback proof, role-attestation, content-assertion, and
signed-response profile MUST reject one another's bytes (`REQ-BW1-CORE-separation`). No runtime
registry, schema dispatch, negotiation, or fallback is introduced (`REQ-BW1-CORE-no-dispatch`).

Verification is not authority (`REQ-BW1-CORE-not-authority`): a verified attestation proves only
that caller-supplied bytes satisfy caller-supplied context; it never says a budget is unspent now.
The profile is a grant-referencing sibling attestation: no contract-major's grant, proof,
envelope, or evidence verification path parses it, requires it, or changes a verdict because of
it, and a host uses it only to narrow the acceptance of a request a contract-major verdict already
accepted. It never widens a grant and never substitutes for or changes a contract-major verdict
(`REQ-BW1-CORE-restrict-only`). No contract-major defines a cumulative-budget selector kind.

## 2. Wire contract

The compact is the standard three-segment JWS. Its protected header contains exactly
`alg: "EdDSA"`, `typ: "ba+budget-window"`, and `kid`, a nonempty ASCII identifier under the
existing BAP1 `[A-Za-z0-9._~-]` and `kid_bytes` rules. `kid` is a lookup hint, never a trust
selector. Every header byte is signed (`REQ-BW1-HEADER-closed`).

The payload contains exactly fourteen required members:

| Member | Type and rule |
|---|---|
| `v` | Integer exactly 1. |
| `jti` | Nonempty StringOrUri attestation identifier, at most `identifier_bytes`. |
| `iss` | Nonempty StringOrUri attesting-issuer identity. |
| `aud` | One nonempty StringOrUri naming exactly one durable draw state; never an array. |
| `budget` | Nonempty StringOrUri opaque lineage identifier carrying no personal data. The lineage is `(iss, budget)`. |
| `grant_digest` | Canonical unpadded base64url of exactly 32 bytes: the digest of section 3. |
| `unit` | Nonempty StringOrUri compared byte for byte; one unit per lineage. |
| `allot` | Integer, `0 <= allot <= M`; `0` is a pause. |
| `seq` | Integer, `1 <= seq <= M`. |
| `window_start` | Integer NumericDate, `0 <= window_start`. |
| `window_end` | Integer NumericDate, exclusive, `window_end <= M`. |
| `iat` | Integer NumericDate, `0 <= iat <= nbf`; the as-of instant. |
| `nbf` | Integer NumericDate. |
| `exp` | Integer NumericDate, exclusive. |

`M` is the caller's `integer_magnitude`; one ceiling governs every time and every allotment,
sequence, draw, floor, and age (`REQ-BW1-BOUND-shared-magnitude`). Producer, assembler, decoder,
and verifier MUST enforce the structural laws
`0 <= allot <= M`, `1 <= seq <= M`, `0 <= window_start <= nbf < exp <= window_end <= M`, and
`0 <= iat <= nbf` (`REQ-BW1-CLAIM-allot`, `REQ-BW1-CLAIM-seq`, `REQ-BW1-CLAIM-time`). Every listed
member is required; additional members (including any `cap` or `spent`), duplicate members, wrong
types, float lexemes, negative values, and `-0` are invalid (`REQ-BW1-CLAIM-closed`,
`REQ-BW1-CLAIM-types`, `REQ-BW1-CLAIM-integers`). `aud` is one string, never an array
(`REQ-BW1-CLAIM-aud-single`). `grant_digest` has fixed width; no algorithm tag, padding, or
alternate alphabet is accepted (`REQ-BW1-CLAIM-grant-digest-width`). Both decoded header and
payload bytes MUST equal their RFC 8785 canonical re-encoding (`REQ-BW1-CLAIM-canonical`).

The compact MUST fit `anchor_bytes` and `compact_bytes` plus the applicable segment, JSON, JCS,
structural, identifier, `kid`, and integer bounds, on both the producer and the consumer path.
Callers may tighten ceilings, never widen them or change fixed widths; the profile adds no bound
(`REQ-BW1-BOUND-symmetry`). Tightening `M` below the current epoch rejects every real timestamp:
a caller that wants a smaller money ceiling enforces it in host policy over `allot`.

## 3. Digest contract

`grant_digest(compact, bounds)` is unprefixed SHA-256 of the exact grant compact bytes after
compact framing validation only: three nonempty segments within the compact bounds. It equals the
raw `ath` of every proof of that grant in contract-majors 1, 2, and 3, so the attestation composes
with grants of every major. It never parses the grant under any major, because that would be
inference; the host passes bytes it verified through an explicitly selected major. Any re-signing
of a grant changes its digest, so the issuer re-mints attestations after a re-issue or re-sign
(`REQ-BW1-DIGEST-grant`).

`attestation_digest(compact, bounds)` first validates the compact as this profile, including the
closed shape, canonical encoding, structural laws, and bounds, then returns unprefixed SHA-256 of
its exact received bytes. It does not verify the signature or trust; the verified facts `digest`
uses the same hash domain (`REQ-BW1-DIGEST-attestation`).

## 4. Verification

`verify_attestation(compact, %ExpectedBudgetWindow{})` requires all these members and takes no
draw:

| Expected member | Required value |
|---|---|
| `attestor` | `V1.HistoricalPublicKey` with exact key ID, raw 32-byte public key, integral `valid_from`, and integral `valid_before` or `:unbounded`. |
| `issuer`, `budget`, `unit` | The meter, taken from host trust configuration keyed by the verified grant's issuer, never from presented bytes. |
| `audience` | The acceptor's own durable draw-state identifier. |
| `grant_digest` | Raw 32 bytes from `grant_digest/2` over the grant bytes the host verified. |
| `min_seq` | Integer, `0 <= min_seq <= M`: the host's durable high-water mark for the lineage; `0` means no history. |
| `max_age` | Integer, `0 <= max_age <= M`. |
| `now` | Integer, `0 <= now <= M`. |
| `bounds` | Valid bounds under the common tightenable-ceiling contract. |

Malformed expected values MUST return the closed error before unsafe dereference; a boolean, a
float, a negative, or an over-ceiling `min_seq`, `max_age`, or `now` is malformed; finite
key-window endpoints obey integer magnitude and `valid_from < valid_before`
(`REQ-BW1-VERIFY-context`). Verification MUST check:

1. Profile parsing and canonical bytes from section 2.
2. Header `kid` equals `attestor.key_id` (`REQ-BW1-VERIFY-key`).
3. `iss`, `aud`, `budget`, and `unit` exactly equal their expected strings
   (`REQ-BW1-VERIFY-identities`, `REQ-BW1-VERIFY-unit`); `grant_digest` equals the expected raw
   bytes, compared in constant time (`REQ-BW1-VERIFY-grant`).
4. `iat >= valid_from`, `nbf >= valid_from`, and `exp <= valid_before` when bounded
   (`REQ-BW1-VERIFY-containment`).
5. `nbf <= now < exp` (`REQ-BW1-VERIFY-now`).
6. `now - iat <= max_age` (`REQ-BW1-VERIFY-freshness`).
7. `seq >= min_seq` (`REQ-BW1-VERIFY-sequence`).
8. The exact JWS signing input's Ed25519 signature verifies against the supplied public key
   (`REQ-BW1-VERIFY-signature`).

The signature check MUST follow the strict Ed25519 rule of
[BAP v1 § 14.1](bap-v1.md#strict-ed25519) (`REQ1-SIGNING-ed25519-canonical-point`,
`REQ1-SIGNING-ed25519-small-order-reject`, `REQ1-SIGNING-ed25519-scalar-range`,
`REQ1-SIGNING-ed25519-cofactorless`), and the attestor public key MUST pass key acceptance
(`REQ1-KEY-ed25519-acceptable`). The verifier performs exactly one subtraction, `now - iat`, whose
result lies in `[0, M]` because `iat <= nbf <= now` (`REQ-BW1-BOUND-arithmetic`).

No draw comparison, ledger, key selection, trust walk, revocation query, replay reservation,
clock, or host decision is performed (`REQ-BW1-VERIFY-pure`). Success returns
`%BudgetWindowFacts{}` with exactly these value fields: `version: 1`, `attestor_key_id`,
`attestor_key_fingerprint`, `jti`, `iss`, `aud`, `budget`, `grant_digest`, `unit`, `allot`,
`seq`, `window_start`, `window_end`, `iat`, `nbf`, `exp`, `digest`,
`verification: :signature_and_window`, and `trust: :not_evaluated`. The fingerprint uses RFC 7638
Ed25519 JWK thumbprint bytes; digests and the fingerprint are raw 32-byte values. Inspection MUST
redact values; facts contain no raw key, signature, decision, cap, spent total, or authorization
marker (`REQ-BW1-VERIFY-facts`).

## 5. Helpers and successor verification

`allotment_headroom(facts, draw)` is the only money arithmetic. It returns `{:ok, allot - draw}`
only when `facts` is a complete, valid `BudgetWindowFacts` value and `draw` is an integer with
`0 <= draw <= allot`; a larger draw, a negative draw, a non-integer or boolean draw, a decoded
value, and malformed or marker-altered facts all return the single value `{:error, :exceeded}`
(`REQ-BW1-HELPER-headroom`). The result is exact and downward closed: if a draw passes, every
smaller non-negative draw passes, and `allot + 1` fails. It is not a decision; the host decides.

`equivocation?(a, b)` is true only when both are complete, valid `BudgetWindowFacts` values with
equal `iss`, `budget`, and `seq` and different `digest`; every other input is false. It detects
evidence of a conflicting issuance and validates nothing (`REQ-BW1-HELPER-equivocation`).

`verify_successor(predecessor_facts, successor_facts, bounds)` accepts only complete
`BudgetWindowFacts` values with version 1, `verification: :signature_and_window`, and
`trust: :not_evaluated`, and MUST validate their scalar shapes, bounds, fixed byte widths,
structural laws, and markers; decoded values and malformed facts fail closed
(`REQ-BW1-SUCCESSOR-input`). It then requires equal `iss`, `budget`, and `unit`
(`REQ-BW1-SUCCESSOR-context`), `successor.seq > predecessor.seq` (`REQ-BW1-SUCCESSOR-sequence`),
`successor.iat >= predecessor.iat` (`REQ-BW1-SUCCESSOR-time`), and windows that are identical or
disjoint and later, `successor.window_start >= predecessor.window_end`
(`REQ-BW1-SUCCESSOR-window`). It compares no `jti`, `aud`, `grant_digest`, `allot`, or key, which
legitimately vary within a lineage, so every condition is transitive. Reconstructed facts are
caller-provenanced values; this comparison cannot establish their original verification
(`REQ-BW1-SUCCESSOR-provenance`).

## 6. Public API and assembly

The profile namespace provides:

| Surface | Successful result |
|---|---|
| `attestation_signing_input/2` | `{:ok, V1.SigningInput.t()}` with the profile's distinct kind. |
| `assemble_compact/2`, `assemble_compact/3` | `{:ok, compact_bytes}` from an external raw 64-byte signature; `/2` uses default bounds. |
| `decode_attestation/2` | `{:ok, DecodedBudgetWindow.t()}`; no signature, window, or trust claim. |
| `verify_attestation/2` | `{:ok, BudgetWindowFacts.t()}`. |
| `allotment_headroom/2` | `{:ok, headroom}` or `{:error, :exceeded}`. |
| `grant_digest/2`, `attestation_digest/2` | `{:ok, raw_32_byte_digest}`. |
| `verify_successor/3` | `:ok`. |
| `equivocation?/2` | a boolean. |

Every failure of a verification, decoding, digest, or successor surface is exactly
`{:error, :invalid}`; the helper's single refusal is `{:error, :exceeded}`; no values leak in
errors (`REQ-BW1-API-complete`). All runtime functions are pure. No private key or signing
callback enters this package (`REQ-BW1-API-no-signer`).

The producer `%BudgetWindow{}` carries `attestor_key_id` and the thirteen payload members other
than `v`. The decoded struct carries `version: 1`, `attestor_key_id`, those thirteen values, and
`verification: :not_evaluated`; it MUST NOT masquerade as verified facts and is never accepted
where facts are required (`REQ-BW1-API-decoded`).

Assembly MUST admit only this profile's signing-input kind, revalidate all header and payload
structure and bounds, and refuse a signature that fails the keyless signature rule of BAP1 rule
S1 (`R` canonical and not of small order, `S < L`; erratum 3), before returning bytes; it emits
accepted signature bytes unchanged. It MUST NOT infer the profile from a failed generic assembler
(`REQ-BW1-API-assembly`). Signature input is standard ASCII
`base64url(protected) || "." || base64url(payload)`.

## 7. Security and host obligations

One successful verification proves equality and signature, window, freshness, and floor checks
against explicit inputs. It does not prove the allotment is unspent, the attestor is trusted, the
grant is still valid, or permission to act (`REQ-BW1-SECURITY-not-authority`).

**Composition** (`REQ-BW1-SECURITY-composition`). A host MUST verify the grant through its
explicitly selected contract-major at the same `now`, look up the configured meters for that
grant's issuer, compute `grant_digest/2` from the same grant bytes, verify each meter's
attestation, raise its floor from the verified facts, compute its draw, call
`allotment_headroom/2`, accept only if every configured meter returns `{:ok, _}`, and update its
draw state before releasing the effect.

**Meter configuration** (`REQ-BW1-SECURITY-meter-config`). The expected `(iss, budget, unit)` set
for a request comes from the host's own trust configuration keyed by the verified grant's issuer,
optionally pinned by an `equals` selector on a proof-bound argument path in the grant. It is never
taken from a presented attestation, decoded bytes, or holder-supplied data.

**Omitted meters** (`REQ-BW1-SECURITY-meter-omission`). When the configuration requires a meter
for a request, that meter's attestation MUST be present, verify, pass `allotment_headroom/2`, and
update draw state; otherwise the host refuses. An absent meter is never an acceptance.

**Durable draw state** (`REQ-BW1-SECURITY-draw-state`). The host MUST keep the total value it
accepted per `(iss, budget, window)`, keyed by lineage and window and never by grant, surviving
restarts and updated before the effect is released. With an acknowledgment `(s, amount)` from the
attestor, the draw passed for attestation `A` is `D - max{amount : s < A.seq} + request`; with no
acknowledgment it is `D + request`. The host computes the draw with checked arithmetic; a sum over
`M` makes the helper refuse. A host that cannot keep durable draw state MUST NOT accept offline
draws. The floor `min_seq` is raised only from facts returned by a successful verification.

**Attestor obligations** (`REQ-BW1-SECURITY-issuer`). Escrow is the default: the attestor commits
`allot` before signing and holds it until the acceptor's final reconciliation for that attestation
after `exp`, converting the drawn amount to spent and releasing only the undrawn remainder. In
snapshot mode `allot <= cap - spent - outstanding escrows` as of `iat`. `seq` comes from a
durable counter that strictly increases per lineage; one `unit` serves a lineage for its
lifetime; `[nbf, exp)` lies inside the window and the attestor key window; a pause is a new
`allot: 0` at a new `seq`; the attestor never signs for a grant whose issuer is a holder; and it
re-mints after a grant re-sign.

**Exposure** (`REQ-BW1-SECURITY-exposure`). Under these obligations the admitted total in a
window is at most `C + sum((k_A - e_A) * allot_A)` over the window's attestations, where `C` is
the online ceiling, `k_A` the number of distinct draw states that accept `A` (one in a conforming
deployment), and `e_A = 1` only when the allotment stays escrowed until the final post-`exp`
reconciliation. Escrow therefore adds no overspend; a snapshot allotment can overspend by its
full value. The bound is a ceiling under the stated procedures, never a guarantee.

**Delivery** (`REQ-BW1-SECURITY-delivery`). A holder can withhold a newer attestation and present
an older one; the sequence floor rejects only what the acceptor has already seen, so the
staleness bound is `min(exp, iat + max_age)`. **Trust** (`REQ-BW1-SECURITY-trust`): the host
admits only issuer-role attestor keys, never a holder's; key, window, and issuer are
caller-supplied. **Knowledge** (`REQ-BW1-SECURITY-knowledge`): an offline verifier cannot
discover a revoked grant, a later pause, or a restored acceptor snapshot; short `exp` and
`max_age` bound those windows.

## 8. Conformance and release

The profile corpus location is `priv/conformance/attestation-profiles/budget-window/v1`.
Revision 1 contains 150 attestation cases (33 structure, 70 claim, and 47 verification cases),
18 headroom cases, 8 equivocation cases, 10 grant-digest cases, and 19 successor cases. The frozen
index SHA-256 is `f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143`. Every consumer MUST pin this exact index and verify
its indexed file hashes (`REQ-BW1-CONFORMANCE-pin`).

Required cases cover every missing and unknown member (including `cap` and `spent`); wrong type,
algorithm, and version; float, string, null, and `-0` lexemes; `aud` as an array; every digest
width and encoding; `allot` at 0 and `M` accepted and at `M + 1` and `-1` refused; `seq` at 0
refused and `M` accepted; every structural law on both sides; each negative time; a tightened
`M` of 1,000 accepting 1,000 and refusing 1,001; each expected mismatch, including `usd` versus
`USD` and another major's grant digest; both key-window edges and an unbounded key; the `now`,
`max_age`, and `min_seq` edges including `max_age = M`; a boolean `now`, `min_seq`, and draw;
meaningful signature tampering in `R` and `S` and an `allot` altered under the original
signature; ES256 confusion; both sides of the size and identifier limits; every headroom,
equivocation, and successor rule with decoded and marker-altered inputs; the grant digest of a
real v1, v2, and v3 grant equal to its proof's `ath`; and bidirectional rejection with every
existing profile. Producer and assembly bytes MUST agree independently. Named safety checks
require red-capable mutation evidence (`REQ-BW1-CONFORMANCE-cases`).

The Python, Rust, and Go SDKs MUST implement and certify the surface before the first package
release bearing it (`REQ-BW1-CONFORMANCE-sdks`). A real issuer and an independent non-Elixir
verifier MUST retain issuance and consumption receipts against the exact immutable candidate,
including the headroom boundary and the floor update (`REQ-BW1-CONFORMANCE-receipts`). A
release that carries this profile MUST have immutable source, package, and corpus identities and
completed package gates (`REQ-BW1-RELEASE-immutable`).

## 9. IANA considerations

IANA is asked to register `application/ba-budget-window+jwt` using the RFC 6838 field template
under LIMITED USE. The registration submission source and rendered form live in
`documentation/topics/implementers/iana/media-types.json` and `documentation/topics/implementers/iana/media-types.md`. Submission remains gated
on the protocol's first external submission; this profile and its protected `ba+budget-window`
wire `typ` do not claim an existing registration (`REQ-BW1-IANA-template`).
