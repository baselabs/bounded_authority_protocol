# Budget assertion profile

`ba+budget-assertion` is a byte-distinct major-2 Ed25519 attestation. It signs a
ceiling and cumulative spent total for one audience and exact root grant. It only
narrows a request already accepted by an envelope check. `ba+budget-window` remains
unchanged for issuers keeping cumulative totals private.

- **REQ-BUDGET-ASSERTION-wire:** Header exactly `alg kid typ`, `alg` `EdDSA`. Payload
  exactly `v iss jti aud iat seq window_start window_end digest cur cap spent`.
  Header and payload bytes MUST equal RFC 8785 JCS. Duplicate, unknown, missing and
  mistyped members refuse. Inactive ES256 identities refuse.
- **REQ-BUDGET-ASSERTION-values:** `v` is 2. Issuer, ID and the single string audience
  are bounded StringOrURI identifiers. Currency is three uppercase ASCII letters.
  All numbers are integers in 0..M, with `seq >= 1`, `spent <= cap`,
  `window_start < window_end`, and `iat < window_end`. Digest is canonical base64url
  of a nonzero raw 32-byte SHA-256 grant digest. Compact size is bounded by both
  `compact_bytes` and `anchor_bytes`. A single audience gives exposure `cap * 1`;
  M is below 2^63, so decode enforces the exposure law without overflowing arithmetic.
- **REQ-BUDGET-ASSERTION-roots:** Expected root keys are 1..16 distinct-key-ID
  historical public keys. The selected assertion key's window contains `iat`.
  The grant must be ordinary major 2 or `ba+cap-offline`, with its signature verified
  under a supplied root key. A delegated or other-major grant refuses here.
- **REQ-BUDGET-ASSERTION-binding:** Assertion digest equals SHA-256 of exact received
  grant bytes. Assertion and expected issuer equal the grant issuer. Assertion audience
  equals the expected audience and belongs to the grant audience set. Assertion
  `window_end <= grant.exp`, `window_start <= now < window_end`, and `seq >= min_seq`.
  No skew is applied. Strict Ed25519 checks the exact JWS signing input.
- **REQ-BUDGET-ASSERTION-facts:** Facts contain only version, key ID/fingerprint,
  assertion ID, issuer, audience, grant digest, sequence, window and issuance times,
  compact digest, `verification: signature_and_window`, and `trust: not_evaluated`.
  They omit currency, cap and spent, and have a fixed redacted rendering.
- **REQ-BUDGET-ASSERTION-headroom:** `headroom/3` checks the exact facts shape and
  markers and matching compact digest, decodes those bytes, and returns
  `cap - spent - amount` only for an integer amount in `0..cap-spent`. Every other
  input returns the single value-free `exceeded` refusal.

Issuers MUST maintain a strictly increasing sequence per grant across all audiences
and correct cumulative totals as of `iat`. Hosts MUST persist sequence floors durably
and use one audience's floor to refuse earlier assertions for every audience. This
pure verifier cannot prove those obligations or grant operational authority.

REQ-BUDGET-ASSERTION-link-headroom: In equal currency units, a child link must
satisfy `child.cap - child.spent <= parent.cap - parent.spent`, in addition to
the cap, window, digest, signature and sequence checks. An exhausted parent
cannot delegate fresh headroom by resetting `spent`.
