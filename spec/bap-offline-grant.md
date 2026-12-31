# Offline grant profile

This major-2 Ed25519 grant sibling uses `ba+cap-offline`. Ordinary `ba+cap` grants
remain online-only. Verification never grants execution or checks live withdrawal state.

- **REQ-OFFLINE-closed:** The canonical RFC 8785 protected header is exactly `alg`, `kid`,
  `typ`; `alg` is `EdDSA`. The canonical payload is exactly the nine major-2 grant
  members plus `ba_offline`. Unknown, missing, duplicate or mistyped members refuse.
- **REQ-OFFLINE-limits:** `ba_offline` is exactly `cnt`, `cur`, `fresh`, `max`, `win`.
  Count, maximum minor-unit value and withdrawal-evidence freshness are integers in
  1..M; M is the tightened integer magnitude, at most 9007199254740991. Currency is
  three ASCII uppercase letters. The offline window satisfies `iat < win <= exp`.
- **REQ-OFFLINE-exposure:** `max * cnt * length(aud)` is at most 9223372036854775807,
  at production and decode. `cnt` is per matched audience. Endpoints sharing
  an audience share its `(grant digest, matched audience)` counter; distinct
  audiences have separate counts. Arithmetic must not overflow before comparison.
- **REQ-OFFLINE-verification:** Signature, issuer, audience, times and selectors retain
  major-2 semantics. Standard holder proofs bind the exact offline compact. No skew
  extends `win`. Facts wrap existing grant/envelope facts plus `window_end`.
  Envelope facts also expose `offline_path`: one entry with SHA-256 of the exact
  root compact as `digest`, signed `count` (`cnt`) and `value` (`max`). That digest
  equals `Delegation.ChainFacts.root_digest` for the same root. Direct and delegated
  uses reserve the same root counter; spending directly never opens a second
  allowance. Every refusal is value-free.
- **REQ-OFFLINE-isolation:** Existing grant, proof and attestation profiles refuse this
  grant sibling. This profile refuses ordinary grants and inactive ES256 siblings.

`OfflineGrant` exposes `grant_signing_input/2`, `assemble_compact/3`,
`untrusted_key_locator/2`, `decode_grant/2`, `verify_grant/3` and `check_envelope/2`.
Optional limits default to `%{}` only on assembly and key-location surfaces.
