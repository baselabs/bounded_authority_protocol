# Offline consumption chain profile

An offline chain marks the requests that a service accepted while it could not reach the issuer.
This specification defines the marked row, the export and the checks on both.

- **REQ-OFFLINE-CHAIN-marker:** A marked row is the closed canonical JCS object
  `chain_id commitment offline previous sequence v`, with `offline: true` and `v: 1`.
  False, nonboolean, duplicate and unknown members refuse. Unmarked rows retain their
  exact encoding. Hashing remains SHA-256 over `BAP1-CHAIN\0` followed by row bytes.
- **REQ-OFFLINE-CHAIN-boundaries:** The explicit offline chain/archive routes accept
  mixed rows and return their marked count. Every existing link, signature, key rollover,
  archive digest, object version and caller-boundary check still applies.
- **REQ-OFFLINE-CHAIN-isolation:** Ordinary major-1 routes stay closed to marked rows.
  Contract-majors 2 and 3 do not acquire this member.
- **REQ-OFFLINE-CHAIN-count:** `count_offline_entries/3` derives expected boundaries
  from archive headers and signed anchors, then runs full verification with supplied
  historical keys. Those signatures alone authenticate the derived boundaries. A caller
  holding independent expected values uses `verify_offline_anchored_export/3` instead.

No struct field, archive framing, anchor format, transition format or bound changes.
Failures are closed and value-free. Facts remain non-authorizing.
