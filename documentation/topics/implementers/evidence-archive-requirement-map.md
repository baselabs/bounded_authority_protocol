<!-- SPDX-License-Identifier: Apache-2.0 -->

# Evidence archive requirement map

The [evidence archive](../../../spec/bap-evidence-archive.md) specification defines the requirements.
`priv/conformance/application-profiles/evidence-archive/` carries independent exact bytes and
expected results. Corpus case IDs start with the name of the operation they check.

| Requirements | Coverage |
|---|---|
| `REQ-EA-JSON`, `REQ-EA-INVENTORY`, `REQ-EA-PART` | `generation/shape-*`: canonical bytes, closed members, part order, per-kind limits, 257 parts |
| `REQ-EA-SIGN`, `REQ-EA-GENERATION`, `REQ-EA-TIME` | `generation/claim-*`, `generation/other-*`, `generation/asserted-time`: derived claims, expected context, signer window and both time modes |
| `REQ-EA-LINEAGE` | `next/*`: runs, skipped, replayed and forked generations, late first checkpoints |
| `REQ-EA-PARTS` | `parts/*`: missing, extra, repeated, swapped and resized parts |
| `REQ-EA-PAGE`, `REQ-EA-RECORDS`, `REQ-EA-READ`, `REQ-EA-LINKS` | `records/*`: every record kind, every missing member, value rules, links inside one inventory |
| `REQ-EA-SEGMENT-CONTEXT`, `REQ-EA-SEGMENT`, `REQ-EA-UNIT`, `REQ-EA-SUCCESSION` | `segment/*`: pinned, succeeded and vouched keys, changed range, chain, key and unit, broken succession; the focused test adds signed major 2 and major 3 segments |
| `REQ-EA-WITNESS`, `REQ-EA-AMENDMENT` | `witness/*`, `amendment/*`: exact receipt bytes, moved receipts, other captures and parts |
| `REQ-EA-ERRORS` | Every invalid case returns the one value-free error; the focused test checks redacted rendering |
| `REQ-EA-OPAQUE` | Producer rule. A verifier cannot detect an identifier that names a person or organization |
| `REQ-EA-CONFORMANCE` | Independent corpus generator and focused corpus replay |
