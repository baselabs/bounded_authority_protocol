# JWT claim registration templates

These templates give the fields for registering each protocol claim with IANA. They are for people
who review or prepare a registration. None of these claims is registered yet.

The source is `jwt-claims.json`. The [protocol registries](../registries.md) list the same names.

## Claim name: `ba_inv` (active)

- **Claim description:** Invocation UUID
- **Change controller:** IETF
- **Reference:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile), Claims section

## Claim name: `ba_op` (active)

- **Claim description:** Operation name
- **Change controller:** IETF
- **Reference:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile), Claims section

## Claim name: `ba_req` (active)

- **Claim description:** Request digest
- **Change controller:** IETF
- **Reference:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile), Signing and digest inputs section

## Claim name: `ba_dlg` (active)

- **Claim description:** Exact parent-grant digest
- **Change controller:** IETF
- **Reference:** spec/bap-delegated-grant.md (Delegated grant profile)

## Claim name: `ba_offline` (active)

- **Claim description:** Issuer-signed offline ceilings
- **Change controller:** IETF
- **Reference:** spec/bap-offline-grant.md (Offline grant profile)

## Claim name: `ba_sut` (reserved)

- **Claim description:** Suite-attestation payload binding (reserved)
- **Change controller:** IETF
- **Reference:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile), typ registry section

This name is reserved. Verifiers reject it.

## Claim name: `ba_art` (active)

- **Claim description:** Domain-separated exact-artifact digest
- **Change controller:** IETF
- **Reference:** spec/bap-detached-artifact.md (Detached artifact proof profile), Protected header and payload section

## Claim name: `ba_art_f` (active)

- **Claim description:** Artifact projection-format identifier
- **Change controller:** IETF
- **Reference:** spec/bap-detached-artifact.md (Detached artifact proof profile), Protected header and payload section

## Claim name: `ba_depth` (active)

- **Claim description:** Remaining delegation depth
- **Change controller:** IETF
- **Reference:** spec/bap-delegated-grant.md (Delegated grant profile)
