# Delegated grant requirement map

This map connects each requirement in [the specification](../../../spec/bap-delegated-grant.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Evidence |
|---|---|
| REQ-DELEGATED-GRANT-wire | independent 31-case decoder corpus; canonical producer equality |
| REQ-DELEGATED-GRANT-roots | real root signatures, tampered root with rebound child, root JWK refusal |
| REQ-DELEGATED-GRANT-attenuation | real re-signed operation, selector, time, audience and depth widening cases |
| REQ-DELEGATED-GRANT-withdrawal | root/middle/leaf withdrawn, missing, wrong root, duplicate, unsorted, partial and freshness-edge content |
| REQ-DELEGATED-GRANT-envelope | depth-one and depth-two real leaf proofs |
| REQ-DELEGATED-GRANT-issuer-control | signed withdrawal freshness edge tests; delegation guide |
