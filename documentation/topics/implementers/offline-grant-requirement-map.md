# Offline grant requirement map

This map connects each requirement in [the specification](../../../spec/bap-offline-grant.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Implementation | Evidence |
|---|---|---|
| REQ-OFFLINE-closed | OfflineGrant and V2.Runtime grant profile | offline_grant_test.exs; offline-grant corpus |
| REQ-OFFLINE-limits | OfflineGrant.decode_limits | omitted/mistyped member and boundary cases |
| REQ-OFFLINE-exposure | producer and decoder | exposure-edge and exposure-over corpus cases; checked-width SDK arithmetic |
| REQ-OFFLINE-verification | existing major-2 signature and proof checks; direct offline path | real signed envelope, exact root digest and direct paths in every SDK and the combined direct/delegated Elixir host counter case |
| REQ-OFFLINE-isolation | closed sibling dispatch | both-direction corpus refusal |
