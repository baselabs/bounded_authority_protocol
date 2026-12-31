# Budget assertion requirement map

This map connects each requirement in [the specification](../../../spec/bap-budget-assertion.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Implementation | Evidence |
|---|---|---|
| REQ-BUDGET-ASSERTION-wire | canonical closed parser | independent structure and type cases |
| REQ-BUDGET-ASSERTION-values | producer and decode | amount, currency, window and magnitude edges |
| REQ-BUDGET-ASSERTION-roots | explicit root-key validation and grant verifier | unpinned, duplicate, absent, wrong-window and tampered-key cases |
| REQ-BUDGET-ASSERTION-binding | verify_parsed | digest, issuer, audience, expiry, floor and current-window cases |
| REQ-BUDGET-ASSERTION-facts | Facts | exact field set and redaction assertions |
| REQ-BUDGET-ASSERTION-headroom | headroom | remaining-at-zero, exceeded, float, digest and forged-shape cases |
