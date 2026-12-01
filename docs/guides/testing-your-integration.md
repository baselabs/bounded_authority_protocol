# Testing your integration

Execute your integration against the real host parser, trusted-key configuration, signer,
revocation source, and durable replay store. The package's conformance suite proves
protocol byte behavior; it cannot prove the correctness of your route mapping or transaction.

For each selected profile, create a valid request, verify it through the real request boundary,
and prove the effect occurs once. Then independently change the audience, method, external
target, invocation id, operation, argument value and numeric tag, holder key, grant signature,
nonce value, and time boundary. Each must refuse before any effect. Include duplicate headers,
unknown profiles, unknown issuer key ids, tightened limits, and an ambiguous proxy origin.

Repeat the same invocation concurrently across host instances and after a restart. After its
first proof expires, sign a fresh proof for that same invocation under a still-valid grant;
execution must still be refused. Simulate outages by actually stopping or isolating the host's
throwaway dependencies, then verify refusal and cleanup; never replace a required service with
a fake success. Use isolated test data and remove it through the harness that created it.

For evidence, test changed bytes, missing and reordered rows, wrong expected object versions,
key-history gaps, expired attestations, and content lineage forks. Pairwise successor success
cannot replace a durable high-water check.

Run the durable request-admission example from the source checkout with the SQLite CLI on PATH.

```bash
mix run docs/examples/request-admission.exs
```

The example tests proof and invocation replay, a chain-head race, both revocation orderings,
store loss before commit, and recovery across fresh BEAM processes. It recovers interrupted
effects from durable intent and confirms a delivered effect before acknowledging it. A retry
must authenticate under the original scope and request fingerprint. CI runs this example and
the documented Plug recipe in its package consumer.

For ES256 content assertions, change the content bytes and suite independently. For custody
attestations, change the expected holder key and ID and move time to the exclusive expiry.
For action approval, vary the revision, approver role, exact action and resource set, and
exercise both identity collisions and recovery after a restart. The
[SQLite approval example](https://github.com/baselabs/bounded_authority_protocol/blob/baselabs_bounded_authority_protocol-v2.0.0/docs/examples/action-approval.exs) demonstrates those transactional checks.
