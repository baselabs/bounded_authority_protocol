# Testing your integration

Execute your integration against the real host parser, trusted-key configuration, signer,
revocation source, and durable admission store. The package's conformance suite proves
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

Run the durable request-admission example from the source checkout.

```bash
mix run docs/examples/request-admission.exs
```

The example uses OTP's Mnesia with separate transactions for the host ledger and destination
tables. It checks proof, challenge, and invocation replay, a chain-head race within one BEAM,
both revocation orderings, and store loss before commit. Fresh BEAM processes recover
interrupted delivery from the same on-disk tables. A retry must authenticate under the
original scope and request fingerprint. CI runs this example in the documentation tests and
checks the documented Plug recipe in a fresh package consumer.

For ES256 content assertions, change the content bytes and suite independently. For custody
attestations, change the expected holder key and ID and move time to the exclusive expiry.
For action approval, vary the revision, approver role, exact action and resource set, and
exercise both identity collisions and recovery after a restart. The
[SQLite approval example](https://github.com/baselabs/bounded_authority_protocol/blob/baselabs_bounded_authority_protocol-v2.0.0/docs/examples/action-approval.exs) demonstrates those transactional checks.
