# Usage rules

Follow these rules when integrating a host with the Elixir verifier. See
[Compatibility](documentation/topics/reference/compatibility.md) for supported releases and
[Recipes](documentation/how-to/recipes.md) for complete examples.

1. Send verified facts to host policy before deciding whether to act.
   Correct: run policy after `{:ok, facts}`. Incorrect: execute as soon as the tuple matches.
2. Supply only public keys from authenticated host configuration.
   Correct: look up an enrolled issuer key by an untrusted key ID. Incorrect: use a key
   embedded in the request as the trusted issuer key.
3. Derive method, URI, operation, and cast arguments on the server; never trust caller-selected
   expected context. Bind the typed arguments once, pass that binding in `ExpectedRequest`,
   and dispatch it after admission. Correct: pass the route's cast arguments to verification
   and dispatch. Incorrect: verify one map and rebuild another for dispatch.
4. Enforce live revocation, durable replay checks, execution identity, host policy, and effect
   authorization in a stateful authority runtime.
5. Use the published bounds and reject unknown versions or extensions.
6. Never pass private keys, secrets, raw user values, or production credentials into fixtures,
   logs, errors, or telemetry.
7. Pin a package release line and run the packaged conformance corpora before accepting a new
   release.
8. Treat `untrusted_key_locator/2` output only as a case-sensitive lookup hint with
   `trust: :not_evaluated`; it does not parse claims, verify bytes, select trust, or authorize.
9. Pass only raw compact credentials to verification boundaries. Decoded values and verified
   facts are evidence outputs, never reusable credentials.
10. Supply chain/archive verification with the intended predecessor/head, both expected anchors,
    the complete ordered historical-key path, raw archive digest, and exact object-store version.
    Do not infer those expectations from the archive being verified. Write archive key windows in
    the signer's time unit, seconds or microseconds; the verifier cannot detect a mismatch.
11. Treat chain consistency as consistency only. It cannot by itself prove that a validly
    shortened or relinked history omitted nothing.
12. Keep commitment preimages private. The public row carries only a fixed-width commitment.
13. Select one named profile per boundary. Install the published Hex release. Correct: use
    `BoundedAuthorityProtocol.V1.check_envelope/2` on a configured contract-major 1 boundary.
    Incorrect: retry with the contract-major 2 verifier after a refusal.
14. Pass an explicit corpus directory to the verifier CLI. Use
    `bounded_authority_conformance --corpus deps/bounded_authority_protocol/priv/conformance/v1/corpus`
    or call `BoundedAuthorityProtocol.Conformance.Cli.run/1` from Elixir. Require the completed
    report before claiming conformance. Host policy decides authorization separately.
15. For local-loopback HTTP, admit only literal `127.0.0.1` or `[::1]`, require the server nonce,
    derive the exact target from the direct listener, and reject proxy/forwarding-header authority.
    Never retry the standard profile after a local-profile rejection or vice versa.
16. For content assertions, hash the exact retained content bytes with `content_digest/2` and
    pass that digest, the pinned profile digest, every expected identifier, one caller-selected
    attestor key and window, and `now` to `verify_assertion/2`. Verified facts prove signature,
    context, and window only. Keep durable per-subject generation and digest state to refuse
    replay, regression, and forks. For `verify_successor/4`, supply both compacts with separate
    expected contexts. Use the predecessor's historical acceptance time and trusted key.
17. Call `BoundedAuthorityProtocol.Ed25519.torsion_free?/1` on every Ed25519 key at enrollment, at
    trust install, and before any deny-list or revocation comparison, and reject a key that fails
    it. Verification applies the strict rule itself and accepts mixed-order keys by design; the
    torsion-free check is what makes one secret map to exactly one key and thumbprint. Scan keys
    you stored before adopting the package, and archived key chains, with
    `acceptable_public_key?/1` and `torsion_free?/1`, and treat any failure as a compromise.
18. Hand compact assembly only a signature a conforming signer emits. For ES256 that is the raw
    64-byte `r || s` with low S: convert a DER signature from an HSM, KMS, or secret store with
    `BoundedAuthorityProtocol.Es256.der_to_raw/1`, then `normalize_low_s/1`, before assembly.
    Assembly never normalizes; it refuses a high-S or out-of-range signature.
19. Tag a whole-number selector value as an integer. Correct: `{:integer, 2}`. Incorrect:
    `{:float, 2.0}`. Producers refuse a float-tagged integral selector value on every
    contract-major, and verification rejects a float zero in an `equals` value or a `one_of`
    member.
20. When verification returns `{:error, :invalid}`, diagnose from your own inputs with the
    [troubleshooting checklist](documentation/how-to/troubleshooting.md). Never retry with loosened
    expectations or under another profile.
21. Compute an artifact digest from the bytes you received, and take the artifact format from host
    configuration. Incorrect: copy either value from the proof.
22. Verify a delegated grant against a root key you selected and a current signed withdrawal list.
    Incorrect: treat a holder key in the chain as a trusted issuer.
23. Accept an offline grant only through `BoundedAuthorityProtocol.OfflineGrant`. Count every offline
    use durably and enforce the signed limits. An ordinary grant never permits offline use.
24. Treat budget facts as a signed statement of an amount. Reserve and record spending in your own
    store, atomically, before the effect. The verifier keeps no balance.
25. Send only the parameters returned by `ToolCall.prepare/3`, and run only the query whose
    re-projection equals the signed artifact.
