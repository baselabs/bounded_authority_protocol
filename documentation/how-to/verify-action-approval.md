# Verify action approval

Use this guide if your service needs a human approver to sign one request revision before
issuing a capability grant or carrying out the request. The example uses a records service
that requires a reviewer to approve activating an index for a specific set of archives. The
requirement and eligible approver roles come from host policy.

The signing backend signs a content assertion over the canonical approval record.

The host takes the request ID, revision digest, subject, action, and complete resource set from its
own request. It selects the action approval profile and EdDSA verifier from configuration, and
supplies its own clock and trusted-key snapshot from enrolled keys. The approval verifier checks
those inputs against the signed bytes and returns verified facts for the one bound request.

The [offline Elixir example](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/examples/action-approval.exs)
runs from a source checkout with `sqlite3` on `PATH`.

```bash
mix run documentation/how-to/examples/action-approval.exs
```

The host compares the current revision and exact proposed effect with the verified facts under a
SQLite write transaction. It checks current key revocation, then conditionally claims the artifact
identity and the request ID plus revision digest. Either collision aborts the transaction. Both
claims commit with the effect or with a durable delivery intent. The example checks that a different
effect commits nothing, that a failed write rolls back both claims, and that a competing revision
writer serializes with the comparison.

For an external effect, a restarted worker reads the committed intent and looks up its identity at
the destination. If the effect is absent, the worker delivers the same intent using that identity for
idempotency. If the destination already recorded it, the worker confirms the stored effect before
recording delivery. The example interrupts a worker on both sides of the destination commit.

When an executor must prove possession of the holder key, issue a capability grant with an exact
record-digest selector and require a holder proof for the invocation. Apply the content assertion's
`content_digest/2` to the exact approved record bytes and encode the digest as unpadded base64url.
For a string argument named `record_digest`, use `{:equals, ["record_digest"], {:string, digest}}`
in the grant. Derive that argument from the record bytes at the verifier and check it with the
grant and holder proof.
