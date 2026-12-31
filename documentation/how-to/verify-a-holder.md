<!-- SPDX-License-Identifier: Apache-2.0 -->

# Verify a holder before casting arguments

Use staged verification when your receiver needs the verified holder identity to select an
operation version before it casts the request. Choose the same verifier for both calls.

1. Construct `BoundedAuthorityProtocol.V1.ExpectedHolder` from the trusted issuer, expected
   issuer and audience, request method, normalized URI, time, nonce and bounds. Call
   `verify_holder/2` on `BoundedAuthorityProtocol.V1`, `BoundedAuthorityProtocol.V2`, or
   `BoundedAuthorityProtocol.V3` with the raw `V1.Credentials`.
2. Read the verified fingerprint with `BoundedAuthorityProtocol.HolderAdmission.holder_thumbprint/1`
   and select your host's version. Cast the request under that version and build a
   `BoundedAuthorityProtocol.V1.ExpectedInvocation` with the invocation, operation and tagged
   arguments. Call the same verifier's `check_request/2`.
3. On success, apply host authorization and recheck time under the lock that reserves replay
   and accounts for the invocation. A stage-one admission alone permits no reservation or spend.

To tell a caller that its grant does not cover the request, call `classify_request/2` in step 2
instead of `check_request/2`. It returns `{:ok, facts}` for the same requests, and `{:outside, facts}`
when the proof is bound to this request but the grant has no such operation or a selector does not
match. Anything else is `{:error, :invalid}`. Treat `{:outside, facts}` as a refusal. If you record
it, reserve the invocation first, because the same proof returns it again. Numbers match only within
one type: an integer `100` is outside a float limit of `100.5`.

For MCP, first call `BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.prepare/3`
on the received frame. Use its credentials, raw digest and format in the
`DetachedArtifact.verify_holder/2` call with `DetachedArtifact.ExpectedArtifactHolder`.
Use the prepared arguments and the operation checked by your host in the second stage. If
the carrier provides no independent invocation, read `HolderAdmission.invocation_id/1` from
the admission. The JSON-RPC message ID identifies the RPC exchange.

Keep the admission inside the caller's verification flow. Never serialize it, store it, or
accept it from outside that flow. `verify_holder/2` and `check_request/2` return `{:error, :invalid}` on failure.
When the typed context is already available, call `check_envelope/2` with that context.

For a typed host action, use `BoundedAuthorityProtocol.HostProjection.project/3` with the
declaration for the chosen version. Pass the result as `cast_arguments` at signing and
verification. Call `HostProjection.ciphertext_digest/2` on each encrypted field's exact
ciphertext before projecting the field. The [host-projection spec](../../spec/bap-host-projection.md)
defines the member types and context.
