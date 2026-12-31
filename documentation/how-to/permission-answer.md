# Bind an ACP permission answer

An Agent Client Protocol (ACP) client answers a permission request by selecting an option. This
guide shows how to bind that answer to one grant, holder, action and session, so that the agent
host can check who answered and what they approved. It is for teams that write the answering client
or the host that receives the answer.

Select `BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer` in your host's configuration.
It accepts contract-major 2 grants and Ed25519 holder proofs. After a refusal, do not try the same
proof with another verifier. The [permission-answer specification](../../spec/bap-permission-answer.md)
defines the wire format.

## Prepare the pending request

Fix the operation, arguments, session ID and meaning of each option before you show the request.
Keep integers and floats distinct when you decode JSON. A display label or an ACP tool title is not
an operation name.

```elixir
alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: Answer

request = %Answer.Request{
  operation: "read_record",
  cast_arguments: {:object, [{"path", {:string, "/safe/item"}}]},
  session_id: "session:one"
}
{:ok, request_digest} = Answer.request_digest(request, %{})
byte_size(request_digest)
```

The value is `32`. The digest covers the session ID, operation and arguments. It does not cover the
nonce, the proof time or the JSON-RPC ID. Session and option IDs are case-sensitive UTF-8 without
control characters, up to 512 bytes.

## Grant the right to answer

The grant must name the operation `ba.acp.permission.approve`. A grant for `read_record` alone does
not let its holder approve a `read_record` request.

Selectors apply to an object with the members `operation`, `arguments`, `session_id`,
`request_digest` and `selected_option`:

- `["arguments", "path"]` limits the path of the action being approved.
- `["selected_option"]` limits which option the holder can select.

## Sign the answer

Build a `PermissionAnswer.Proof` with the holder's public key, the grant, a proof ID, the invocation
ID, the time, the nonce, the request and the selected option. Then:

1. Call `proof_signing_input/2` and sign the returned `message` with your own signer.
2. Call `assemble_compact/3` with the signature.

Assembly checks the form of the signature, not whether it is valid. The library never takes a
private key.

## Verify the answer

The grant and proof travel in the ACP result's `_meta`, under the key
`io.bounded-authority/agent-client-binding`, as `permission_answer: {grant, proof}`. The
[carriage rules](../../spec/bap-permission-answer.md#req-pa-carriage-acp-carriage) list every refusal.

1. Read the selected option from `result.outcome.optionId`, not from the proof. Refuse a cancelled
   or unknown outcome.
2. Build `PermissionAnswer.Envelope` from the grant, the proof and that option.
3. Build `PermissionAnswer.ExpectedAnswer` from the pending request that you saved. It holds the
   trusted issuer, audience, invocation, request, allowed options, time, proof age and nonce.
4. Call `check_envelope/2`.

Every failure is `{:error, :invalid}`. Success returns `PermissionAnswerFacts` with
`authorization: :not_evaluated`. In those facts, `request_digest` is the digest from the first
section, and `request_hash` covers the whole answer, including the selected option.

## Before you act on the answer

Check live revocation and policy, and reserve the invocation in one atomic step. The library keeps no
replay record, so the same answer verifies again under the same context. A holder can also sign a
second answer with another allowed option. Start a new pending request when the action, session or
meaning of an option changes.

`decode_proof/2` reads a proof for diagnosis only. It verifies nothing.

## Other languages

| Language | Entry point |
|---|---|
| Python | The `permission_answer` module |
| Go | `CheckPermissionAnswerEnvelope`, `PermissionAnswerRequestDigest`, `PermissionAnswerProofSigningInput`, `AssemblePermissionAnswerCompact`, `DecodePermissionAnswerProof` |
| Rust | `permission_answer::check_envelope` and the functions beside it |

The TypeScript verifier and the WebAssembly module do not include this profile.
