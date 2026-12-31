# Permission-answer proof profile

Available in package 2.1.0.

Status: released; additive application profile, contract-major 2. The words MUST and MUST NOT are normative. Successful verification supplies facts only, never execution authority.

## REQ-PA-API: identity and native surface


Facade: `BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer`.

Profile: `bap-application-proof/permission-answer`; protected type: `ba+permission-answer-proof`; media type: `application/ba-permission-answer-proof+jwt`; requirement prefix: `REQ-PA-`. These names carry no version suffix. Existing contract-major values remain unchanged.

The profile binds contract-major 2 grants and Ed25519 holder keys only. The facade delegates every proof function to `V2.Runtime`, which gains a closed internal policy `:permission_answer` beside `:standard` and `:detached_artifact`. The policy selects the protected type, the closed payload set, the `:permission_answer_proof` signing kind, the fixed operation, and the expected-context validation that builds the selector projection; grant parsing, holder binding, time inequalities, nonce mode, request digest, unique-operation lookup, selector matching, fixed-byte comparison and strict Ed25519 verification run through the same private functions the HTTP path uses. No public data selects the policy. Reserved inactive: `bap-application-proof/permission-answer-es256`, `ba+permission-answer-proof-es256`, `application/ba-permission-answer-proof-es256+jwt`; activation needs its own specification, corpus and a real P-256 producer, and every implementation refuses the reserved type.

The ACP session and option identifier grammar below is normative. Each implementation MUST refuse the listed controls.

All failures below are exactly `{:error, :invalid}`. All inputs are closed typed values. `limits` is the existing `V1.Bounds` or a tighten-only override map, validated through its constructor. No field is added to that stable shared struct.

| Elixir signature | Result |
|---|---|
| `request_digest(%Request{}, limits)` | `{:ok, raw_32_byte_digest}` |
| `check_envelope(%Envelope{}, %ExpectedAnswer{})` | `{:ok, %PermissionAnswerFacts{}}` |
| `proof_signing_input(%Proof{}, limits)` | `{:ok, V1.SigningInput.t()}` with kind `:permission_answer_proof` |
| `assemble_compact(signing_input, signature, limits)` | `{:ok, compact}`; full profile revalidation |
| `assemble_compact(signing_input, signature)` | Maximum-bounds convenience form |
| `decode_proof(compact, limits)` | `{:ok, %DecodedProof{verification: :not_evaluated}}` |

The first two are the requested application operations. The remaining pure producer/decoder functions are the minimum companion-signing interface: a signer must not import this package's private helpers or implement JWS encoding itself. They perform no signing or key custody.

Closed values:

- `Request`: `operation`, `cast_arguments`, `session_id`.
- `Envelope`: `grant`, `proof`, `selected_option`. The first two are original compact bytes. `selected_option` is taken from the received ACP result, independently of decoding the proof.
- `ExpectedAnswer`: `trusted_issuer`, `issuer`, `audience`, `invocation_id`, `request`, `allowed_options`, `evaluation_time`, `clock_skew`, `proof_max_age`, `nonce`, `bounds`. The verifier computes `R` from `request`; no caller-supplied digest is accepted.
- `Proof`: `holder_public_key`, `grant_compact`, `proof_id`, `invocation_id`, `issued_at`, `nonce`, `request`, `selected_option`. The producer computes `R` from `request`, builds the selector projection as the proof's typed arguments, and fixes the operation. No caller-supplied digest, grant hash, algorithm, or approval-operation override.

The grant is contract-major 2 and the holder key is Ed25519; there is no major or suite field anywhere in the surface. The facade function is the selection. A major-1 or major-3 grant, an ES256 header, or a payload `v` other than 2 fails. Each signed proof carries the inherited `v: 2`.

The request operation uses the existing bounded printable-ASCII operation grammar. ACP session and option identifiers are opaque nonempty valid UTF-8, bounded by `identifier_bytes`, without StringOrURI interpretation or normalization. Refuse control characters, including NUL and DEL; comparison is byte-exact and case-sensitive. `allowed_options` is a nonempty duplicate-free list bounded by `array_items`; all option identifiers satisfy the same grammar. Proof/invocation identifiers retain their inherited grammar. Nonce modes and limits retain the existing contract. All supplied digest values must be nonzero raw 32-byte values; wire digests are canonical unpadded base64url.

## REQ-PA-DIGEST and REQ-PA-SELECTORS: canonical bytes

Let `L(x) = uint64be(byte_length(x)) || x`. Text is exact UTF-8; digests are raw bytes. Let `P` be exactly the existing bounded typed-request encoding `JCS([operation, typed(cast_arguments)])`, without any major-specific hash prefix. Reuse the existing recursive tagging owner, including integer/float distinction, canonical floating zero, duplicate refusal, and projected-tree bounds.

```text
R = SHA-256("BAP-PERMISSION-ANSWER" || 0x00 || "REQUEST" || 0x00 ||
           L(session_id) || L(P))
G = SHA-256(exact_grant_compact_bytes)
```

Every length is checked before framing. Hash pieces without allocating another aggregate copy. With the existing maxima, request preimage length is at most 66,094 bytes: 30 domain bytes, two 8-byte frames, 512 session bytes, and 65,536 request bytes. Tightened limits apply before hashing. `R` is the one digest this profile adds; the binding of `R` to the selected option is carried by the inherited major-2 request digest over the proof's typed arguments (below), not by a second profile digest.

Transport nonce, proof issuance time, HTTP headers, JSON-RPC correlation ID, connection ID, delivery time, and signature do not enter `R` or the proof's typed arguments. Nonce and proof time remain signed proof members and are checked separately. The closed `Request` rejects an extra `nonce` or `created_at`; it never silently drops arbitrary argument members. If an application argument is named `nonce` or `created_at`, it is still an argument and stays bound.

The fixed granted approval operation is `ba.acp.permission.approve`, a protocol-defined operation in the reserved `ba.` namespace, registered in `documentation/topics/implementers/registries.md`. The proof's typed arguments (`cast_arguments`, the object the inherited `ba_req` digests and the grant's selectors evaluate) are exactly the following typed object. The producer constructs it from the request and the selected option; the verifier reconstructs it from the expected request and the option taken from the ACP result, after checking that option against `allowed_options`:

```text
{
  "operation": string(request.operation),
  "arguments": request.cast_arguments,
  "session_id": string(request.session_id),
  "request_digest": string(base64url(R)),
  "selected_option": string(selected_option)
}
```

The grant must contain exactly one operation with that fixed name, and every selector must match this same object using the unchanged major-2 algebra; `request_digest` and `selected_option` are ordinary members of the object, so a selector may constrain them as it constrains any argument. For example, an `equals` selector on `["operation"]` constrains the underlying action; a selector on `["arguments", "path"]` constrains its arguments. A normal execution grant for the underlying operation alone does not grant permission-answer signing. Selectors MUST evaluate this projection; hosts MUST NOT evaluate the approval grant against only the underlying arguments.

A successful `request_digest/2` is not a promise that the larger selector projection or proof fits every resource limit. The combined checker independently bounds that projection before selector evaluation. The corpus must include a request digest that succeeds while the wrapper projection exceeds a tightened structural limit.

## REQ-PA-WIRE: closed wire profile

The protected header contains exactly `alg`, `typ`, `jwk`. `typ` is fixed above. `alg` is exactly `EdDSA` and `jwk` is a public-only acceptable Ed25519 JWK under the existing strict acceptance rule. The reserved `ba+permission-answer-proof-es256` type and an `ES256` header are refused. Unknown headers, `kid`, private members, duplicate names, invalid keys, noncanonical encodings, and unsupported combinations fail closed.

The payload contains exactly `v`, `jti`, `iat`, `ba_inv`, `ba_op`, `ath`, `ba_req`, plus `nonce` only in challenged mode. There are no `htm`, `htu` or profile-local target members: the binding lives in the typed arguments that `ba_req` digests. Meanings:

| Member | Meaning |
|---|---|
| `v` | Inherited grant-major integer, exactly 2 |
| `jti`, `iat`, `ba_inv` | Proof ID, issuance time, invocation ID under inherited rules |
| `ba_op` | Exactly `ba.acp.permission.approve` |
| `ath` | Base64url of `G` |
| `ba_req` | The inherited major-2 request digest over `[ba_op, typed(cast_arguments)]`, where `cast_arguments` is the selector-projection object above; unchanged meaning |
| `nonce` | Challenge value, when explicitly required |

Header and payload must be JCS canonical. `ba_req` keeps its one registered meaning; this profile adds no payload member name and reinterprets none. Standard JWS signing input is the two original base64url segments separated by `.`; no new prefix is added to the signature input. `htm`, `htu`, artifact claims, created-at metadata, and all unlisted claims are refused.

Assembly checks the distinct signing kind, original message/segment consistency, closed header/payload, projected compact size, and the applicable keyless canonical-signature rules before returning unchanged signature bytes. It makes no signature-validity claim. Decoding returns only the profile's decoded value, never facts.

## REQ-PA-VERIFY, REQ-PA-ERRORS and REQ-PA-FACTS: verification

1. Validate exact expected/envelope shapes and all limits before cryptography. Refuse missing/nonbinary grant or proof, empty compacts, wrong selected-option type, malformed trusted key/context, unsupported major, malformed UUIDs, invalid time/skew/age, invalid nonce mode, empty/duplicate/over-bound option lists, malformed digests, or malformed typed request trees. Reject invalid strings, duplicate object members, nonfinite numbers, and every relevant resource-limit violation.
2. Compute `R` from `expected.request`. Require `envelope.selected_option` to be a member of `expected.allowed_options` (byte-exact). Build the selector-projection object from the expected request, `R` and that option, and validate it under the same effective bounds; it becomes the expected operation's typed arguments for the inherited pipeline, under the fixed operation `ba.acp.permission.approve`.
3. Verify the original grant as a contract-major 2 grant with the pinned issuer key/ID, issuer, audience, evaluation time, skew, and bounds. Refuse any other major or algorithm, malformed or unsupported holder mode, wrong signature/key/issuer/audience, expired or not-yet-valid grant, or every inherited grant error.
4. Parse the proof under this profile only (`ba+permission-answer-proof`, `v: 2`, `EdDSA`). Require the holder thumbprint, exact grant hash, fixed operation, and invocation to match. Require the proof's `ba_req` to equal the inherited request digest recomputed over the fixed operation and the reconstructed projection; a proof signed over a different request, session, `R`, or selected option fails this one comparison. Every mismatch is invalid.
5. Apply unchanged proof freshness `t - a - s <= iat <= t + s`, grant freshness, nonce presence/equality, strict Ed25519 verification, and the selector checks above. Refuse each failed comparison, absent/ambiguous granted operation, unknown selector, or selector mismatch.
6. Return facts only after all checks. No error contains a key, identifier, claim, compact, selector, or digest. No partial facts escape on refusal.

Successful `PermissionAnswerFacts` has exactly `version` (2), `issuer`, `grant_id`, `issuer_key_fingerprint`, `holder_thumbprint`, `matched_audience`, `issued_at`, `not_before`, `expires_at`, `authorization: :not_evaluated`, `proof_id`, `proof_issued_at`, `invocation_id`, `operation` (the fixed approval operation), `grant_hash`, `request_hash` (the inherited major-2 request digest over the projection, the meaning every facts struct gives that name), `request_digest` (`R`), `request_operation`, `session_id`, and `selected_option`. The last three are taken from the verified expected context, as `matched_audience` is. All digest/fingerprint values are raw 32 bytes. Rendering is fixed/redacted in all four implementations. No arguments, raw keys, signatures, credentials, or nonce are returned.

Repetition against different request bytes fails digest equality. Identical operation/arguments/session deliberately yield the same digest; the independently checked invocation distinguishes separate pending invocations. Repeating the same envelope against the same context can verify again: only the host's atomic reservation makes it single-use. A valid holder newly signing another allowed option is another valid answer; altering an existing answer's outer option or signed option is a refusal. Neither statement may be obscured by a test named merely "replay rejected".

## REQ-PA-CARRIAGE: ACP carriage

Extension key: `io.bounded-authority/agent-client-binding`, placed in the existing ACP `_meta` slots, never as a new ACP root member. Its value is one closed object with exactly one member per message: `permission_request` on `session/request_permission` params, `permission_answer` on its result, `session` on `session/new` params (see the [session bounds profile](bap-session-bounds.md)), and `enforcement_acknowledgment` on its result. A missing member, a second member, or any other member is refused by the host before decoding. The MCP binding's key `io.bounded-authority/capability-authorization` keeps its fixed `{grant, proof}` value and is not reused here. The [registry](../documentation/topics/implementers/registries.md) records both keys and their closed value shapes. This section owns ACP carriage.

The ACP schema page (`protocol/v1/schema`, fetched October 31, 2026) defines `_meta` on `RequestPermissionRequest`, `RequestPermissionResponse`, `NewSessionRequest`, `NewSessionResponse` and on the `selected` variant of `RequestPermissionOutcome`; the `cancelled` variant carries none. The Streamable HTTP RFD revision dated 2026-10-30 is an active proposal targeted at v1, not an accepted standard. This binding asserts no live-peer interoperability.

- The host's permission request puts a closed `{invocation_id, operation, arguments, request_digest}` object under `params._meta[extension_key].permission_request`. The adjacent ACP `sessionId` and option list are the source for session and option presentation. The host retains independently derived expected context. The client reconstructs the request digest from the proposed typed operation projection and session before approving.
- The client's selected result carries `{grant, proof}` under `result._meta[extension_key].permission_answer`. `result.outcome.optionId` supplies the third `Envelope` field. The host checks the ACP outcome discriminator is `selected`, matches JSON-RPC response correlation and session routing, and uses its pending request's options. `cancelled`, unknown outcomes, absent required carriage, malformed carriage, and session/header disagreement never enter an approval path.
- Only this extension's members are closed by this binding; unrelated ACP `_meta` remains ACP-owned. The host must refuse duplicate raw JSON members before decoding. The host passes the raw `grant` and `proof` strings to `check_envelope/2`, which scans them under bounds; no host-side scanner is promised and no second credential grammar is introduced.
- The answer is a client-to-server POST on the session-scoped Streamable HTTP leg. No stdio or WebSocket binding is activated. Option labels and `allow_always` hints never enlarge a grant or turn one proof into future permission. ACP message validation and the transport itself remain with the host.

The `arguments` carriage is the same raw JSON argument value the host projected, decoded with the existing typed JSON rules, including numeric lexeme handling; the implementation must not collapse integer and float through an untyped intermediate. ACP tool display names/titles are not authority operations. The host fixes its operation mapping and complete effective arguments before requesting permission and freezes the option-ID-to-meaning mapping for that invocation. A changed target, effective argument, or option meaning requires a new pending invocation; BAP cannot detect semantics that the host omitted from its request.


## REQ-PA-CONFORMANCE: evidence and implementations

The independent indexed corpus is `priv/conformance/application-profiles/permission-answer/`. Its generator uses real ephemeral signing keys, an independent typed encoder and semantic oracle. Consumers verify the pinned index, file hashes, complete inventory and unique case IDs before executing every case. `mix permission_answer.verify` and `mix permission_answer.mutations` are required release gates. The [requirement map](../documentation/topics/implementers/permission-answer-requirement-map.md) identifies the executable checks.

Elixir, Python, Go and Rust expose this surface and execute its complete independent corpus. There is no new TypeScript or WASM ABI route. An unsupported profile MUST NOT fall back to another verifier.

## Upstream references

Pinned source basis, fetched October 31, 2026: [ACP schema](https://agentclientprotocol.com/protocol/v1/schema), [permission requests](https://agentclientprotocol.com/protocol/v1/tool-calls#requesting-permission), [metadata extensions](https://agentclientprotocol.com/protocol/v1/extensibility), and [Streamable HTTP proposal](https://agentclientprotocol.com/rfds/streamable-http-websocket-transport), revision 2026-10-30. These references describe transport owned by the host; no runtime fetch or protocol negotiation occurs.
