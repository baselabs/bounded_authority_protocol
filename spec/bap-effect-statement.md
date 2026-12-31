<!-- SPDX-License-Identifier: Apache-2.0 -->

# Effect statement

Profile identifier `io.bounded-authority/effect-statement`
Content revision `1`
Requirement prefix `REQ-ES-`

An application signs an effect statement to tell an approver what a proposed grant would do to a
named target version. An [approval document](bap-approval-document.md) binds the assertion
digest of each operation's statement. Verification proves the signer and the bytes. It never proves that the effect
ran, will run or was described truthfully.

## Content

**REQ-ES-CONTENT.** Content is an object in exact RFC 8785 bytes with exactly these members. Text
and digest rules are REQ-AD-TEXT of the approval document.

| Member | Value |
|---|---|
| `v` | Integer `1` |
| `profile` | `io.bounded-authority/effect-statement` |
| `application` | Identifier equal to the document context's `application` |
| `operation` | Name of an operation in the document's grant |
| `request` | `{"kind":"invocation","digest":digest}` or `{"kind":"grant","digest":digest}` |
| `target` | Object with exactly the identifiers `id` and `version` |
| `preconditions` | Application-defined digest of the checked preconditions, or null when there are none |
| `purpose` | Identifier of the purpose for which the application signed the statement |
| `effect` | Nonempty UTF-8 text within `string_bytes`, the effect stated to the approver |

`effect` follows the JSON string rules and MAY contain line breaks. A host MUST display it as
untrusted text.

**REQ-ES-REQUEST.** A one-operation document needs `invocation` with the document's invocation
digest. A standing document needs `grant` with this digest of the exact grant payload:

```text
SHA-256(ASCII("BAP-EFFECT-STATEMENT") || 0x00 || ASCII("GRANT") || 0x00 || grant_payload_bytes)
```

## Assertion

**REQ-ES-ASSERTION.** The application signs the content with the existing
[content assertion profile](bap-content-assertion-v1.md), using these claims:

| Claim | Value |
|---|---|
| `profile` | `io.bounded-authority/effect-statement` |
| `profile_digest` | SHA-256 of the UTF-8 profile identifier |
| `content_digest` | Content digest of the exact content bytes |
| `sub` | `jti` of the document's grant payload |

Its other claims keep their content-assertion meanings. No new signature form or `typ` is defined.

**REQ-ES-VERIFY.** Verification takes the document bytes, assertion, content bytes, trusted attestor
key with its validity window, expected document digest, issuer, audience, purpose and time. It checks:

1. The document and content decode, the document digest equals the expected digest, and the content
   meets the bindings above.
2. The document's effect entry for the statement's `operation` is a statement whose digest is the SHA-256 digest of the exact assertion
   bytes, as defined by the content assertion profile.
3. `purpose` equals the expected purpose.
4. The content assertion verifies with every derived and expected value.

An operation with declared absence refuses every statement. The host verifies one statement for each
operation that has one. Every refusal is the same value-free
error. Changing the target, its version, preconditions, purpose or effect text changes the assertion
digest, and so the document digest.

**REQ-ES-FACTS.** Success returns the assertion digest, attestor key ID, application, operation,
request, target, preconditions, purpose, effect text, document digest and `trust: :not_evaluated`.
Diagnostic rendering redacts values.

## Elixir interface

`BoundedAuthorityProtocol.EffectStatement` owns the profile. Every function returns
`{:ok, value}` or `{:error, :invalid}`.

| Function | Success value |
|---|---|
| `grant_digest(grant_payload, limits)` | 32-byte grant digest for a standing document |
| `encode(statement, limits)` | Canonical content bytes from an `EffectStatement.Statement` |
| `decode(content_bytes, limits)` | `EffectStatement.Statement` |
| `profile_digest()` | 32-byte profile digest for the assertion (returned bare) |
| `verify(document_bytes, assertion, content_bytes, expected)` | `EffectStatement.Facts` |

| Struct | Fields |
|---|---|
| `Statement` | `application`, `operation`, `request`, `target`, `preconditions`, `purpose`, `effect` |
| `Expected` | `document_digest`, `attestor`, `issuer`, `audience`, `purpose`, `time`, `bounds` |
| `Facts` | `version`, `assertion_digest`, `document_digest`, `attestor_key_id`, `application`, `operation`, `request`, `target`, `preconditions`, `purpose`, `effect`, `trust` |

`request` is `{:invocation, digest}` or `{:grant, digest}`. `target` is `{id, version}`.
`preconditions` is a digest or nil. `attestor` is a `V1.HistoricalPublicKey`. Produce and sign the
assertion with `BoundedAuthorityProtocol.ContentAssertion.V1`.

## Conformance

**REQ-ES-CONFORMANCE.** The independent corpus covers both request kinds and a grant whose operations have
statements from different keys. It refuses a changed
application, operation, request, target, version, preconditions, purpose, effect text, document,
issuer, audience, key and time, and a statement offered for another operation or a declared absence.
