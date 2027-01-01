<!-- SPDX-License-Identifier: Apache-2.0 -->

# Approval document

Profile identifier `io.bounded-authority/approval-document`
Document revisions `1` and `2`
Answer revision `1`
Requirement prefix `REQ-AD-`

This profile defines the document a person approves or refuses with a passkey before a grant is
issued, the WebAuthn challenge that signs that choice, and the verification of one answer. The
document holds the exact grant payload. The answer binds the document, case, document revision,
slot, role and action. A revision 2 document also holds the digest of terms that the host enforces
outside the grant, so the same answer covers them.

The key words MUST, MUST NOT and MAY are used as in BCP 14 when they appear in capitals.

Verification is not authority. A verified answer proves that the caller's trusted credential signed
this choice with user verification. It does not prove that the person read the document or that a
display was accurate. The host owns nonce creation and single use, credential custody, slot tables,
eligibility, quorum, revocation and issuance.

This profile is separate from the [permission answer](bap-permission-answer.md), which is a
holder-key proof. Neither verifier accepts the other's bytes.

## Common rules

**REQ-AD-CANONICAL.** Documents and answers are JSON objects whose received bytes equal their
RFC 8785 encoding. Every listed member is required. Unknown or duplicate members, wrong types,
noncanonical bytes and other revisions or profiles MUST be refused. Parsing uses the inherited
tagged JSON rules.

**REQ-AD-TEXT.** An identifier is 1 through `identifier_bytes` bytes of valid UTF-8 with no code
point in U+0000 through U+001F or U+007F. Comparison is by exact bytes, without normalization.
A digest member is the canonical unpadded base64url encoding of exactly 32 bytes, at least one
nonzero. Times are integer Unix seconds within `integer_magnitude`.

**REQ-AD-BOUNDS.** Caller limits can only tighten the protocol bounds. A document fits `json_bytes`
and `jcs_bytes`, including its nested grant. The depth and node bounds count from the document
root. A grant that does not fit inside a document cannot be approved through this profile.

**REQ-AD-ERRORS.** Every refusal is the same value-free error. No function raises on caller data.

## Document

**REQ-AD-DOCUMENT.** A revision 1 document has exactly these members. [Revision 2](#revision-2-host-terms)
adds one.

| Member | Value |
|---|---|
| `v` | Integer `1` |
| `profile` | `io.bounded-authority/approval-document` |
| `context` | Object with exactly the identifiers `domain`, `environment`, `realm` and `application` |
| `requester` | Identifier of the party that asked for the grant |
| `initiator` | Identifier of the party that started the work, or null when it was not recorded |
| `basis` | `{"kind":"parent_grant","id":identifier}` or `{"kind":"authority_profile","path":identifier}` |
| `profile_revision` | Identifier of the immutable policy revision used |
| `grant` | The exact proposed grant payload object |
| `effects` | Array with one effect entry per grant operation |
| `form` | One grant form below |
| `expires_at` | Time at which answers stop being accepted |

`domain` is the isolation boundary the host resolves for the request. The host MUST set every
context member from its own state. Roles and slots are not document members, so several people can
answer the same document.

**REQ-AD-GRANT.** `grant` is the closed payload of a standard contract-major 1, 2 or 3 grant,
selected by its own `v`. It obeys every payload rule of that major. Its RFC 8785 bytes are the exact
payload bytes to issue. The recipient thumbprint, audiences, operations, selectors and lifetime
appear only here. Offline and delegated grant siblings are refused. The JWS header is not part of
the document, so an issuer key can rotate without a new approval.

Issuance MUST use these payload bytes unchanged. A narrower or otherwise different grant needs a
new document. The payload bytes MUST fit `decoded_segment_bytes`, and their base64url encoding MUST fit
`encoded_segment_bytes`, so that an approved grant fits its JWS segment. An `aud` string and an
`aud` array with one member are different payloads, and each is issued as approved.

**REQ-AD-EFFECT.** An effect entry is exactly
`{"operation":name,"kind":"statement","digest":digest}` or `{"operation":name,"kind":"absent"}`.
Entries have the same names, count and order as the grant's `operations`. A statement digest is the
assertion digest of an [effect statement](bap-effect-statement.md) for that operation. `absent` is
a signed declaration that no statement was supplied for it. The host decides whether its policy
permits absence.

### One-operation form

**REQ-AD-ONE-OPERATION.** The form is
`{"kind":"one_operation","invocation":digest}`. The grant contains exactly one operation. Its
selectors are either one `all` selector alone, or at least one `equals` selector with any number of
`equals`, `lte` and `gte` selectors that the major defines. `one_of` is refused. The grant's `exp`
MUST NOT be later than the document's `expires_at`. The form means one use; the host enforces it.

**REQ-AD-INVOCATION.** `invocation` is the selected major's request digest over the operation name
and cast arguments, the same 32 bytes that a holder proof carries in `ba_req`. The producer computes
it from the grant payload and arguments and MUST refuse when any condition fails:

1. The payload meets REQ-AD-ONE-OPERATION, apart from the document expiry, and names the operation.
2. Every selector matches the arguments under the major's rules.
3. The arguments are an object. For the empty object the sole selector is `all`.
4. For any other object, `equals` selectors cover every leaf. A leaf is a scalar, null, array or
   empty object. It is covered when an `equals` path names it or one of its ancestor objects.

A document decoder cannot check items 2 through 4 because the document does not contain the
arguments. The host MUST compare `invocation` with the verified request digest when the grant is
used.

### Standing form

**REQ-AD-STANDING.** The form is `{"kind":"standing","cap":null}` or has a cap object with exactly
these members. The cap applies to the grant as a whole.

| Member | Value |
|---|---|
| `window_seconds` | Integer at least 1 |
| `max_count` | Integer at least 1, or null |
| `sum_path` | Selector path, or null |
| `max_sum` | Integer at least 0, or null |
| `distinct_path` | Selector path, or null |
| `max_distinct` | Integer at least 1, or null |
| `release_on_final_result` | Boolean |

`sum_path` and `max_sum` are both null or both set. So are `distinct_path` and `max_distinct`. At
least one maximum is set. Paths follow the selector path rules. Integers fit `integer_magnitude`.
The grant carries the consented selectors and lifetime. The host enforces the cap.

## Revision 2: host terms

A host can enforce conditions that the grant cannot express. Revision 2 puts the digest of those
conditions, the host's terms, in the document that the person signs.

**REQ-AD-REVISION-2.** A revision 2 document has every revision 1 member under the same rules, with
two differences: `v` is the integer `2`, and the document has the required top-level member
`terms_digest`. Both forms and contract-majors 1, 2 and 3 are available. The bounds are the same for
both revisions, and the same content is 61 bytes longer in revision 2. The digest and challenge
domains, the challenge inputs and the answer are also the same.

**REQ-AD-TERMS-DIGEST.** `terms_digest` is a digest member under REQ-AD-TEXT and is never null. The
host computes it over the exact bytes of its terms.

**REQ-AD-REVISION-SELECTION.** Each revision has its own named functions. Revision 1 functions
refuse `v` 2, and refuse revision 1 with a `terms_digest`. Revision 2 functions refuse `v` 1, a
missing `terms_digest` and every other revision. No function selects the revision from the bytes.
The host MUST choose the revision from its own stored case.

**REQ-AD-TERMS-VERIFY.** The caller of answer verification and of the grant signing input supplies
the expected terms digest: 32 bytes, at least one nonzero. Both functions refuse when it is missing,
malformed or different from the document's `terms_digest`. Answer verification also checks every
condition of REQ-AD-VERIFY. Effect statement verification covers the terms through the expected
document digest.

**REQ-AD-TERMS-HOST.** A verifier checks the digest and never sees the terms. The host has these
duties:

1. It MUST define the format of the terms and put a format name inside the digested bytes. Terms
   only add limits. They MUST NOT widen the grant.
2. It MUST compute the digest from its own stored terms before it issues a challenge, before it
   counts an answer and before it issues the grant. It MUST refuse when the digest differs.
3. It MUST show the person the terms that the digest covers.
4. It MUST issue the grant only from the exact document bytes whose digest equals the verified
   document digest in the answer facts. Equal terms do not make two documents equal: a second
   document can carry the same terms digest and a different grant.
5. It MUST enforce those terms at every use of the grant.
6. It MUST keep the exact digested terms bytes and the exact approved document as long as it keeps
   the evidence of the approval.

The issued grant has no reference to the terms. A service that sees only the grant cannot know that
they exist.

## Digest and challenge

**REQ-AD-DIGEST.** Decode and check the document first, then compute:

```text
SHA-256(ASCII("BAP-APPROVAL-DOCUMENT") || 0x00 || ASCII("DOCUMENT") || 0x00 || document_bytes)
```

**REQ-AD-CHALLENGE.** The WebAuthn challenge is these 32 raw bytes:

```text
SHA-256(ASCII("BAP-APPROVAL-DOCUMENT") || 0x00 || ASCII("CHALLENGE") || 0x00 || RFC8785(inputs))
```

`inputs` has exactly these members.

| Member | Value |
|---|---|
| `action` | `approve` or `refuse` |
| `case_id` | Host case identifier |
| `digest` | Document digest |
| `nonce` | Unpadded base64url of exactly 32 bytes |
| `revision` | Integer at least 1, the document revision in the case |
| `role` | Identifier of the role assigned to the slot |
| `slot` | Identifier of the answer slot |

The host MUST draw the nonce from a cryptographic random source, use it for one ceremony and keep
it until the answer is accepted or the ceremony ends. The all-zero nonce is refused. The host MUST
fix the role of every slot before it issues a challenge.

A role identifier MAY stand for a fixed set of host roles. The host MUST fix and record that set
before it issues a challenge. An answer authenticates the identifier for one slot and one action.
The host MUST NOT count one person more than once toward the same approval requirement.

The challenge and digest use different domains. Neither equals a request, content or effect digest
preimage.

## Answer

**REQ-AD-ANSWER.** An answer object has exactly these members.

| Member | Value |
|---|---|
| `v` | Integer `1` |
| `profile` | `io.bounded-authority/approval-answer` |
| `nonce` | The challenge nonce |
| `credential_id` | Unpadded base64url of 1 through 1,023 bytes |
| `authenticator_data` | Unpadded base64url of 37 through 6,144 bytes |
| `client_data_json` | Unpadded base64url of 1 through 6,144 original bytes |
| `signature` | Unpadded base64url of 1 through 512 bytes |

It has no case, revision, slot, role, action or person label. Those values come from the verifier's
expected context and are authenticated by the recomputed challenge and trusted credential.

**REQ-AD-EXPECTED.** The caller supplies the document bytes, the answer and all of:

- Expected document context, case, revision, slot, role, action, person and nonce.
- Exact RP ID and origin.
- Verification time.
- Whether separation is required.
- One trusted credential: credential ID, person identifier, public key, `valid_from`, and
  `valid_before` or an explicit unbounded end.

The caller selects the credential from its own trusted store. A missing or malformed input is
refused. The nonce in the answer MUST equal the expected nonce.

**REQ-AD-VERIFY.** Verification checks all of these conditions:

1. The document and answer decode, and the document context equals the expected context.
2. Verification time is before the document's `expires_at`.
3. Credential IDs are equal and `valid_from <= time`. A bounded window also needs
   `time < valid_before`.
4. The credential's person equals the expected person. With separation required, `initiator` is not null and that person
   differs from both `requester` and `initiator`.
5. Client data and authenticator data meet the rules below.
6. The signature verifies over
   `authenticator_data || SHA-256(client_data_json)` with the trusted key.

**REQ-AD-CLIENT-DATA.** Client data is a JSON object under the inherited limits. Duplicate members
at any depth are refused. `type` is `webauthn.get`. `challenge` is the canonical unpadded base64url
of the recomputed challenge. `origin` equals the expected origin. `crossOrigin` is absent or false.
`topOrigin` is absent. Other members are permitted and ignored. Client data need not use RFC 8785.

**REQ-AD-AUTHENTICATOR-DATA.** The first 32 bytes equal the SHA-256 digest of the RP ID. User
present and user verified are set. Backup state without backup eligibility is refused. Attested
credential data is refused. Without the extension flag the length is exactly 37 bytes. With it, one
or more extension bytes follow; they are signed but not interpreted. The signature counter is
returned and not judged. Reserved flags are ignored.

**REQ-AD-SIGNATURE.** Two credential algorithms are admitted. The trusted key selects one; an
answer cannot.

| Algorithm | Public key | Signature |
|---|---|---|
| ES256 | 65-byte uncompressed P-256 point on the curve | Strict DER ECDSA with both scalars in range |
| RS256 | Modulus of 2,048 through 4,096 bits with no leading zero byte, odd; exponent 65,537 | RSASSA-PKCS1-v1_5 with SHA-256, exactly the modulus length |

ES256 accepts low-S and high-S because authenticators emit both. Signature bytes MUST NOT be used
as an answer identity or replay key.

**REQ-AD-FACTS.** Success returns the document digest, context, case, revision, slot, role, action,
nonce, person, credential ID, RP ID, origin, signature counter, backup flags, grant ID and
`trust: :not_evaluated`. Diagnostic rendering redacts values. Facts contain no decision, public key,
signature or client data. A `refuse` fact is a verified refusal, never an approval. Revision 2 facts
also return the terms digest.

## Elixir interface

`BoundedAuthorityProtocol.ApprovalDocument` owns revision 1 and the values that both revisions
share. `limits` is a `V1.Bounds` struct or
tightening map. Every function returns `{:ok, value}` or `{:error, :invalid}`.

| Function | Success value |
|---|---|
| `grant_payload(grant, limits)` | Exact payload bytes from a `V1.Grant`, `V2.Grant` or `V3.Grant` |
| `invocation_digest(grant_payload, operation, cast_arguments, limits)` | 32-byte invocation digest after the coverage checks |
| `encode(document, limits)` | Canonical bytes from an `ApprovalDocument.Document` |
| `decode(document_bytes, limits)` | `ApprovalDocument.Document` |
| `decode_grant(document_bytes, limits)` | `ApprovalDocument.GrantTerms` |
| `digest(document_bytes, limits)` | 32-byte document digest |
| `challenge(challenge, limits)` | 32-byte WebAuthn challenge from an `ApprovalDocument.Challenge` |
| `encode_answer(answer, limits)` | Canonical bytes from an `ApprovalDocument.Answer` |
| `decode_answer(answer_bytes, limits)` | `ApprovalDocument.Answer` |
| `verify_answer(document_bytes, answer_bytes, expected)` | `ApprovalDocument.AnswerFacts` |
| `grant_signing_input(document_bytes, key_id, limits)` | The selected major's `V1.SigningInput` over the unchanged payload |

Struct fields:

| Struct | Fields |
|---|---|
| `Document` | `context`, `requester`, `initiator`, `basis`, `profile_revision`, `grant`, `effects`, `form`, `expires_at` |
| `Context` | `domain`, `environment`, `realm`, `application` |
| `Cap` | `window_seconds`, `max_count`, `sum_path`, `max_sum`, `distinct_path`, `max_distinct`, `release_on_final_result` |
| `GrantTerms` | `version`, `issuer`, `grant_id`, `audiences`, `issued_at`, `not_before`, `expires_at`, `holder_thumbprint`, `operations` |
| `Challenge` | `document_digest`, `case_id`, `revision`, `slot`, `role`, `action`, `nonce` |
| `Answer` | `nonce`, `credential_id`, `authenticator_data`, `client_data_json`, `signature` |
| `Credential` | `credential_id`, `person`, `public_key`, `valid_from`, `valid_before` |
| `ExpectedAnswer` | `context`, `case_id`, `revision`, `slot`, `role`, `action`, `person`, `nonce`, `rp_id`, `origin`, `time`, `separation`, `credential`, `bounds` |
| `AnswerFacts` | `version`, `document_digest`, `context`, `case_id`, `revision`, `slot`, `role`, `action`, `nonce`, `person`, `credential_id`, `rp_id`, `origin`, `sign_count`, `backup_eligible`, `backed_up`, `grant_id`, `trust` |

Values that are base64url on the wire are raw bytes in structs. `Document.grant` is the payload
bytes. Variants are:

- `basis`: `{:parent_grant, id}` or `{:authority_profile, path}`.
- `effects`: a list of `{operation, {:statement, digest}}` or `{operation, :absent}`, in grant order.
- `form`: `{:one_operation, invocation}` or `{:standing, cap}`, where `cap` is a `Cap` or nil.
- `action`: `:approve` or `:refuse`.
- `separation`: `:required` or `:not_required`.
- `public_key`: `{:es256, point}` or `{:rs256, modulus, 65_537}`.
- `valid_before`: a time or `:unbounded`.

### Revision 2

`BoundedAuthorityProtocol.ApprovalDocument.V2` owns revision 2. Use `ApprovalDocument` for
`grant_payload`, `invocation_digest`, `challenge`, `encode_answer` and `decode_answer`.

| Function | Success value |
|---|---|
| `encode(document, limits)` | Canonical bytes from a `V2.Document` |
| `decode(document_bytes, limits)` | `V2.Document` |
| `decode_grant(document_bytes, limits)` | `ApprovalDocument.GrantTerms` |
| `digest(document_bytes, limits)` | 32-byte document digest |
| `verify_answer(document_bytes, answer_bytes, expected)` | `V2.AnswerFacts` |
| `grant_signing_input(document_bytes, terms_digest, key_id, limits)` | The selected major's `V1.SigningInput` over the unchanged payload |
| `verify_effect_statement(document_bytes, assertion, content, expected)` | `EffectStatement.Facts` |

`V2.Document`, `V2.ExpectedAnswer` and `V2.AnswerFacts` have the fields of the revision 1 structs of
the same name and `terms_digest` as 32 raw bytes. `V2.AnswerFacts.version` is 2.

## Conformance

**REQ-AD-CONFORMANCE.** The corpus covers canonical documents for both forms and all three majors,
digests, invocation digests, challenges, answers for both algorithms and exact signing inputs. The
signing inputs include both `aud` forms for every major. An independent generator
builds it. Every verifier in this repository runs it. Each case below changes one input and is
refused: case, revision, slot, role, action, person, requester, initiator, effect statement,
declared effect absence, grant, nonce, context member, key, retired key, not yet valid key and
missing credential.

Revision 2 has its own corpus, `approval-document-v2`, with those cases again through the revision 2
functions. It adds a changed or malformed terms digest in the document, in the expected answer and
in the signing call, and the refusal of each revision's documents by the other's functions.

The [CDDL](https://github.com/baselabs/bounded_authority_protocol/blob/main/spec/cddl/bap-approval-document.cddl) describes shapes and is informative.
