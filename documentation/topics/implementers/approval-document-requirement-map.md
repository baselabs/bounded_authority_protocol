<!-- SPDX-License-Identifier: Apache-2.0 -->

# Approval document and effect statement requirement map

The [approval document](../../../spec/bap-approval-document.md) and
[effect statement](../../../spec/bap-effect-statement.md) specifications define the requirements.
The corpus files under `priv/conformance/application-profiles/` carry independent exact
bytes and expected results.

| Requirements | Coverage |
|---|---|
| `REQ-AD-CANONICAL`, `REQ-AD-TEXT`, `REQ-AD-BOUNDS`, `REQ-AD-ERRORS` | Document, challenge and answer shape, canonical bytes, nested duplicates, size and segment ceilings, value-free failures |
| `REQ-AD-DOCUMENT`, `REQ-AD-GRANT`, `REQ-AD-EFFECT` | Closed document fields, grant majors and both audience shapes, exact signing inputs, effect order and count |
| `REQ-AD-ONE-OPERATION`, `REQ-AD-INVOCATION`, `REQ-AD-STANDING` | Form shape, lifetime edge, selector matching and leaf coverage, paired cap fields |
| `REQ-AD-DIGEST`, `REQ-AD-CHALLENGE` | Exact independent document, invocation and challenge digests |
| `REQ-AD-ANSWER`, `REQ-AD-EXPECTED`, `REQ-AD-VERIFY`, `REQ-AD-FACTS` | Expected slot, context and action, original answer bytes, credential windows, separation and redacted facts |
| `REQ-AD-CLIENT-DATA`, `REQ-AD-AUTHENTICATOR-DATA`, `REQ-AD-SIGNATURE` | WebAuthn data boundaries, flags, strict DER, both S forms, RS256 size, length and exponent |
| `REQ-AD-REVISION-2`, `REQ-AD-TERMS-DIGEST`, `REQ-AD-REVISION-SELECTION` | Revision 2 documents for both forms and every grant major, malformed and missing terms digests, size limits at the revision 2 length, each revision's refusal of the other's documents |
| `REQ-AD-TERMS-VERIFY` | A different, missing or malformed expected digest for the answer and the signing input, changed terms under an unchanged answer or effect statement |
| `REQ-AD-TERMS-HOST` | Host duties. No verifier can check them |
| `REQ-ES-CONTENT`, `REQ-ES-REQUEST`, `REQ-ES-ASSERTION`, `REQ-ES-VERIFY`, `REQ-ES-FACTS` | Canonical content, both request bindings, exact assertion digest, attestor windows, distinct attestors, mismatched content and context, declared absence |
| `REQ-AD-CONFORMANCE`, `REQ-ES-CONFORMANCE` | Independent corpus generator and focused corpus replay |
