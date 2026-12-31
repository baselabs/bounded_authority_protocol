<!-- SPDX-License-Identifier: Apache-2.0 -->

# Staged holder verification

Requirement prefix `REQ-HA-`

A host that selects its typed input version after verifying the holder can stage envelope
verification. This specification applies to standard HTTP with contract-majors 1, 2 and 3
and detached artifacts with contract-major 2.

**REQ-HA-HOLDER.** The first stage receives raw credentials and a closed host-derived context.
The verifier validates the entire context, verifies the grant against its trusted issuer,
audience and time, and binds the proof's holder thumbprint and grant hash. It checks method and
normalized request target for HTTP, or the independently computed raw artifact digest and
exact format for detached artifacts. It checks proof freshness and nonce expectation, and
verifies the holder signature over the exact received JWS signing input.

**REQ-HA-LOCAL.** The admission retains the verified grant, proof and bounds, including the
issuer-key fingerprint and audience selected by the host in the first stage. Its accessors
return verified claims for work between the stages. Keep the admission inside the verifying
caller's own flow. It MUST NOT be serialized, stored or accepted from outside that flow.
Its representation cannot authenticate origin inside a BEAM process. It carries no authority.

**REQ-HA-REQUEST.** The second stage accepts only the same binding and major. It validates
the closed expected invocation, compares invocation and operation, recomputes the request
digest using the host's typed arguments, and checks the unique granted operation and all of
its selectors over those same arguments. It returns the same facts as the combined verifier.
A refusal at either stage is the existing value-free invalid result.

**REQ-HA-CLASSIFY.** A verifier MAY also expose the second stage as a classification with three
results: covered, outside the grant, and invalid. It MUST return covered exactly when the second
stage succeeds, with the same facts. It MUST validate the admission's binding and major and the
closed expected invocation, and match the proof's invocation, operation and request digest, before
it reads the grant's operations. After those checks, the request is outside the grant when no
granted operation has its name, or when at least one of that operation's selectors does not match
the arguments. A selector whose path is absent, or whose value has another JSON type or number tag,
does not match. The verifier MUST check the form of every selector first and return invalid for a
malformed one, even when another selector does not match. Every other refusal is invalid.
The outside result carries the facts the second stage would return, in a distinct type with
`authorization: :not_evaluated`. It MUST NOT identify the operation or selector that refused.

**REQ-HA-COMBINED.** The combined call validates the complete expected context including the
typed-argument preflight before grant and holder signature verification. It then applies
both stages' checks. The loopback HTTP profile retains its combined verifier, parser and
mandatory nonce.

**REQ-HA-HOST.** The host owns replay, time under its transaction lock, policy, and operational
authority. A successful admission permits no reservation or spend. Pass the verification
result of the second stage to the host's authority boundary before reservation or spend.
An outside result proves who made the request and what it was. It does not prove that the request
is new: the same proof returns it again while the proof is fresh. A host that records refusals
MUST reserve the invocation first, or a replay adds another record.
