# Consumption record

A consumption record is a holder's signed statement of what one request used. This specification
defines its bytes, how a proof binds them and what a verifier returns.

REQ-CONSUMPTION-RECORD-wire: The format `io.bounded-authority/consumption-record` uses an exact eight-member JCS object: amount, unit, endpoint, event_time, grant_id, invocation_id, operation, sequence. Amount is 0..M, sequence 1..M and event_time -M..M. Identifiers, operation and UUID use the existing bounded grammars. Unknown, duplicate, missing and mistyped members refuse.

REQ-CONSUMPTION-RECORD-binding: Received bytes equal the canonical independent journal record. The existing artifact domain hashes these bytes; the proof binds the fixed format, operation, invocation and grant. The grant identifier equals the record identifier. Only ordinary major-2 and offline grant siblings are accepted, with both signatures verified. Existing detached-artifact routes remain strict.

REQ-CONSUMPTION-RECORD-facts: Successful ArtifactFacts leave authorization unevaluated. Hosts read amounts only from the received bytes whose check succeeded. Journal time is endpoint-asserted; verification does not establish historical truth or reserve replay.

REQ-CONSUMPTION-RECORD-delegation: Delegated leaves are unsupported by the
single-grant consumption-record API. Elixir `check/3` names this refusal
`{:error, :delegated_record_unsupported}` and returns no facts. The verifier SDKs
retain their closed invalid result for this unsupported profile. A detached
record proof binds artifact bytes; `Delegation.check_envelope/4` verifies a
standard request proof and the withdrawal chain. The consumption expectation
contains neither that chain nor its withdrawal trust context, so treating its
issuer key as the delegated signer's root would bypass chain verification.
A combined delegated detached-artifact profile is required before acceptance.
