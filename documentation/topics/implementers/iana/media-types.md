# Media type registration templates

These templates give the fields for registering each protocol media type with IANA. They are for
people who review or prepare a registration. None of these types is registered yet.

The source is `media-types.json`, in the field order of RFC 6838 section 5.6. A media type is a
different name from the wire `typ` header value.

## application/ba-cap+jwt (active)

- **Type name:** application
- **Subtype name:** ba-cap+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the Security Considerations of the Bounded Authority Protocol v1 Wire Profile
- **Interoperability considerations:** The payload is a closed profile; unknown members are non-conforming
- **Published specification:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile)
- **Applications that use this media type:** Bounded proof-of-possession authority verification
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** None
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+cap`

## application/ba-loopback-proof+jwt (active)

- **Type name:** application
- **Subtype name:** ba-loopback-proof+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the Security and Host Obligations of the BAP Local Loopback HTTP Proof Profile 1
- **Interoperability considerations:** The payload is a closed profile; unknown members are non-conforming; the profile is only for exact literal-loopback HTTP targets
- **Published specification:** spec/bap-local-loopback-http-v1.md (BAP Local Loopback HTTP Proof Profile 1)
- **Applications that use this media type:** Proof-of-possession authority verification for direct literal-loopback HTTP application transports
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Exact literal-loopback HTTP targets only
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+loopback-proof`

## application/ba-chain-anchor+jwt (active)

- **Type name:** application
- **Subtype name:** ba-chain-anchor+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the Security Considerations of the Bounded Authority Protocol v1 Wire Profile
- **Interoperability considerations:** The payload is a closed profile; unknown members are non-conforming
- **Published specification:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile)
- **Applications that use this media type:** Signed consumption-chain boundary anchors
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** None
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+chain-anchor`

## application/ba-role-attestation+jwt (active)

- **Type name:** application
- **Subtype name:** ba-role-attestation+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the Security and Host Obligations of the BAP Role Attestation Profile 1
- **Interoperability considerations:** The payload is a closed profile; unknown members are non-conforming; the profile binds a subject key to a role for a bounded window and grants no authority
- **Published specification:** spec/bap-role-attestation-v1.md (BAP Role Attestation Profile 1)
- **Applications that use this media type:** Signed role bindings for bounded proof-of-possession authority key provisioning
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Attestation is evidence of a binding, not an authorization; trust selection and replay reservation are caller obligations
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+role-attestation`

## application/ba-role-attestation-es256+jwt (active)

- **Type name:** application
- **Subtype name:** ba-role-attestation-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See Trust and Authorization in the BAP ES256 Role Attestation Profile 1
- **Interoperability considerations:** The profile uses a closed payload, uncompressed P-256 public keys, and raw low-S ES256 signatures
- **Published specification:** spec/bap-role-attestation-es256-v1.md (BAP ES256 Role Attestation Profile 1)
- **Applications that use this media type:** Signed role bindings for P-256 proof-of-possession keys
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** The attestation establishes a role binding. The caller selects the attestor and evaluates trust.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+role-attestation-es256`

## application/ba-holder-custody-attestation+jwt (active)

- **Type name:** application
- **Subtype name:** ba-holder-custody-attestation+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) with closed, canonical JSON header and payload and base64url segments
- **Security considerations:** See Security and host obligations in the BAP Holder Custody Attestation Profile 1
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type and a bounded validity window
- **Published specification:** spec/bap-holder-custody-attestation-v1.md (BAP Holder Custody Attestation Profile 1)
- **Applications that use this media type:** Signed custody statements for holder keys
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** The statement grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+holder-custody-attestation`

## application/ba-content-assertion+jwt (active)

- **Type name:** application
- **Subtype name:** ba-content-assertion+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the Security and Host Obligations of the BAP Content Assertion Profile 1
- **Interoperability considerations:** The payload is a closed profile; unknown members are non-conforming; the profile binds exact content and schema digests to explicit context, validity and successor fields and grants no authority
- **Published specification:** spec/bap-content-assertion-v1.md (BAP Content Assertion Profile 1)
- **Applications that use this media type:** Standalone signed assertions about exact external content bytes
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification is evidence of a binding, not an authorization; trusted-key selection, content interpretation and durable successor selection are caller obligations
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+content-assertion`

## application/ba-content-assertion-es256+jwt (active)

- **Type name:** application
- **Subtype name:** ba-content-assertion-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See Trust, knowledge, and operational limits in the BAP ES256 Content Assertion Profile 1
- **Interoperability considerations:** Closed ES256 content assertion with an exact protected type and a raw low-S P-256 signature; distinct compact wire profiles reject these bytes
- **Published specification:** spec/bap-content-assertion-es256-v1.md (BAP ES256 Content Assertion Profile 1)
- **Applications that use this media type:** Standalone ES256 signed assertions about exact external content bytes
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Trusted-key selection, content interpretation and durable successor selection remain caller obligations
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+content-assertion-es256`

## application/ba-key-transition+jwt (active)

- **Type name:** application
- **Subtype name:** ba-key-transition+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the Security Considerations of the Bounded Authority Protocol v1 Wire Profile
- **Interoperability considerations:** The payload is a closed profile; unknown members are non-conforming
- **Published specification:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile)
- **Applications that use this media type:** Authenticated historical-key transitions
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** None
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+key-transition`

## application/ba-cap-offline+jwt (active)

- **Type name:** application
- **Subtype name:** ba-cap-offline+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Offline grant profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-offline-grant.md (Offline grant profile)
- **Applications that use this media type:** Grants with issuer-signed limits for offline use
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+cap-offline`

## application/ba-cap-delegated+jwt (active)

- **Type name:** application
- **Subtype name:** ba-cap-delegated+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Delegated grant profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-delegated-grant.md (Delegated grant profile)
- **Applications that use this media type:** Delegation of part of a proof-of-possession grant
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+cap-delegated`

## application/ba-artifact-proof+jwt (active)

- **Type name:** application
- **Subtype name:** ba-artifact-proof+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Detached artifact proof profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-detached-artifact.md (Detached artifact proof profile)
- **Applications that use this media type:** Proof of possession for files, messages and tool calls
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+artifact-proof`

## application/ba-permission-answer-proof+jwt (active)

- **Type name:** application
- **Subtype name:** ba-permission-answer-proof+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Permission answer profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-permission-answer.md (Permission answer profile)
- **Applications that use this media type:** Signed answers to agent permission requests
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+permission-answer-proof`

## application/ba-session-bounds+jwt (active)

- **Type name:** application
- **Subtype name:** ba-session-bounds+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Session bounds profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-session-bounds.md (Session bounds profile)
- **Applications that use this media type:** Signed limits for an agent session
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+session-bounds`

## application/ba-enforcement-acknowledgment+jwt (active)

- **Type name:** application
- **Subtype name:** ba-enforcement-acknowledgment+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Session bounds profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-session-bounds.md (Session bounds profile)
- **Applications that use this media type:** Signed acknowledgment that a host applies a session policy
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+enforcement-acknowledgment`

## application/ba-signed-response+jwt (active)

- **Type name:** application
- **Subtype name:** ba-signed-response+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Signed HTTP response profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-signed-response-http-v1.md (Signed HTTP response profile)
- **Applications that use this media type:** Signed statements about an HTTP response
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+signed-response`

## application/ba-budget-window+jwt (active)

- **Type name:** application
- **Subtype name:** ba-budget-window+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Budget window profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-budget-window-v1.md (Budget window profile)
- **Applications that use this media type:** Signed budget amounts for one service
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+budget-window`

## application/ba-budget-assertion+jwt (active)

- **Type name:** application
- **Subtype name:** ba-budget-assertion+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object; UTF-8; base64url segments; binary-safe
- **Security considerations:** See the verification and host requirements in the Budget assertion profile
- **Interoperability considerations:** A closed Ed25519 profile with a distinct protected type. Other profiles reject these bytes.
- **Published specification:** spec/bap-budget-assertion.md (Budget assertion profile)
- **Applications that use this media type:** Signed budget ceilings and totals
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Verification grants no authority. Trust selection and replay reservation belong to the host.
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+budget-assertion`

## application/ba-cap-offline-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-cap-offline-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the offline grant
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+cap-offline-es256`

This name is reserved. Verifiers reject it.

## application/ba-cap-delegated-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-cap-delegated-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the delegated grant
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+cap-delegated-es256`

This name is reserved. Verifiers reject it.

## application/ba-artifact-proof-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-artifact-proof-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the detached artifact proof
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+artifact-proof-es256`

This name is reserved. Verifiers reject it.

## application/ba-permission-answer-proof-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-permission-answer-proof-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the permission answer proof
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+permission-answer-proof-es256`

This name is reserved. Verifiers reject it.

## application/ba-session-bounds-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-session-bounds-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the session policy
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+session-bounds-es256`

This name is reserved. Verifiers reject it.

## application/ba-enforcement-acknowledgment-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-enforcement-acknowledgment-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the enforcement acknowledgment
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+enforcement-acknowledgment-es256`

This name is reserved. Verifiers reject it.

## application/ba-signed-response-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-signed-response-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the signed HTTP response statement
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+signed-response-es256`

This name is reserved. Verifiers reject it.

## application/ba-budget-assertion-es256+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-budget-assertion-es256+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** No accepted form is defined
- **Interoperability considerations:** Reserved. Every implementation rejects this type.
- **Published specification:** documentation/topics/implementers/registries.md (Protocol registries)
- **Applications that use this media type:** ES256 form of the budget assertion
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+budget-assertion-es256`

This name is reserved. Verifiers reject it.

## application/ba-suite-attestation+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-suite-attestation+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** See the Security Considerations of the Bounded Authority Protocol v1 Wire Profile
- **Interoperability considerations:** Reserved for a successor contract-major; not currently registered
- **Published specification:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile)
- **Applications that use this media type:** Cross-suite content-covering countersignatures (successor contract-major)
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+suite-attestation`

This name is reserved. Verifiers reject it.
