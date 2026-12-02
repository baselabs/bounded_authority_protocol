# Prepared media type registrations

Use this template to review the protocol's proposed media type registrations and their source data.

Rendered from `media-types.json` (RFC 6838 section 5.6 field order). The wire `typ`
header values are unchanged; the media-type namespace is distinct from the wire `typ`.
Submission to IANA for registration is externally gated.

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

## application/ba-cap-delegated+jwt (reserved)

- **Type name:** application
- **Subtype name:** ba-cap-delegated+jwt
- **Required parameters:** None
- **Optional parameters:** None
- **Encoding considerations:** Compact JWS (RFC 7515) serialization of a closed JSON object
- **Security considerations:** See the Security Considerations of the Bounded Authority Protocol v1 Wire Profile
- **Interoperability considerations:** Reserved for a successor contract-major; not currently registered
- **Published specification:** spec/bap-v1.md (Bounded Authority Protocol v1 Wire Profile)
- **Applications that use this media type:** Delegated attenuated grants (successor contract-major)
- **Fragment identifier considerations:** N/A
- **Intended usage:** LIMITED USE
- **Restrictions on usage:** Reserved
- **Author:** Bounded Authority Protocol maintainers
- **Change controller:** Bounded Authority Protocol maintainers
- **Wire `typ`:** `ba+cap-delegated`

  (Reserved for a successor contract-major; NOT submitted to IANA for registration.)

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

  (Reserved for a successor contract-major; NOT submitted to IANA for registration.)
