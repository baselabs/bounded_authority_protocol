//! Standalone P-256 role attestations with explicit attestor and subject bindings.

use std::fmt;

use crate::base64url::base64url_encode;
use crate::bounds::Bounds;
use crate::error::{Invalid, Result};
use crate::es256::{self, PUBLIC_KEY_WIDTH};
use crate::facts::{AttestationFacts as RoleFacts, NotEvaluated, SignatureAndWindow};
use crate::role_attestation::{
    decode_attestation_parts, produce_attestation, projected_compact_len, resolve_bounds,
    signing_input_bytes, validate_compact_size, validate_kid, AttestationPayload, RoleProfile,
};
use crate::types::{Role, SigningKind, ValidityUpperBound};
use crate::v3;

pub use crate::v3::HistoricalPublicKey as TrustedAttestor;

const PROFILE: RoleProfile<PUBLIC_KEY_WIDTH> = RoleProfile {
    alg: "ES256",
    typ: "ba+role-attestation-es256",
    validate_key: es256::validate_point,
};

/// Unsigned role claims with a raw, uncompressed P-256 subject key.
#[derive(Clone, PartialEq, Eq)]
pub struct AttestationInput {
    /// Key ID written to the protected header.
    pub attestor_key_id: String,
    /// Signed attestation identifier.
    pub jti: String,
    /// Subject key ID.
    pub key_id: String,
    /// Uncompressed SEC1 subject key.
    pub public_key: [u8; PUBLIC_KEY_WIDTH],
    /// Role assigned to the subject key.
    pub role: Role,
    /// Inclusive start of the attestation window.
    pub nbf: i64,
    /// Exclusive end of the attestation window.
    pub exp: i64,
}

/// The trusted attestor, exact subject binding, and time supplied for verification.
pub struct ExpectedAttestation {
    /// Already-trusted P-256 attestor key and its validity window.
    pub attestor: TrustedAttestor,
    /// Expected subject key ID.
    pub subject_key_id: String,
    /// Expected uncompressed SEC1 subject key.
    pub subject_public_key: [u8; PUBLIC_KEY_WIDTH],
    /// Evaluation time, in integral Unix seconds.
    pub now: i64,
    /// Limits for the compact and verification context.
    pub bounds: Bounds,
}

/// Canonical segments and exact RFC 7515 signing bytes for this profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningInput {
    /// The profile-specific signing input kind.
    pub kind: SigningKind,
    /// Canonical base64url protected segment.
    pub protected_segment: Vec<u8>,
    /// Canonical base64url payload segment.
    pub payload_segment: Vec<u8>,
    /// Exact bytes the signer receives.
    pub message: Vec<u8>,
}

/// Structurally validated P-256 role claims before verification.
#[derive(Clone, PartialEq, Eq)]
pub struct AttestationDecoded {
    /// Profile version, always 1.
    pub version: u8,
    /// Attestor key ID from the protected header.
    pub attestor_key_id: String,
    /// Signed attestation identifier.
    pub jti: String,
    /// Subject key ID from the payload.
    pub key_id: String,
    /// Uncompressed SEC1 subject key.
    pub public_key: [u8; PUBLIC_KEY_WIDTH],
    /// Role assigned to the subject key.
    pub role: Role,
    /// Inclusive start of the attestation window.
    pub nbf: i64,
    /// Exclusive end of the attestation window.
    pub exp: i64,
    /// Signature and time checks have not been performed.
    pub verification: NotEvaluated,
}

impl fmt::Debug for AttestationDecoded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>",
        )
    }
}

/// The P-256 role binding established by signature and window checks.
#[derive(Clone, PartialEq)]
pub struct AttestationFacts {
    facts: RoleFacts,
}

impl AttestationFacts {
    /// The role-attestation profile version.
    pub fn version(&self) -> u8 {
        1
    }
}

impl std::ops::Deref for AttestationFacts {
    type Target = RoleFacts;

    fn deref(&self) -> &Self::Target {
        &self.facts
    }
}

impl fmt::Debug for AttestationFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>")
    }
}

/// Validate unsigned role claims and return canonical P-256 signing bytes.
pub fn attestation_signing_input(
    input: &AttestationInput,
    bounds: &Bounds,
) -> Result<SigningInput> {
    let produced = produce_attestation(
        &input.attestor_key_id,
        AttestationPayload {
            jti: &input.jti,
            key_id: &input.key_id,
            public_key: input.public_key,
            role: input.role,
            not_before: input.nbf,
            expires_at: input.exp,
        },
        bounds,
        &PROFILE,
    )?;
    Ok(SigningInput {
        kind: SigningKind::RoleAttestationEs256,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
        message: produced.message,
    })
}

/// Assemble a compact from exact signing bytes and a canonical raw ES256 signature.
pub fn assemble_compact(
    input: &SigningInput,
    signature: &[u8],
    bounds: Option<&Bounds>,
) -> Result<Vec<u8>> {
    if input.kind != SigningKind::RoleAttestationEs256 {
        return Err(Invalid);
    }
    let signature: &[u8; 64] = signature.try_into().map_err(|_| Invalid)?;
    es256::validate_rs_range(signature)?;
    let bounds = resolve_bounds(bounds);
    let compact_len =
        projected_compact_len(input.protected_segment.len(), input.payload_segment.len())?;
    validate_compact_size(compact_len, &bounds)?;
    let mut message = signing_input_bytes(&input.protected_segment, &input.payload_segment);
    if message != input.message {
        return Err(Invalid);
    }
    message.push(b'.');
    message.extend_from_slice(&base64url_encode(signature));
    decode_attestation_parts(&message, &bounds, &PROFILE)?;
    Ok(message)
}

/// Decode a canonical P-256 role attestation before signature verification.
pub fn decode_attestation(compact: &[u8], bounds: &Bounds) -> Result<AttestationDecoded> {
    let decoded = decode_attestation_parts(compact, bounds, &PROFILE)?;
    let payload = decoded.payload;
    Ok(AttestationDecoded {
        version: 1,
        attestor_key_id: decoded.key_id,
        jti: payload.jti,
        key_id: payload.key_id,
        public_key: payload.public_key,
        role: payload.role,
        nbf: payload.not_before,
        exp: payload.expires_at,
        verification: NotEvaluated,
    })
}

/// Verify a P-256 role binding against the supplied attestor, subject, and time.
pub fn verify_attestation(
    compact: &[u8],
    expected: &ExpectedAttestation,
) -> Result<AttestationFacts> {
    let bounds = &expected.bounds;
    let attestor = &expected.attestor;
    validate_kid(&attestor.key_id, bounds)?;
    validate_kid(&expected.subject_key_id, bounds)?;
    let magnitude = bounds.integer_magnitude();
    if expected.now.unsigned_abs() > magnitude || attestor.valid_from.unsigned_abs() > magnitude {
        return Err(Invalid);
    }
    if let ValidityUpperBound::Bounded(end) = attestor.valid_before {
        if end.unsigned_abs() > magnitude || end <= attestor.valid_from {
            return Err(Invalid);
        }
    }
    es256::validate_point(&attestor.public_key)?;
    es256::validate_point(&expected.subject_public_key)?;

    let decoded = decode_attestation_parts(compact, bounds, &PROFILE)?;
    let payload = decoded.payload;
    if decoded.key_id != attestor.key_id
        || payload.key_id != expected.subject_key_id
        || payload.public_key != expected.subject_public_key
    {
        return Err(Invalid);
    }
    let attestor_fp = v3::public_key_thumbprint_raw(&attestor.public_key)?;
    let subject_fp = v3::public_key_thumbprint_raw(&payload.public_key)?;
    if attestor.key_id == payload.key_id
        || attestor_fp == subject_fp
        || payload.not_before < attestor.valid_from
        || matches!(attestor.valid_before, ValidityUpperBound::Bounded(end) if payload.expires_at > end)
        || expected.now < payload.not_before
        || expected.now >= payload.expires_at
    {
        return Err(Invalid);
    }
    let message = &compact[..decoded.protected_seg.len() + 1 + decoded.payload_seg.len()];
    es256::verify(&attestor.public_key, message, &decoded.signature)?;
    Ok(AttestationFacts {
        facts: RoleFacts {
            attestor_key_id: decoded.key_id,
            attestor_key_fingerprint: attestor_fp,
            subject_key_id: payload.key_id,
            subject_key_fingerprint: subject_fp,
            role: payload.role,
            jti: payload.jti,
            nbf: payload.not_before,
            exp: payload.expires_at,
            verification: SignatureAndWindow,
            trust: NotEvaluated,
        },
    })
}
