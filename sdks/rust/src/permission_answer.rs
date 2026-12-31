//! Pure binding of an ACP permission answer to a pending typed request.
//! The host supplies trusted context and reserves the invocation separately.
use crate::facts::NotEvaluated;
use crate::types::{ProducedSigningInput, SigningInput, TrustedIssuer};
use crate::{Bounds, Invalid, JsonValue, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

pub(crate) const OPERATION: &str = "ba.acp.permission.approve";
/// Exact action and opaque ACP session, without transport metadata.
#[derive(Clone, PartialEq)]
pub struct Request {
    /// Operation name binding the request.
    pub operation: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
    /// Session id supplied as explicit profile context.
    pub session_id: String,
}
/// Raw grant, proof, and the option returned by ACP.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Exact compact grant bytes.
    pub grant: Vec<u8>,
    /// Exact compact holder-proof bytes.
    pub proof: Vec<u8>,
    /// Selected option supplied as explicit profile context.
    pub selected_option: String,
}
/// Public-only producer input. Every digest is computed from these values.
#[derive(Clone, PartialEq)]
pub struct Proof {
    /// Holder public key; private key material is never accepted.
    pub holder_public_key: [u8; 32],
    /// Grant compact supplied as explicit profile context.
    pub grant_compact: Vec<u8>,
    /// Signed holder-proof identifier.
    pub proof_id: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: Option<String>,
    /// Request supplied as explicit profile context.
    pub request: Request,
    /// Selected option supplied as explicit profile context.
    pub selected_option: String,
}
/// Independently obtained pending-request context, never a decoded proof.
#[derive(Clone, PartialEq)]
pub struct ExpectedAnswer {
    /// Trusted issuer supplied as explicit profile context.
    pub trusted_issuer: TrustedIssuer,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Request supplied as explicit profile context.
    pub request: Request,
    /// Allowed options supplied as explicit profile context.
    pub allowed_options: Vec<String>,
    /// Recorded host evaluation time in epoch seconds.
    pub evaluation_time: i64,
    /// Clock skew supplied as explicit profile context.
    pub clock_skew: u64,
    /// Maximum proof age in seconds.
    pub proof_max_age: u64,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: Option<String>,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}
/// Structural decode only; the signature and trust have not been evaluated.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedProof {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Signed holder-proof identifier.
    pub proof_id: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: Option<String>,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Raw SHA-256 hash of the exact compact grant.
    pub grant_hash: [u8; 32],
    /// Raw request-binding digest.
    pub request_hash: [u8; 32],
    /// Holder public key; private key material is never accepted.
    pub holder_public_key: [u8; 32],
    /// Raw RFC 7638 holder-public-key thumbprint.
    pub holder_thumbprint: [u8; 32],
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}
/// Verified values, with no execution or replay-reservation authority.
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionAnswerFacts {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Grant id supplied as explicit profile context.
    pub grant_id: String,
    /// Raw RFC 7638 issuer-public-key fingerprint.
    pub issuer_key_fingerprint: [u8; 32],
    /// Raw RFC 7638 holder-public-key thumbprint.
    pub holder_thumbprint: [u8; 32],
    /// Caller-supplied audience matched by verification.
    pub matched_audience: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Inclusive grant validity start in epoch seconds.
    pub not_before: i64,
    /// Exclusive grant validity end in epoch seconds.
    pub expires_at: i64,
    /// Authorization remains unevaluated by this pure verifier.
    pub authorization: NotEvaluated,
    /// Signed holder-proof identifier.
    pub proof_id: String,
    /// Signed holder-proof issuance time in epoch seconds.
    pub proof_issued_at: i64,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Raw SHA-256 hash of the exact compact grant.
    pub grant_hash: [u8; 32],
    /// Raw request-binding digest.
    pub request_hash: [u8; 32],
    /// Request digest supplied as explicit profile context.
    pub request_digest: [u8; 32],
    /// Request operation supplied as explicit profile context.
    pub request_operation: String,
    /// Session id supplied as explicit profile context.
    pub session_id: String,
    /// Selected option supplied as explicit profile context.
    pub selected_option: String,
}
macro_rules! redacted {
    ($($t:ty),+ $(,)?) => {$ (impl fmt::Debug for $t {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($t), "<redacted>")) }
    })+};
}
redacted!(
    Request,
    Envelope,
    Proof,
    ExpectedAnswer,
    DecodedProof,
    PermissionAnswerFacts
);

pub(crate) fn opaque_identifier(value: &str, bounds: &Bounds) -> Result<()> {
    if value.is_empty()
        || value.len() as u64 > bounds.identifier_bytes()
        || value.chars().any(char::is_control)
    {
        return Err(Invalid);
    }
    Ok(())
}
/// Hashes the domain and two unsigned length-framed inputs without an aggregate copy.
pub fn request_digest(request: &Request, bounds: &Bounds) -> Result<[u8; 32]> {
    opaque_identifier(&request.session_id, bounds)?;
    let encoded = crate::digest::canonical_request_preimage(
        &request.operation,
        &request.cast_arguments,
        bounds,
    )?;
    let mut hash = Sha256::new();
    hash.update(b"BAP-PERMISSION-ANSWER\0REQUEST\0");
    for part in [request.session_id.as_bytes(), encoded.as_slice()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    Ok(hash.finalize().into())
}
pub(crate) fn projection(
    request: &Request,
    selected: &str,
    bounds: &Bounds,
) -> Result<([u8; 32], JsonValue)> {
    opaque_identifier(selected, bounds)?;
    let digest = request_digest(request, bounds)?;
    let args = JsonValue::Object(vec![
        (
            "operation".into(),
            JsonValue::String(request.operation.clone()),
        ),
        ("arguments".into(), request.cast_arguments.clone()),
        (
            "session_id".into(),
            JsonValue::String(request.session_id.clone()),
        ),
        (
            "request_digest".into(),
            JsonValue::String(crate::content_assertion::b64_string(&digest)?),
        ),
        ("selected_option".into(), JsonValue::String(selected.into())),
    ]);
    crate::digest::canonical_request_preimage(OPERATION, &args, bounds)?;
    Ok((digest, args))
}
/// Produces this profile's exact JWS signing bytes, without signing.
pub fn proof_signing_input(proof: &Proof, bounds: &Bounds) -> Result<ProducedSigningInput> {
    crate::v2::permission_answer_proof_signing_input(proof, bounds)
}
/// Assembles this profile after structural and canonical-signature encoding checks.
pub fn assemble_compact(
    input: &SigningInput,
    signature: &[u8; 64],
    bounds: Option<&Bounds>,
) -> Result<Vec<u8>> {
    crate::v2::assemble_permission_answer_compact(input, signature, bounds)
}
/// Parses this profile without claiming signature validity or authorization.
pub fn decode_proof(compact: &[u8], bounds: &Bounds) -> Result<DecodedProof> {
    crate::v2::decode_permission_answer_proof(compact, bounds)
}
/// Verifies the original credentials and returns non-authorizing facts.
pub fn check_envelope(
    envelope: &Envelope,
    expected: &ExpectedAnswer,
) -> Result<PermissionAnswerFacts> {
    let b = &expected.bounds;
    if expected.allowed_options.is_empty()
        || expected.allowed_options.len() as u64 > b.array_items()
    {
        return Err(Invalid);
    }
    let mut seen = BTreeSet::new();
    for option in &expected.allowed_options {
        opaque_identifier(option, b)?;
        if !seen.insert(option) {
            return Err(Invalid);
        }
    }
    if !seen.contains(&envelope.selected_option) {
        return Err(Invalid);
    }
    let (digest, args) = projection(&expected.request, &envelope.selected_option, b)?;
    crate::v2::check_permission_answer_envelope(envelope, expected, digest, &args)
}
