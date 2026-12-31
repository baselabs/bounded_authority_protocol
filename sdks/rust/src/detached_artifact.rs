//! Holder proofs bound to exact, bounded artifact bytes and an immutable format name.
//!
//! Compute the expected digest from received bytes using the bounded constructor.
//! Verification is pure and returns facts; authorization remains unevaluated.

use crate::facts::NotEvaluated;
use crate::types::{Credentials, ProducedSigningInput, SigningInput, TrustedIssuer};
use crate::{Bounds, Invalid, JsonValue, Result};
use sha2::{Digest, Sha256};
use std::fmt;

mod framing;
use framing::ARTIFACT_DOMAIN;

/// Incremental artifact hashing. A refused update permanently invalidates this instance.
/// Hash state and received bytes are excluded from inspection.
pub struct ArtifactDigester {
    hash: Sha256,
    count: u64,
    limit: u64,
    invalid: bool,
}
impl fmt::Debug for ArtifactDigester {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtifactDigester")
            .field("count", &self.count)
            .field("limit", &self.limit)
            .finish()
    }
}
impl ArtifactDigester {
    /// Initializes the profile domain under the caller's validated byte ceiling.
    pub fn new(bounds: &Bounds) -> Result<Self> {
        let mut hash = Sha256::new();
        hash.update(ARTIFACT_DOMAIN);
        Ok(Self {
            hash,
            count: 0,
            limit: bounds.artifact_bytes(),
            invalid: false,
        })
    }
    /// Refuses a chunk that crosses the ceiling before hashing any of that chunk.
    pub fn update(&mut self, chunk: &[u8]) -> Result<()> {
        let next = self
            .count
            .checked_add(u64::try_from(chunk.len()).map_err(|_| Invalid)?);
        if self.invalid || next.is_none_or(|n| n > self.limit) {
            self.invalid = true;
            return Err(Invalid);
        }
        self.hash.update(chunk);
        self.count = next.ok_or(Invalid)?;
        Ok(())
    }
    /// Finishes a nonempty, in-bound stream.
    pub fn finalize(self) -> Result<[u8; 32]> {
        if self.invalid || self.count == 0 {
            return Err(Invalid);
        }
        Ok(self.hash.finalize().into())
    }
}
/// Hashes a nonempty artifact without a prefix-plus-artifact allocation.
pub fn artifact_digest(artifact: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    if artifact.is_empty() || artifact.len() as u64 > bounds.artifact_bytes() {
        return Err(Invalid);
    }
    let mut state = ArtifactDigester::new(bounds)?;
    state.update(artifact)?;
    state.finalize()
}

/// Public-only producer input. Digest bytes come from the bounded artifact constructor.
#[derive(Debug, Clone, PartialEq)]
pub struct DetachedArtifactProofInput {
    /// Holder public key; private key material is never accepted.
    pub holder_public_key: [u8; 32],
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
    /// Grant compact supplied as explicit profile context.
    pub grant_compact: Vec<u8>,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
    /// Raw profile-domain digest of the exact artifact bytes.
    pub artifact_digest: [u8; 32],
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
}
/// Host-derived context. It carries no transport target, artifact parser, or trust callback.
#[derive(Debug, Clone)]
pub struct ExpectedArtifact {
    /// Trusted issuer supplied as explicit profile context.
    pub trusted_issuer: TrustedIssuer,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
    /// Raw profile-domain digest of the exact artifact bytes.
    pub artifact_digest: [u8; 32],
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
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
/// Structural decode only. Neither signature validity nor authorization is implied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedArtifactProofDecoded {
    /// Holder public key; private key material is never accepted.
    pub holder_public_key: [u8; 32],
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
    /// Raw RFC 7638 holder-public-key thumbprint.
    pub holder_thumbprint: [u8; 32],
    /// Raw profile-domain digest of the exact artifact bytes.
    pub artifact_digest: [u8; 32],
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}
/// Verified binding facts, never raw credentials or an execution decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactFacts {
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
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Raw SHA-256 hash of the exact compact grant.
    pub grant_hash: [u8; 32],
    /// Raw request-binding digest.
    pub request_hash: [u8; 32],
    /// Signed holder-proof issuance time in epoch seconds.
    pub proof_issued_at: i64,
    /// Raw profile-domain digest of the exact artifact bytes.
    pub artifact_digest: [u8; 32],
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
}
/// Produces exact JWS signing bytes, with no signing callback or private key.
pub fn detached_artifact_proof_signing_input(
    proof: &DetachedArtifactProofInput,
    bounds: &Bounds,
) -> Result<ProducedSigningInput> {
    crate::v2::detached_artifact_proof_signing_input(proof, bounds)
}
/// Assembles only this profile and preserves accepted signature bytes exactly.
pub fn assemble_detached_artifact_compact(
    input: &SigningInput,
    signature: &[u8; 64],
    bounds: Option<&Bounds>,
) -> Result<Vec<u8>> {
    crate::v2::assemble_detached_artifact_compact(input, signature, bounds)
}
/// Decodes this profile's closed member set, without signature verification.
pub fn decode_detached_artifact_proof(
    compact: &[u8],
    bounds: &Bounds,
) -> Result<DetachedArtifactProofDecoded> {
    crate::v2::decode_detached_artifact_proof(compact, bounds)
}
/// Verifies raw major-2 grant and artifact proof bytes against host context.
pub fn check_detached_artifact_envelope(
    credentials: &Credentials,
    expected: &ExpectedArtifact,
) -> Result<ArtifactFacts> {
    crate::v2::check_detached_artifact_envelope(credentials, expected)
}

/// Effect-defining values for a recovery digest. A digest computed from these
/// values authorizes nothing and does not establish verification provenance.
#[derive(Clone, PartialEq)]
pub struct RecoveryMembers {
    /// Host-owned authority-scope identifier.
    pub authority_scope: String,
    /// Host-owned caller identifier.
    pub caller_identity: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Raw SHA-256 hash of the exact compact grant.
    pub grant_hash: [u8; 32],
    /// Raw profile-domain digest of the exact artifact bytes.
    pub artifact_digest: [u8; 32],
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
}
impl fmt::Debug for RecoveryMembers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryMembers")
            .finish_non_exhaustive()
    }
}

/// Authenticated host identifiers and host-derived typed argument values.
/// Mapping callers to authority scopes remains a host responsibility.
#[derive(Clone, PartialEq)]
pub struct RecoveryContext {
    /// Host-owned authority-scope identifier.
    pub authority_scope: String,
    /// Host-owned caller identifier.
    pub caller_identity: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
}
impl fmt::Debug for RecoveryContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecoveryContext")
            .finish_non_exhaustive()
    }
}

/// Computes an identity from explicit expected-context values. The result is
/// neither a verification result nor permission to repeat an effect.
pub fn recovery_fingerprint(members: &RecoveryMembers, bounds: &Bounds) -> Result<[u8; 32]> {
    validate_recovery_members(members, bounds)?;
    let preimage = crate::digest::canonical_request_preimage(
        &members.operation,
        &members.cast_arguments,
        bounds,
    )?;
    recovery_from_prepared(members, &preimage)
}

/// Validates the facts value and its request binding before computing the
/// same identity as the expected-context entry point. Facts remain values,
/// not proof of provenance or operational authority.
pub fn recovery_fingerprint_for_facts(
    facts: &ArtifactFacts,
    context: &RecoveryContext,
    bounds: &Bounds,
) -> Result<[u8; 32]> {
    validate_artifact_facts(facts, bounds)?;
    crate::v2::validate_identifier(&context.authority_scope, bounds)?;
    crate::v2::validate_identifier(&context.caller_identity, bounds)?;
    let preimage = crate::digest::canonical_request_preimage(
        &facts.operation,
        &context.cast_arguments,
        bounds,
    )?;
    if !crate::v2::constant_time_eq(
        &crate::digest::request_hash_from_canonical(&preimage),
        &facts.request_hash,
    ) {
        return Err(Invalid);
    }
    // Clone only after identifiers and the raw/projected argument tree have
    // passed their caller-tightened bounds. The typed encoding is reused.
    let members = RecoveryMembers {
        authority_scope: context.authority_scope.clone(),
        caller_identity: context.caller_identity.clone(),
        invocation_id: facts.invocation_id.clone(),
        grant_hash: facts.grant_hash,
        artifact_digest: facts.artifact_digest,
        artifact_format: facts.artifact_format.clone(),
        operation: facts.operation.clone(),
        cast_arguments: context.cast_arguments.clone(),
    };
    recovery_from_prepared(&members, &preimage)
}

fn validate_recovery_members(members: &RecoveryMembers, bounds: &Bounds) -> Result<()> {
    crate::v2::validate_identifier(&members.authority_scope, bounds)?;
    crate::v2::validate_identifier(&members.caller_identity, bounds)?;
    crate::v2::validate_uuid(&members.invocation_id)?;
    crate::digest::validate_operation_name(&members.operation, bounds)?;
    crate::digest::validate_operation_name(&members.artifact_format, bounds)?;
    crate::v2::validate_nonzero_artifact_digest(&members.grant_hash)?;
    crate::v2::validate_nonzero_artifact_digest(&members.artifact_digest)
}

fn recovery_from_prepared(members: &RecoveryMembers, preimage: &[u8]) -> Result<[u8; 32]> {
    framing::recovery(
        members.authority_scope.as_bytes(),
        members.caller_identity.as_bytes(),
        members.invocation_id.as_bytes(),
        &members.grant_hash,
        &members.artifact_digest,
        members.artifact_format.as_bytes(),
        preimage,
    )
}

/// Shared facts value contract for artifact digest consumers. Fixed-width
/// arrays and the marker enum close their shape at the Rust type boundary.
pub(crate) fn validate_artifact_facts(facts: &ArtifactFacts, bounds: &Bounds) -> Result<()> {
    if facts.version != 2 || facts.authorization != NotEvaluated {
        return Err(Invalid);
    }
    for identifier in [
        &facts.issuer,
        &facts.grant_id,
        &facts.matched_audience,
        &facts.proof_id,
    ] {
        crate::v2::validate_identifier(identifier, bounds)?;
    }
    crate::v2::validate_uuid(&facts.invocation_id)?;
    crate::digest::validate_operation_name(&facts.operation, bounds)?;
    crate::digest::validate_operation_name(&facts.artifact_format, bounds)?;
    crate::v2::validate_nonzero_artifact_digest(&facts.grant_hash)?;
    crate::v2::validate_nonzero_artifact_digest(&facts.artifact_digest)?;
    // Native i64 closes every timestamp's integral shape. Excluded facts
    // times and the fixed major do not inherit argument-magnitude bounds.
    crate::v2::validate_coherent_times(facts.issued_at, facts.not_before, facts.expires_at)
}

/// Opaque host-qualified object identity. This value performs no lookup and
/// makes no claim about the object's existence, durability, or immutability.
#[derive(Clone, PartialEq, Eq)]
pub struct RetainedPointer {
    /// Opaque immutable retention location; nothing is fetched.
    pub location: String,
    /// Immutable retained-object generation.
    pub generation: String,
}
impl fmt::Debug for RetainedPointer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedPointer").finish_non_exhaustive()
    }
}
/// Exactly one retention spelling. The byte alternative contains the artifact
/// constructor's digest of actual retained bytes; correspondence is host-owned.
#[derive(Clone, PartialEq, Eq)]
pub enum Retention {
    /// Profile-domain digest of the actual retained artifact bytes.
    BytesDigest([u8; 32]),
    /// Exact immutable location and generation recorded by the host.
    ImmutablePointer(RetainedPointer),
}
impl fmt::Debug for Retention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Retention").finish_non_exhaustive()
    }
}
/// Explicit host record context. A digest of this value is no authority
/// decision, replay reservation, storage receipt, or verification provenance.
#[derive(Clone, PartialEq, Eq)]
pub struct IngestionRecord {
    /// Host-owned retained record identifier.
    pub record_id: String,
    /// Recorded host evaluation time in epoch seconds.
    pub evaluation_time: i64,
    /// Tagged immutable retained-byte or pointer identity.
    pub retention: Retention,
}
impl fmt::Debug for IngestionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IngestionRecord").finish_non_exhaustive()
    }
}
/// Hashes the closed facts/record projection and the selected retention value.
/// Callers verify raw credentials themselves; public facts remain values.
pub fn ingestion_reference_digest(
    facts: &ArtifactFacts,
    record: &IngestionRecord,
    bounds: &Bounds,
) -> Result<[u8; 32]> {
    validate_artifact_facts(facts, bounds)?;
    crate::v2::validate_identifier(&record.record_id, bounds)?;
    match &record.retention {
        Retention::BytesDigest(digest) => {
            crate::v2::validate_nonzero_artifact_digest(digest)?;
        }
        Retention::ImmutablePointer(pointer) => {
            validate_retained_text(&pointer.location, bounds.retention_location_bytes())?;
            validate_retained_text(&pointer.generation, bounds.object_version_bytes())?;
        }
    }
    framing::ingestion(facts, record, bounds)
}
fn validate_retained_text(value: &str, maximum: u64) -> Result<()> {
    // Rust str guarantees UTF-8. Opaque pointer fields permit NUL/spaces;
    // no URI grammar, normalization, resolver, or storage callback applies.
    let length = u64::try_from(value.len()).map_err(|_| Invalid)?;
    if value.is_empty() || length > maximum {
        return Err(Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refused_chunk_never_reaches_the_real_hash_state() {
        let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
            "artifact_bytes".into(),
            JsonValue::Int(7),
        )])))
        .unwrap();
        let mut state = ArtifactDigester::new(&bounds).unwrap();
        state.update(b"abc").unwrap();
        let before = state.hash.clone().finalize();
        assert_eq!(state.update(b"defgh"), Err(Invalid));
        assert_eq!(
            state.hash.clone().finalize(),
            before,
            "zero artifact bytes hashed on refusal"
        );
        assert_eq!(state.count, 3);
        assert_eq!(state.update(b"x"), Err(Invalid));
        assert_eq!(state.finalize(), Err(Invalid));
    }
}

#[cfg(test)]
mod context_tests {
    use super::*;
    #[test]
    fn zero_expected_digest_refuses_before_real_signature_verification() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("conformance/priv/conformance/application-profiles/detached-artifact");
        let profile: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("profile.json")).unwrap()).unwrap();
        let cases: serde_json::Value =
            serde_json::from_slice(&std::fs::read(root.join("proof-cases.json")).unwrap()).unwrap();
        let case = cases
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "valid")
            .unwrap();
        let field = |name: &str| profile["expected"][name].as_str().unwrap().to_string();
        let mut expected = ExpectedArtifact {
            trusted_issuer: TrustedIssuer {
                key_id: profile["issuer"]["key_id"].as_str().unwrap().into(),
                public_key: crate::base64url_decode(
                    profile["issuer"]["public_key"].as_str().unwrap().as_bytes(),
                )
                .unwrap()
                .try_into()
                .unwrap(),
            },
            issuer: field("issuer"),
            audience: field("audience"),
            invocation_id: field("invocation_id"),
            operation: field("operation"),
            cast_arguments: crate::json_decode(
                &serde_json::to_vec(&profile["expected"]["cast_arguments"]).unwrap(),
                &Bounds::maximum(),
            )
            .unwrap(),
            artifact_digest: crate::base64url_decode(field("artifact_digest").as_bytes())
                .unwrap()
                .try_into()
                .unwrap(),
            artifact_format: field("artifact_format"),
            evaluation_time: profile["expected"]["evaluation_time"].as_i64().unwrap(),
            clock_skew: 0,
            proof_max_age: 300,
            nonce: None,
            bounds: Bounds::maximum(),
        };
        let credentials = Credentials {
            grant: profile["grant_compact"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
            proof: case["compact"].as_str().unwrap().as_bytes().to_vec(),
        };
        let before = crate::ed25519::verification_calls();
        assert!(check_detached_artifact_envelope(&credentials, &expected).is_ok());
        assert_eq!(
            crate::ed25519::verification_calls() - before,
            2,
            "real grant and holder calls observed"
        );
        expected.artifact_digest = [0; 32];
        let before = crate::ed25519::verification_calls();
        assert_eq!(
            check_detached_artifact_envelope(&credentials, &expected),
            Err(Invalid)
        );
        assert_eq!(
            crate::ed25519::verification_calls() - before,
            0,
            "zero verification calls for zero expected digest"
        );
    }
}
