//! Private domain-separated, length-prefixed hashing for artifact digests.
use super::{ArtifactFacts, IngestionRecord, Retention};
use crate::{Bounds, Invalid, Result};
use sha2::{Digest, Sha256};

pub(super) const ARTIFACT_DOMAIN: &[u8] = b"BAP-ARTIFACT-PROOF\0ARTIFACT\0";
const RECOVERY_DOMAIN: &[u8] = b"BAP-ARTIFACT-PROOF\0RECOVERY\0";
const INGESTION_DOMAIN: &[u8] = b"BAP-ARTIFACT-PROOF\0INGESTION\0";

pub(super) fn recovery(
    authority_scope: &[u8],
    caller_identity: &[u8],
    invocation_id: &[u8],
    grant_hash: &[u8; 32],
    artifact_digest: &[u8; 32],
    artifact_format: &[u8],
    request_preimage: &[u8],
) -> Result<[u8; 32]> {
    hash_framed(
        RECOVERY_DOMAIN,
        &[
            authority_scope,
            caller_identity,
            invocation_id,
            grant_hash,
            artifact_digest,
            artifact_format,
            request_preimage,
        ],
    )
}

// This purpose-specific encoder owns the only seventeen-field projection.
// Every encoded integer is bounded before conversion or SHA-256 setup; the
// shared facts validator retains Recovery's exact three-argument time rule.
pub(super) fn ingestion(
    facts: &ArtifactFacts,
    record: &IngestionRecord,
    bounds: &Bounds,
) -> Result<[u8; 32]> {
    let version = encoded_integer(facts.version, bounds)?;
    let issued_at = encoded_integer(facts.issued_at, bounds)?;
    let not_before = encoded_integer(facts.not_before, bounds)?;
    let expires_at = encoded_integer(facts.expires_at, bounds)?;
    let proof_issued_at = encoded_integer(facts.proof_issued_at, bounds)?;
    let evaluation_time = encoded_integer(record.evaluation_time, bounds)?;
    let fact_fields: &[&[u8]] = &[
        &version,
        facts.issuer.as_bytes(),
        facts.grant_id.as_bytes(),
        facts.matched_audience.as_bytes(),
        &facts.issuer_key_fingerprint,
        &facts.holder_thumbprint,
        &issued_at,
        &not_before,
        &expires_at,
        facts.proof_id.as_bytes(),
        facts.invocation_id.as_bytes(),
        facts.operation.as_bytes(),
        &proof_issued_at,
        &facts.grant_hash,
        &facts.request_hash,
        &facts.artifact_digest,
        facts.artifact_format.as_bytes(),
    ];
    let record_fields: &[&[u8]] = &[record.record_id.as_bytes(), &evaluation_time];
    let facts_length = framed_length(fact_fields)?;
    let record_length = framed_length(record_fields)?;
    let retention_length = match &record.retention {
        Retention::BytesDigest(digest) => framed_length(&[digest])?,
        Retention::ImmutablePointer(pointer) => {
            framed_length(&[pointer.location.as_bytes(), pointer.generation.as_bytes()])?
        }
    };
    let _total = u64::try_from(INGESTION_DOMAIN.len())
        .map_err(|_| Invalid)?
        .checked_add(8)
        .and_then(|n| n.checked_add(facts_length))
        .and_then(|n| n.checked_add(8))
        .and_then(|n| n.checked_add(record_length))
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(retention_length))
        .ok_or(Invalid)?;
    let mut hash = Sha256::new();
    hash.update(INGESTION_DOMAIN);
    update_length(&mut hash, facts_length);
    update_frames(&mut hash, fact_fields)?;
    update_length(&mut hash, record_length);
    update_frames(&mut hash, record_fields)?;
    match &record.retention {
        Retention::BytesDigest(digest) => {
            hash.update([0x00]);
            update_frames(&mut hash, &[digest])?;
        }
        Retention::ImmutablePointer(pointer) => {
            hash.update([0x01]);
            update_frames(
                &mut hash,
                &[pointer.location.as_bytes(), pointer.generation.as_bytes()],
            )?;
        }
    }
    Ok(hash.finalize().into())
}
fn encoded_integer(value: i64, bounds: &Bounds) -> Result<[u8; 8]> {
    if value.unsigned_abs() > bounds.integer_magnitude() {
        return Err(Invalid);
    }
    Ok(value.to_be_bytes())
}
fn framed_length(pieces: &[&[u8]]) -> Result<u64> {
    pieces.iter().try_fold(0_u64, |total, piece| {
        let length = u64::try_from(piece.len()).map_err(|_| Invalid)?;
        total
            .checked_add(8)
            .and_then(|n| n.checked_add(length))
            .ok_or(Invalid)
    })
}
fn update_length(hash: &mut Sha256, length: u64) {
    hash.update(length.to_be_bytes());
}
fn update_frames(hash: &mut Sha256, pieces: &[&[u8]]) -> Result<()> {
    for piece in pieces {
        let length = u64::try_from(piece.len()).map_err(|_| Invalid)?;
        update_length(hash, length);
        hash.update(piece);
    }
    Ok(())
}
fn hash_framed(domain: &[u8], pieces: &[&[u8]]) -> Result<[u8; 32]> {
    let _total = u64::try_from(domain.len())
        .map_err(|_| Invalid)?
        .checked_add(framed_length(pieces)?)
        .ok_or(Invalid)?;
    let mut hash = Sha256::new();
    hash.update(domain);
    update_frames(&mut hash, pieces)?;
    Ok(hash.finalize().into())
}
#[cfg(test)]
#[test]
fn ingestion_integer_uses_signed_bytes_and_symmetric_bounds_without_panics() {
    let bounds = Bounds::new(Some(&crate::JsonValue::Object(vec![(
        "integer_magnitude".into(),
        crate::JsonValue::Int(2),
    )])))
    .unwrap();
    for value in [-2_i64, -1, 0, 1, 2] {
        assert_eq!(encoded_integer(value, &bounds), Ok(value.to_be_bytes()));
    }
    assert_eq!(encoded_integer(-1, &bounds), Ok([0xff; 8]));
    for value in [-3_i64, 3, i64::MIN, i64::MAX] {
        assert_eq!(encoded_integer(value, &bounds), Err(Invalid));
    }
}
