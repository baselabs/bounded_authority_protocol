//! Grant-referencing `bap-budget-window/1` producer, decoder, verifier, the pure headroom
//! helper, digests, and lineage audit tools, implemented independently from
//! `spec/bap-budget-window-v1.md`. Verification checks signature and window only and
//! returns facts, never authority; `allotment_headroom` is the one money comparison.

#![deny(clippy::arithmetic_side_effects)]

use crate::base64url::base64url_encode;
use crate::bounds::Bounds;
use crate::compact::signing_input_bytes;
use crate::content_assertion::{
    b64_string, build_produced, decode_segment, projected_compact_len, split_compact, take_digest,
    validate_compact_size, validate_sibling_header,
};
use crate::ed25519;
use crate::error::{Invalid, Result};
use crate::facts::{NotEvaluated, SignatureAndWindow};
use crate::json::{json_decode, JsonValue};
use crate::jwk::public_key_thumbprint_raw;
use crate::role_attestation::{validate_identifier, validate_kid};
use crate::signed_response::digest_eq;
use crate::types::{
    HistoricalPublicKey, ProducedSigningInput, SigningInput, SigningKind, ValidityUpperBound,
};
use crate::v1::scan_compact;
use sha2::{Digest, Sha256};

const TYP_BUDGET_WINDOW: &str = "ba+budget-window";
const SIGNATURE_SEGMENT_BYTES: usize = 86;

/// The claims of one allotment; every magnitude is a non-negative integer under the shared
/// integer ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetWindowClaims {
    /// Signed assertion or proof identifier.
    pub jti: String,
    /// Signed issuer identifier.
    pub iss: String,
    /// Signed audience identifier.
    pub aud: String,
    /// Budget supplied as explicit profile context.
    pub budget: String,
    /// Raw SHA-256 digest binding the exact grant bytes.
    pub grant_digest: [u8; 32],
    /// Unit supplied as explicit profile context.
    pub unit: String,
    /// Allot supplied as explicit profile context.
    pub allot: u64,
    /// Monotonic assertion sequence.
    pub seq: u64,
    /// Inclusive start of the bounded time window.
    pub window_start: u64,
    /// Exclusive end of the bounded time window.
    pub window_end: u64,
    /// Signed issuance time in epoch seconds.
    pub issued_at: u64,
    /// Inclusive grant validity start in epoch seconds.
    pub not_before: u64,
    /// Exclusive grant validity end in epoch seconds.
    pub expires_at: u64,
}

/// Producer input: the attestor key id and the thirteen payload claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetWindowInput {
    /// Attestor key id supplied as explicit profile context.
    pub attestor_key_id: String,
    /// Claims supplied as explicit profile context.
    pub claims: BudgetWindowClaims,
}

/// The complete caller-supplied context. `issuer`, `budget`, and `unit` come from host trust
/// configuration, never from presented bytes. There is no draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedBudgetWindow {
    /// Attestor supplied as explicit profile context.
    pub attestor: HistoricalPublicKey,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Budget supplied as explicit profile context.
    pub budget: String,
    /// Unit supplied as explicit profile context.
    pub unit: String,
    /// Raw SHA-256 digest binding the exact grant bytes.
    pub grant_digest: [u8; 32],
    /// Host-owned minimum accepted sequence.
    pub min_seq: u64,
    /// Max age supplied as explicit profile context.
    pub max_age: u64,
    /// Explicit host-supplied evaluation time in epoch seconds.
    pub now: u64,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}

/// Structural decode only; no signature, window, or trust is evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBudgetWindow {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Attestor key id supplied as explicit profile context.
    pub attestor_key_id: String,
    /// Claims supplied as explicit profile context.
    pub claims: BudgetWindowClaims,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}

/// Redacted, non-authorizing facts: they never say a budget is unspent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetWindowFacts {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Attestor key id supplied as explicit profile context.
    pub attestor_key_id: String,
    /// Attestor key fingerprint supplied as explicit profile context.
    pub attestor_key_fingerprint: [u8; 32],
    /// Claims supplied as explicit profile context.
    pub claims: BudgetWindowClaims,
    /// Raw 32-byte SHA-256 digest.
    pub digest: [u8; 32],
    /// Fixed marker describing which checks have been evaluated.
    pub verification: SignatureAndWindow,
    /// Trust remains unevaluated by this pure verifier.
    pub trust: NotEvaluated,
}

/// The single refusal of [`allotment_headroom`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exceeded;

struct DecodedAttestation<'a> {
    protected_segment: &'a [u8],
    payload_segment: &'a [u8],
    signature: [u8; 64],
    key_id: String,
    claims: BudgetWindowClaims,
}

fn validate_claims(key_id: &str, c: &BudgetWindowClaims, bounds: &Bounds) -> Result<()> {
    validate_kid(key_id, bounds)?;
    for value in [&c.jti, &c.iss, &c.aud, &c.budget, &c.unit] {
        validate_identifier(value, bounds)?;
    }
    let m = bounds.integer_magnitude();
    let integers = [
        c.allot,
        c.seq,
        c.window_start,
        c.window_end,
        c.issued_at,
        c.not_before,
        c.expires_at,
    ];
    if integers.iter().any(|v| *v > m)
        || c.seq < 1
        || c.window_start > c.not_before
        || c.not_before >= c.expires_at
        || c.expires_at > c.window_end
        || c.issued_at > c.not_before
    {
        return Err(Invalid);
    }
    Ok(())
}

fn int(value: u64) -> Result<JsonValue> {
    i64::try_from(value)
        .map(JsonValue::Int)
        .map_err(|_| Invalid)
}

/// Produces the deterministic signing bytes for this closed profile.
pub fn budget_window_signing_input(
    attestation: &BudgetWindowInput,
    bounds: &Bounds,
) -> Result<ProducedSigningInput> {
    let c = &attestation.claims;
    validate_claims(&attestation.attestor_key_id, c, bounds)?;
    let header = JsonValue::Object(vec![
        ("alg".into(), JsonValue::String("EdDSA".into())),
        (
            "kid".into(),
            JsonValue::String(attestation.attestor_key_id.clone()),
        ),
        ("typ".into(), JsonValue::String(TYP_BUDGET_WINDOW.into())),
    ]);
    let payload = JsonValue::Object(vec![
        ("allot".into(), int(c.allot)?),
        ("aud".into(), JsonValue::String(c.aud.clone())),
        ("budget".into(), JsonValue::String(c.budget.clone())),
        ("exp".into(), int(c.expires_at)?),
        (
            "grant_digest".into(),
            JsonValue::String(b64_string(&c.grant_digest)?),
        ),
        ("iat".into(), int(c.issued_at)?),
        ("iss".into(), JsonValue::String(c.iss.clone())),
        ("jti".into(), JsonValue::String(c.jti.clone())),
        ("nbf".into(), int(c.not_before)?),
        ("seq".into(), int(c.seq)?),
        ("unit".into(), JsonValue::String(c.unit.clone())),
        ("v".into(), JsonValue::Int(1)),
        ("window_end".into(), int(c.window_end)?),
        ("window_start".into(), int(c.window_start)?),
    ]);
    build_produced(&header, &payload, bounds)
}

/// Assembles and revalidates this profile from an external 64-byte signature.
pub fn assemble_budget_window_compact(
    input: &SigningInput,
    signature: &[u8; 64],
    bounds: Option<&Bounds>,
) -> Result<Vec<u8>> {
    if input.kind != SigningKind::BudgetWindow {
        return Err(Invalid);
    }
    let bounds = bounds.copied().unwrap_or_else(Bounds::maximum);
    if input.protected_segment.len() as u64 > bounds.encoded_segment_bytes()
        || input.payload_segment.len() as u64 > bounds.encoded_segment_bytes()
        || SIGNATURE_SEGMENT_BYTES as u64 > bounds.encoded_segment_bytes()
    {
        return Err(Invalid);
    }
    let mut compact = Vec::with_capacity(projected_compact_len(
        input.protected_segment.len(),
        input.payload_segment.len(),
    )?);
    compact.extend_from_slice(&input.protected_segment);
    compact.push(b'.');
    compact.extend_from_slice(&input.payload_segment);
    compact.push(b'.');
    compact.extend_from_slice(&base64url_encode(signature));
    decode_parts(&compact, &bounds)?;
    Ok(compact)
}

/// Decodes bounded fields without evaluating the signature, the window, or trust.
pub fn decode_budget_window(compact: &[u8], bounds: &Bounds) -> Result<DecodedBudgetWindow> {
    let decoded = decode_parts(compact, bounds)?;
    Ok(DecodedBudgetWindow {
        version: 1,
        attestor_key_id: decoded.key_id,
        claims: decoded.claims,
        verification: NotEvaluated,
    })
}

/// Hashes exact profile-parseable compact bytes; establishes no signature or trust.
pub fn budget_window_digest(compact: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    decode_parts(compact, bounds)?;
    Ok(Sha256::digest(compact).into())
}

/// Hashes the exact grant compact after framing validation only; equals the raw `ath` of
/// the grant's proofs in every contract-major. Never parses the grant.
pub fn budget_window_grant_digest(compact: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    scan_compact(compact, bounds)?;
    Ok(Sha256::digest(compact).into())
}

/// Verifies signature and window only: no draw comparison, ledger, or decision.
pub fn verify_budget_window(
    compact: &[u8],
    expected: &ExpectedBudgetWindow,
) -> Result<BudgetWindowFacts> {
    validate_expected(expected)?;
    let decoded = decode_parts(compact, &expected.bounds)?;
    let c = &decoded.claims;
    if decoded.key_id != expected.attestor.key_id
        || c.iss != expected.issuer
        || c.aud != expected.audience
        || c.budget != expected.budget
        || c.unit != expected.unit
        || !digest_eq(&c.grant_digest, &expected.grant_digest)
    {
        return Err(Invalid);
    }
    let key = &expected.attestor;
    let issued = i64::try_from(c.issued_at).map_err(|_| Invalid)?;
    let not_before = i64::try_from(c.not_before).map_err(|_| Invalid)?;
    let expires = i64::try_from(c.expires_at).map_err(|_| Invalid)?;
    if issued < key.valid_from || not_before < key.valid_from {
        return Err(Invalid);
    }
    if let ValidityUpperBound::Bounded(valid_before) = key.valid_before {
        if expires > valid_before {
            return Err(Invalid);
        }
    }
    if expected.now < c.not_before || expected.now >= c.expires_at {
        return Err(Invalid);
    }
    let age = expected.now.checked_sub(c.issued_at).ok_or(Invalid)?;
    if age > expected.max_age || c.seq < expected.min_seq {
        return Err(Invalid);
    }
    let message = signing_input_bytes(decoded.protected_segment, decoded.payload_segment);
    ed25519::verify(&key.public_key, &message, &decoded.signature)?;
    Ok(BudgetWindowFacts {
        version: 1,
        attestor_key_fingerprint: public_key_thumbprint_raw(&key.public_key)?,
        attestor_key_id: decoded.key_id,
        claims: decoded.claims,
        digest: Sha256::digest(compact).into(),
        verification: SignatureAndWindow,
        trust: NotEvaluated,
    })
}

fn valid_facts(facts: &BudgetWindowFacts, bounds: &Bounds) -> bool {
    facts.version == 1
        && facts.verification == SignatureAndWindow
        && facts.trust == NotEvaluated
        && validate_claims(&facts.attestor_key_id, &facts.claims, bounds).is_ok()
}

/// `Ok(allot - draw)` when `facts` are complete verified facts and `draw <= allot`; every
/// other input is the single refusal [`Exceeded`]. Not a decision: the host decides.
pub fn allotment_headroom(
    facts: &BudgetWindowFacts,
    draw: u64,
) -> core::result::Result<u64, Exceeded> {
    if !valid_facts(facts, &Bounds::maximum()) {
        return Err(Exceeded);
    }
    facts.claims.allot.checked_sub(draw).ok_or(Exceeded)
}

/// Checks strict `seq` order, nondecreasing `iat`, and window partition between two facts
/// of one lineage.
pub fn verify_budget_window_successor(
    previous: &BudgetWindowFacts,
    next: &BudgetWindowFacts,
    bounds: &Bounds,
) -> Result<()> {
    if !valid_facts(previous, bounds) || !valid_facts(next, bounds) {
        return Err(Invalid);
    }
    let (p, n) = (&previous.claims, &next.claims);
    let same_window = p.window_start == n.window_start && p.window_end == n.window_end;
    if p.iss != n.iss
        || p.budget != n.budget
        || p.unit != n.unit
        || n.seq <= p.seq
        || n.issued_at < p.issued_at
        || (!same_window && n.window_start < p.window_end)
    {
        return Err(Invalid);
    }
    Ok(())
}

/// True only for two complete facts of one lineage with the same `seq` and different digests.
pub fn budget_window_equivocation(a: &BudgetWindowFacts, b: &BudgetWindowFacts) -> bool {
    let maximum = Bounds::maximum();
    valid_facts(a, &maximum)
        && valid_facts(b, &maximum)
        && a.claims.iss == b.claims.iss
        && a.claims.budget == b.claims.budget
        && a.claims.seq == b.claims.seq
        && !digest_eq(&a.digest, &b.digest)
}

fn validate_expected(expected: &ExpectedBudgetWindow) -> Result<()> {
    let bounds = &expected.bounds;
    let m = bounds.integer_magnitude();
    validate_kid(&expected.attestor.key_id, bounds)?;
    for value in [
        &expected.issuer,
        &expected.audience,
        &expected.budget,
        &expected.unit,
    ] {
        validate_identifier(value, bounds)?;
    }
    if expected.min_seq > m || expected.max_age > m || expected.now > m {
        return Err(Invalid);
    }
    if expected.attestor.valid_from.unsigned_abs() > m {
        return Err(Invalid);
    }
    if let ValidityUpperBound::Bounded(valid_before) = expected.attestor.valid_before {
        if valid_before.unsigned_abs() > m || valid_before <= expected.attestor.valid_from {
            return Err(Invalid);
        }
    }
    Ok(())
}

fn decode_parts<'a>(compact: &'a [u8], bounds: &Bounds) -> Result<DecodedAttestation<'a>> {
    validate_compact_size(compact.len(), bounds)?;
    let (protected_segment, payload_segment, signature_segment) = split_compact(compact, bounds)?;
    let protected_bytes = decode_segment(protected_segment, bounds)?;
    let payload_bytes = decode_segment(payload_segment, bounds)?;
    let signature: [u8; 64] = decode_segment(signature_segment, bounds)?
        .try_into()
        .map_err(|_| Invalid)?;
    let header = json_decode(&protected_bytes, bounds)?;
    let payload = json_decode(&payload_bytes, bounds)?;
    let key_id = validate_sibling_header(&header, &protected_bytes, bounds, TYP_BUDGET_WINDOW)?;
    let claims = validate_payload(&payload, &payload_bytes, bounds)?;
    validate_claims(&key_id, &claims, bounds)?;
    Ok(DecodedAttestation {
        protected_segment,
        payload_segment,
        signature,
        key_id,
        claims,
    })
}

fn take_string(value: Option<&JsonValue>) -> Result<String> {
    match value {
        Some(JsonValue::String(value)) => Ok(value.clone()),
        _ => Err(Invalid),
    }
}

fn take_magnitude(value: Option<&JsonValue>) -> Result<u64> {
    match value {
        Some(JsonValue::Int(value)) => u64::try_from(*value).map_err(|_| Invalid),
        _ => Err(Invalid),
    }
}

fn validate_payload(
    payload: &JsonValue,
    raw: &[u8],
    bounds: &Bounds,
) -> Result<BudgetWindowClaims> {
    let members = match payload {
        JsonValue::Object(members) if members.len() == 14 => members,
        _ => return Err(Invalid),
    };
    let names = [
        "v",
        "jti",
        "iss",
        "aud",
        "budget",
        "grant_digest",
        "unit",
        "allot",
        "seq",
        "window_start",
        "window_end",
        "iat",
        "nbf",
        "exp",
    ];
    let mut slots: [Option<&JsonValue>; 14] = [None; 14];
    for (name, value) in members {
        let index = names.iter().position(|n| n == name).ok_or(Invalid)?;
        if slots[index].replace(value).is_some() {
            return Err(Invalid);
        }
    }
    if !matches!(slots[0], Some(JsonValue::Int(1))) {
        return Err(Invalid);
    }
    let claims = BudgetWindowClaims {
        jti: take_string(slots[1])?,
        iss: take_string(slots[2])?,
        aud: take_string(slots[3])?,
        budget: take_string(slots[4])?,
        grant_digest: take_digest(slots[5])?,
        unit: take_string(slots[6])?,
        allot: take_magnitude(slots[7])?,
        seq: take_magnitude(slots[8])?,
        window_start: take_magnitude(slots[9])?,
        window_end: take_magnitude(slots[10])?,
        issued_at: take_magnitude(slots[11])?,
        not_before: take_magnitude(slots[12])?,
        expires_at: take_magnitude(slots[13])?,
    };
    if crate::jcs::jcs_encode(payload, bounds)?.as_slice() != raw {
        return Err(Invalid);
    }
    Ok(claims)
}
