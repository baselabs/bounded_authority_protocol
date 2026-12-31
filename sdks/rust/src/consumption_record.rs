//! Canonical consumption records. Received bytes must equal the independent journal.
use crate::detached_artifact::{ArtifactFacts, ExpectedArtifact};
use crate::types::{Credentials, TrustedIssuer};
use crate::{detached_artifact, jcs::jcs_encode, json::json_decode, offline_grant, v2};
use crate::{Bounds, Invalid, JsonValue, Result};
/// FORMAT supplied as explicit profile context.
pub const FORMAT: &str = "io.bounded-authority/consumption-record";
#[derive(Clone, PartialEq, Eq)]
/// ConsumptionRecord for this profile; no operational authority is granted.
pub struct ConsumptionRecord {
    /// Amount supplied as explicit profile context.
    pub amount: i64,
    /// Unit supplied as explicit profile context.
    pub unit: String,
    /// Endpoint supplied as explicit profile context.
    pub endpoint: String,
    /// Event time supplied as explicit profile context.
    pub event_time: i64,
    /// Grant id supplied as explicit profile context.
    pub grant_id: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Sequence supplied as explicit profile context.
    pub sequence: i64,
}
impl core::fmt::Debug for ConsumptionRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ConsumptionRecord(<redacted>)")
    }
}
/// Expected for this profile; no operational authority is granted.
pub struct Expected {
    /// Record supplied as explicit profile context.
    pub record: ConsumptionRecord,
    /// Trusted issuer supplied as explicit profile context.
    pub trusted_issuer: TrustedIssuer,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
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
/// Encode supplied as explicit profile context.
pub fn encode(r: &ConsumptionRecord, b: &Bounds) -> Result<Vec<u8>> {
    let m = b.integer_magnitude() as i64;
    if r.amount < 0
        || r.amount > m
        || r.event_time < -m
        || r.event_time > m
        || r.sequence < 1
        || r.sequence > m
    {
        return Err(Invalid);
    }
    for s in [&r.unit, &r.endpoint, &r.grant_id] {
        v2::validate_identifier(s, b)?;
    }
    v2::validate_uuid(&r.invocation_id)?;
    crate::digest::validate_operation_name(&r.operation, b)?;
    let v = JsonValue::Object(vec![
        ("amount".into(), JsonValue::Int(r.amount)),
        ("unit".into(), JsonValue::String(r.unit.clone())),
        ("endpoint".into(), JsonValue::String(r.endpoint.clone())),
        ("event_time".into(), JsonValue::Int(r.event_time)),
        ("grant_id".into(), JsonValue::String(r.grant_id.clone())),
        (
            "invocation_id".into(),
            JsonValue::String(r.invocation_id.clone()),
        ),
        ("operation".into(), JsonValue::String(r.operation.clone())),
        ("sequence".into(), JsonValue::Int(r.sequence)),
    ]);
    let raw = jcs_encode(&v, b)?;
    if raw.len() as u64 > b.artifact_bytes() {
        return Err(Invalid);
    }
    Ok(raw)
}
/// Decode supplied as explicit profile context.
pub fn decode(raw: &[u8], b: &Bounds) -> Result<ConsumptionRecord> {
    if raw.len() as u64 > b.artifact_bytes() {
        return Err(Invalid);
    }
    let v = json_decode(raw, b)?;
    let o = if let JsonValue::Object(o) = v {
        o
    } else {
        return Err(Invalid);
    };
    if o.len() != 8 {
        return Err(Invalid);
    }
    let field = |name: &str| {
        o.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or(Invalid)
    };
    let int = |name: &str| {
        if let JsonValue::Int(n) = field(name)? {
            Ok(*n)
        } else {
            Err(Invalid)
        }
    };
    let string = |name: &str| {
        if let JsonValue::String(s) = field(name)? {
            Ok(s.clone())
        } else {
            Err(Invalid)
        }
    };
    let r = ConsumptionRecord {
        amount: int("amount")?,
        unit: string("unit")?,
        endpoint: string("endpoint")?,
        event_time: int("event_time")?,
        grant_id: string("grant_id")?,
        invocation_id: string("invocation_id")?,
        operation: string("operation")?,
        sequence: int("sequence")?,
    };
    if encode(&r, b)? != raw {
        return Err(Invalid);
    }
    Ok(r)
}
/// Check supplied as explicit profile context.
pub fn check(credentials: &Credentials, raw: &[u8], e: &Expected) -> Result<ArtifactFacts> {
    let r = decode(raw, &e.bounds)?;
    if encode(&e.record, &e.bounds)? != raw {
        return Err(Invalid);
    }
    let context = ExpectedArtifact {
        trusted_issuer: e.trusted_issuer.clone(),
        issuer: e.issuer.clone(),
        audience: e.audience.clone(),
        invocation_id: r.invocation_id,
        operation: r.operation,
        cast_arguments: e.cast_arguments.clone(),
        artifact_digest: detached_artifact::artifact_digest(raw, &e.bounds)?,
        artifact_format: FORMAT.into(),
        evaluation_time: e.evaluation_time,
        clock_skew: e.clock_skew,
        proof_max_age: e.proof_max_age,
        nonce: e.nonce.clone(),
        bounds: e.bounds,
    };
    let offline = offline_grant::decode_grant(&credentials.grant, &e.bounds).is_ok();
    let facts = v2::check_detached_artifact_envelope_profile(credentials, &context, offline)?;
    if facts.grant_id != r.grant_id {
        return Err(Invalid);
    }
    Ok(facts)
}
