//! Canonical offline grant sibling. Host policy evaluates signed ceilings.
use crate::base64url::{base64url_decode, base64url_encode};
use crate::facts::{EnvelopeFacts, GrantFacts, NotEvaluated};
use crate::jcs::jcs_encode;
use crate::json::{json_decode, JsonValue};
use crate::types::{
    Credentials, ExpectedGrant, ExpectedRequest, GrantDecoded, GrantInput, KeyLocator,
    ProducedSigningInput, TrustedIssuer,
};
use crate::{compact, ed25519, v2};
use crate::{Bounds, Invalid, Result};
use sha2::{Digest, Sha256};

/// One verified link's exact compact digest, signed cnt and signed max.
#[derive(Clone, PartialEq, Eq)]
pub struct PathEntry {
    /// Raw 32-byte SHA-256 digest.
    pub digest: [u8; 32],
    /// Count supplied as explicit profile context.
    pub count: i64,
    /// Value supplied as explicit profile context.
    pub value: i64,
}
impl core::fmt::Debug for PathEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PathEntry(<redacted>)")
    }
}

/// Signed offline ceilings, read only from the exact verified grant compact.
#[derive(Clone, PartialEq, Eq)]
pub struct Limits {
    /// Count supplied as explicit profile context.
    pub count: i64,
    /// Currency identifier for this budget.
    pub currency: String,
    /// Value supplied as explicit profile context.
    pub value: i64,
    /// Exclusive end of the bounded time window.
    pub window_end: i64,
    /// Freshness supplied as explicit profile context.
    pub freshness: i64,
}
impl core::fmt::Debug for Limits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Limits(<redacted>)")
    }
}
/// Producer input wraps ordinary grant data without modifying its contract.
pub struct Grant {
    /// Exact compact grant bytes.
    pub grant: GrantInput,
    /// Limits supplied as explicit profile context.
    pub limits: Limits,
}
/// Untrusted decoded grant data.
pub struct DecodedGrant {
    /// Exact compact grant bytes.
    pub grant: GrantDecoded,
    /// Limits supplied as explicit profile context.
    pub limits: Limits,
}
/// Non-authorizing facts; ceilings remain in the signed bytes.
pub struct Facts {
    /// Exact compact grant bytes.
    pub grant: GrantFacts,
    /// Exclusive end of the bounded time window.
    pub window_end: i64,
}
impl core::fmt::Debug for Facts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Facts(<redacted>)")
    }
}
/// Non-authorizing envelope facts and offline window.
pub struct OfflineEnvelopeFacts {
    /// Verified holder-envelope facts.
    pub envelope: EnvelopeFacts,
    /// Exclusive end of the bounded time window.
    pub window_end: i64,
    /// Offline ceilings in root-to-leaf order for host reservation.
    pub offline_path: Vec<PathEntry>,
}
impl core::fmt::Debug for OfflineEnvelopeFacts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EnvelopeFacts(<redacted>)")
    }
}
fn object(v: &JsonValue) -> Result<&Vec<(String, JsonValue)>> {
    if let JsonValue::Object(m) = v {
        Ok(m)
    } else {
        Err(Invalid)
    }
}
fn field<'a>(v: &'a JsonValue, k: &str) -> Result<&'a JsonValue> {
    object(v)?
        .iter()
        .find(|(key, _)| key == k)
        .map(|(_, v)| v)
        .ok_or(Invalid)
}
fn int(v: &JsonValue, k: &str) -> Result<i64> {
    if let JsonValue::Int(n) = field(v, k)? {
        Ok(*n)
    } else {
        Err(Invalid)
    }
}
pub(crate) fn limits(p: &JsonValue, b: &Bounds) -> Result<Limits> {
    let o = field(p, "ba_offline")?;
    let m = object(o)?;
    if m.len() != 5
        || m.iter()
            .any(|(k, _)| !matches!(k.as_str(), "cnt" | "cur" | "fresh" | "max" | "win"))
    {
        return Err(Invalid);
    }
    let currency = match field(o, "cur")? {
        JsonValue::String(s) if s.len() == 3 && s.bytes().all(|c| c.is_ascii_uppercase()) => {
            s.clone()
        }
        _ => return Err(Invalid),
    };
    let l = Limits {
        count: int(o, "cnt")?,
        value: int(o, "max")?,
        window_end: int(o, "win")?,
        freshness: int(o, "fresh")?,
        currency,
    };
    if [l.count, l.value, l.freshness]
        .iter()
        .any(|n| *n < 1 || *n as u64 > b.integer_magnitude())
        || l.window_end <= int(p, "iat")?
        || l.window_end > int(p, "exp")?
    {
        return Err(Invalid);
    }
    let audience_count = match field(p, "aud")? {
        JsonValue::String(_) => 1,
        JsonValue::Array(a) => a.len(),
        _ => return Err(Invalid),
    };
    let exposure = (l.count as u128)
        .checked_mul(l.value as u128)
        .and_then(|n| n.checked_mul(audience_count as u128))
        .ok_or(Invalid)?;
    if exposure > i64::MAX as u128 {
        return Err(Invalid);
    }
    Ok(l)
}
pub(crate) fn standard_claims(
    h: &JsonValue,
    p: &JsonValue,
    hb: &[u8],
    pb: &[u8],
    b: &Bounds,
) -> Result<(JsonValue, JsonValue)> {
    if object(h)?.len() != 3
        || field(h, "typ")? != &JsonValue::String("ba+cap-offline".into())
        || object(p)?.len() != 10
        || jcs_encode(h, b)? != hb
        || jcs_encode(p, b)? != pb
    {
        return Err(Invalid);
    }
    limits(p, b)?;
    let header = JsonValue::Object(
        object(h)?
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    if k == "typ" {
                        JsonValue::String("ba+cap".into())
                    } else {
                        v.clone()
                    },
                )
            })
            .collect(),
    );
    let payload = JsonValue::Object(
        object(p)?
            .iter()
            .filter(|(k, _)| k != "ba_offline")
            .cloned()
            .collect(),
    );
    Ok((header, payload))
}
fn parsed_limits(compact: &[u8], b: &Bounds) -> Result<Limits> {
    if compact.len() as u64 > b.compact_bytes() {
        return Err(Invalid);
    }
    let (_, p, _) = compact::parse_compact(compact)?;
    let bytes = base64url_decode(p)?;
    if p.len() as u64 > b.encoded_segment_bytes() || bytes.len() as u64 > b.decoded_segment_bytes()
    {
        return Err(Invalid);
    }
    limits(&json_decode(&bytes, b)?, b)
}
/// Decode canonical offline grants without establishing trust.
pub fn decode_grant(compact: &[u8], b: &Bounds) -> Result<DecodedGrant> {
    Ok(DecodedGrant {
        grant: v2::decode_grant_profile(compact, b, true)?,
        limits: parsed_limits(compact, b)?,
    })
}
/// Verify the exact received signature and explicitly supplied context.
pub fn verify_grant(
    compact: &[u8],
    trusted: &TrustedIssuer,
    expected: &ExpectedGrant,
) -> Result<Facts> {
    Ok(Facts {
        grant: v2::verify_grant_profile(compact, trusted, expected, true)?,
        window_end: parsed_limits(compact, &expected.bounds)?.window_end,
    })
}
/// Verify a standard holder proof bound to an offline grant.
pub fn check_envelope(
    credentials: &Credentials,
    expected: &ExpectedRequest,
) -> Result<OfflineEnvelopeFacts> {
    let limits = parsed_limits(&credentials.grant, &expected.bounds)?;
    Ok(OfflineEnvelopeFacts {
        offline_path: vec![PathEntry {
            digest: Sha256::digest(&credentials.grant).into(),
            count: limits.count,
            value: limits.value,
        }],
        envelope: v2::check_http_envelope_profile(credentials, expected, true)?,
        window_end: parsed_limits(&credentials.grant, &expected.bounds)?.window_end,
    })
}
/// Return only an untrusted key routing hint.
pub fn untrusted_key_locator(compact: &[u8], b: &Bounds) -> Result<KeyLocator> {
    Ok(KeyLocator {
        key_id: decode_grant(compact, b)?.grant.key_id,
        trust: NotEvaluated,
    })
}
/// Produce canonical signing bytes without receiving a signing key.
pub fn grant_signing_input(g: &Grant, b: &Bounds) -> Result<ProducedSigningInput> {
    let input = v2::grant_signing_input(&g.grant, b)?;
    let h = json_decode(&base64url_decode(&input.protected_segment)?, b)?;
    let p = json_decode(&base64url_decode(&input.payload_segment)?, b)?;
    let h = JsonValue::Object(
        object(&h)?
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    if k == "typ" {
                        JsonValue::String("ba+cap-offline".into())
                    } else {
                        v.clone()
                    },
                )
            })
            .collect(),
    );
    let l = &g.limits;
    let o = JsonValue::Object(vec![
        ("cnt".into(), JsonValue::Int(l.count)),
        ("cur".into(), JsonValue::String(l.currency.clone())),
        ("fresh".into(), JsonValue::Int(l.freshness)),
        ("max".into(), JsonValue::Int(l.value)),
        ("win".into(), JsonValue::Int(l.window_end)),
    ]);
    let mut members = object(&p)?.clone();
    members.push(("ba_offline".into(), o));
    let p = JsonValue::Object(members);
    let hb = jcs_encode(&h, b)?;
    let pb = jcs_encode(&p, b)?;
    standard_claims(&h, &p, &hb, &pb, b)?;
    let protected_segment = base64url_encode(&hb);
    let payload_segment = base64url_encode(&pb);
    if protected_segment.len() as u64 > b.encoded_segment_bytes()
        || payload_segment.len() as u64 > b.encoded_segment_bytes()
    {
        return Err(Invalid);
    }
    let mut message = protected_segment.clone();
    message.push(b'.');
    message.extend_from_slice(&payload_segment);
    if hb.len() as u64 > b.decoded_segment_bytes()
        || pb.len() as u64 > b.decoded_segment_bytes()
        || message.len() as u64 + 87 > b.compact_bytes()
    {
        return Err(Invalid);
    }
    Ok(ProducedSigningInput {
        protected_segment,
        payload_segment,
        message,
    })
}
/// Assemble only canonical offline inputs and canonical Ed25519 signature bytes.
pub fn assemble_compact(
    input: &ProducedSigningInput,
    signature: &[u8; 64],
    b: &Bounds,
) -> Result<Vec<u8>> {
    if !ed25519::signature_gate(signature) {
        return Err(Invalid);
    }
    let mut message = input.protected_segment.clone();
    message.push(b'.');
    message.extend_from_slice(&input.payload_segment);
    if message != input.message {
        return Err(Invalid);
    }
    message.push(b'.');
    message.extend_from_slice(&base64url_encode(signature));
    decode_grant(&message, b)?;
    Ok(message)
}
