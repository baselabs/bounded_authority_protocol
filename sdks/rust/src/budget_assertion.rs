//! Root-signed cumulative budget assertions. Hosts retain durable floors and operational policy.
use crate::base64url::{base64url_decode, base64url_encode};
pub use crate::budget_window::Exceeded;
use crate::compact::signing_input_bytes;
use crate::content_assertion::{
    build_produced, decode_segment, split_compact, take_digest, take_identifier, take_integer,
    validate_sibling_header,
};
use crate::facts::{NotEvaluated, SignatureAndWindow};
use crate::jcs::jcs_encode;
use crate::json::{json_decode, JsonValue};
use crate::jwk::public_key_thumbprint_raw;
use crate::role_attestation::{validate_identifier, validate_kid};
use crate::signed_response::digest_eq;
use crate::types::{GrantDecoded, HistoricalPublicKey, ProducedSigningInput, ValidityUpperBound};
use crate::{ed25519, offline_grant, v2};
use crate::{Bounds, Invalid, Result};
use sha2::{Digest, Sha256};

/// Complete producer data. No signing key enters this value.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    /// Identifier of the already-trusted or signing public key.
    pub key_id: String,
    /// Signed assertion or proof identifier.
    pub jti: String,
    /// Signed issuer identifier.
    pub iss: String,
    /// Signed audience identifier.
    pub aud: String,
    /// Raw SHA-256 digest binding the exact grant bytes.
    pub grant_digest: [u8; 32],
    /// Currency identifier for this budget.
    pub currency: String,
    /// Issuer-signed total budget ceiling.
    pub cap: i64,
    /// Cumulative amount already consumed.
    pub spent: i64,
    /// Monotonic assertion sequence.
    pub seq: i64,
    /// Inclusive start of the bounded time window.
    pub window_start: i64,
    /// Exclusive end of the bounded time window.
    pub window_end: i64,
    /// Signed issuance time in epoch seconds.
    pub iat: i64,
}
impl core::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Assertion(<redacted>)")
    }
}
/// Decoding does not evaluate a signature or window.
#[derive(Clone, PartialEq, Eq)]
pub struct Decoded {
    /// Parsed assertion claims.
    pub assertion: Assertion,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}
impl core::fmt::Debug for Decoded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Decoded(<redacted>)")
    }
}
/// Explicit trusted roots, exact context, durable floor and time.
#[derive(Clone)]
pub struct Expected {
    /// Already-trusted historical root public keys supplied by the host.
    pub root_keys: Vec<HistoricalPublicKey>,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Host-owned minimum accepted sequence.
    pub min_seq: i64,
    /// Explicit host-supplied evaluation time in epoch seconds.
    pub now: i64,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}
/// Verified metadata contains no ceiling, spent total or currency.
#[derive(Clone, PartialEq, Eq)]
pub struct Facts {
    /// Contract-major or sibling-profile version.
    pub version: u8,
    /// Identifier of the already-trusted or signing public key.
    pub key_id: String,
    /// Raw SHA-256 fingerprint of the public key.
    pub key_fingerprint: [u8; 32],
    /// Signed assertion or proof identifier.
    pub jti: String,
    /// Signed issuer identifier.
    pub iss: String,
    /// Signed audience identifier.
    pub aud: String,
    /// Raw SHA-256 digest binding the exact grant bytes.
    pub grant_digest: [u8; 32],
    /// Monotonic assertion sequence.
    pub seq: i64,
    /// Inclusive start of the bounded time window.
    pub window_start: i64,
    /// Exclusive end of the bounded time window.
    pub window_end: i64,
    /// Signed issuance time in epoch seconds.
    pub iat: i64,
    /// Raw 32-byte SHA-256 digest.
    pub digest: [u8; 32],
    /// Fixed marker describing which checks have been evaluated.
    pub verification: SignatureAndWindow,
    /// Trust remains unevaluated by this pure verifier.
    pub trust: NotEvaluated,
}
impl core::fmt::Debug for Facts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Facts(<redacted>)")
    }
}
struct Parsed<'a> {
    assertion: Assertion,
    header: &'a [u8],
    payload: &'a [u8],
    signature: [u8; 64],
}
fn magnitude(n: i64, b: &Bounds) -> bool {
    n >= 0 && n as u64 <= b.integer_magnitude()
}
fn validate(a: &Assertion, b: &Bounds) -> Result<()> {
    validate_kid(&a.key_id, b)?;
    for v in [&a.jti, &a.iss, &a.aud] {
        validate_identifier(v, b)?
    }
    if a.grant_digest == [0; 32]
        || a.currency.len() != 3
        || !a.currency.bytes().all(|c| c.is_ascii_uppercase())
        || [a.cap, a.spent, a.seq, a.window_start, a.window_end, a.iat]
            .iter()
            .any(|n| !magnitude(*n, b))
        || a.spent > a.cap
        || a.seq < 1
        || a.window_start >= a.window_end
        || a.iat >= a.window_end
    {
        return Err(Invalid);
    }
    Ok(())
}
fn parse<'a>(wire: &'a [u8], b: &Bounds) -> Result<Parsed<'a>> {
    if wire.len() as u64 > b.compact_bytes().min(b.anchor_bytes()) {
        return Err(Invalid);
    }
    let (h, p, s) = split_compact(wire, b)?;
    let hb = decode_segment(h, b)?;
    let pb = decode_segment(p, b)?;
    let header = json_decode(&hb, b)?;
    let key_id = validate_sibling_header(&header, &hb, b, "ba+budget-assertion")?;
    let payload = json_decode(&pb, b)?;
    let members = match &payload {
        JsonValue::Object(m) if m.len() == 12 => m,
        _ => return Err(Invalid),
    };
    if members.iter().any(|(k, _)| {
        !matches!(
            k.as_str(),
            "v" | "iss"
                | "jti"
                | "aud"
                | "iat"
                | "seq"
                | "window_start"
                | "window_end"
                | "digest"
                | "cur"
                | "cap"
                | "spent"
        )
    }) || jcs_encode(&payload, b)? != pb
    {
        return Err(Invalid);
    }
    let get = |name: &str| members.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    if get("v") != Some(&JsonValue::Int(2)) {
        return Err(Invalid);
    }
    let a = Assertion {
        key_id,
        jti: take_identifier(get("jti"), b)?,
        iss: take_identifier(get("iss"), b)?,
        aud: take_identifier(get("aud"), b)?,
        grant_digest: take_digest(get("digest"))?,
        currency: take_identifier(get("cur"), b)?,
        cap: take_integer(get("cap"), b)?,
        spent: take_integer(get("spent"), b)?,
        seq: take_integer(get("seq"), b)?,
        window_start: take_integer(get("window_start"), b)?,
        window_end: take_integer(get("window_end"), b)?,
        iat: take_integer(get("iat"), b)?,
    };
    validate(&a, b)?;
    let sig = decode_segment(s, b)?;
    let signature = sig.try_into().map_err(|_| Invalid)?;
    Ok(Parsed {
        assertion: a,
        header: h,
        payload: p,
        signature,
    })
}
/// Decode canonical assertion bytes without evaluating trust.
pub fn decode(wire: &[u8], b: &Bounds) -> Result<Decoded> {
    Ok(Decoded {
        assertion: parse(wire, b)?.assertion,
        verification: NotEvaluated,
    })
}
pub(crate) fn validate_expected(e: &Expected) -> Result<()> {
    let b = &e.bounds;
    validate_identifier(&e.issuer, b)?;
    validate_identifier(&e.audience, b)?;
    if !magnitude(e.min_seq, b) || e.root_keys.is_empty() || e.root_keys.len() > 16 {
        return Err(Invalid);
    }
    for (i, k) in e.root_keys.iter().enumerate() {
        validate_kid(&k.key_id, b)?;
        if !ed25519::acceptable_public_key(&k.public_key)
            || k.valid_from.unsigned_abs() > b.integer_magnitude()
            || e.root_keys[..i].iter().any(|p| p.key_id == k.key_id)
        {
            return Err(Invalid);
        };
        if let ValidityUpperBound::Bounded(end) = k.valid_before {
            if end <= k.valid_from || end.unsigned_abs() > b.integer_magnitude() {
                return Err(Invalid);
            }
        }
    }
    Ok(())
}
fn root_key<'a>(keys: &'a [HistoricalPublicKey], id: &str) -> Result<&'a HistoricalPublicKey> {
    keys.iter().find(|k| k.key_id == id).ok_or(Invalid)
}
fn root_grant(wire: &[u8], b: &Bounds) -> Result<GrantDecoded> {
    match v2::decode_grant(wire, b) {
        Ok(g) => Ok(g),
        Err(_) => Ok(offline_grant::decode_grant(wire, b)?.grant),
    }
}
fn signature(wire: &[u8], public: &[u8; 32], b: &Bounds) -> Result<()> {
    let (h, p, s) = split_compact(wire, b)?;
    let sig: [u8; 64] = base64url_decode(s)?.try_into().map_err(|_| Invalid)?;
    ed25519::verify(public, &signing_input_bytes(h, p), &sig)
}
/// Verify an assertion against a pinned root grant and exact caller context.
pub fn verify(wire: &[u8], grant_wire: &[u8], e: &Expected) -> Result<Facts> {
    validate_expected(e)?;
    let b = &e.bounds;
    parse(wire, b)?;
    let grant = root_grant(grant_wire, b)?;
    signature(
        grant_wire,
        &root_key(&e.root_keys, &grant.key_id)?.public_key,
        b,
    )?;
    verify_bound(wire, grant_wire, &grant, e)
}
/// Produce canonical signing bytes from public assertion data.
pub fn signing_input(a: &Assertion, b: &Bounds) -> Result<ProducedSigningInput> {
    validate(a, b)?;
    let strv = |s: &str| JsonValue::String(s.into());
    let header = JsonValue::Object(vec![
        ("alg".into(), strv("EdDSA")),
        ("kid".into(), strv(&a.key_id)),
        ("typ".into(), strv("ba+budget-assertion")),
    ]);
    let payload = JsonValue::Object(vec![
        ("v".into(), JsonValue::Int(2)),
        ("iss".into(), strv(&a.iss)),
        ("jti".into(), strv(&a.jti)),
        ("aud".into(), strv(&a.aud)),
        ("iat".into(), JsonValue::Int(a.iat)),
        ("seq".into(), JsonValue::Int(a.seq)),
        ("window_start".into(), JsonValue::Int(a.window_start)),
        ("window_end".into(), JsonValue::Int(a.window_end)),
        (
            "digest".into(),
            strv(core::str::from_utf8(&base64url_encode(&a.grant_digest)).map_err(|_| Invalid)?),
        ),
        ("cur".into(), strv(&a.currency)),
        ("cap".into(), JsonValue::Int(a.cap)),
        ("spent".into(), JsonValue::Int(a.spent)),
    ]);
    build_produced(&header, &payload, b)
}
/// Assemble only canonical assertion and signature bytes.
pub fn assemble_compact(
    input: &ProducedSigningInput,
    sig: &[u8; 64],
    b: &Bounds,
) -> Result<Vec<u8>> {
    if !ed25519::signature_gate(sig) {
        return Err(Invalid);
    }
    let mut msg = signing_input_bytes(&input.protected_segment, &input.payload_segment);
    if msg != input.message {
        return Err(Invalid);
    };
    msg.push(b'.');
    msg.extend_from_slice(&base64url_encode(sig));
    parse(&msg, b)?;
    Ok(msg)
}
/// Compute headroom only from matching verified bytes; never an authority decision.
pub fn headroom(wire: &[u8], f: &Facts, amount: i64) -> core::result::Result<i64, Exceeded> {
    let b = Bounds::maximum();
    if wire.len() as u64 > b.compact_bytes().min(b.anchor_bytes())
        || f.version != 2
        || f.digest == [0; 32]
        || f.grant_digest == [0; 32]
        || f.key_fingerprint == [0; 32]
        || validate_kid(&f.key_id, &b).is_err()
        || [&f.jti, &f.iss, &f.aud]
            .iter()
            .any(|v| validate_identifier(v, &b).is_err())
        || [f.seq, f.window_start, f.window_end, f.iat]
            .iter()
            .any(|n| !magnitude(*n, &b))
        || f.seq < 1
        || f.window_start >= f.window_end
        || f.iat >= f.window_end
        || amount < 0
        || !digest_eq(&f.digest, &Sha256::digest(wire).into())
    {
        return Err(Exceeded);
    }
    let a = parse(wire, &b).map_err(|_| Exceeded)?.assertion;
    let available = a.cap.checked_sub(a.spent).ok_or(Exceeded)?;
    available
        .checked_sub(amount)
        .filter(|n| *n >= 0)
        .ok_or(Exceeded)
}

fn verify_bound(
    wire: &[u8],
    grant_wire: &[u8],
    grant: &GrantDecoded,
    e: &Expected,
) -> Result<Facts> {
    let b = &e.bounds;
    let parsed = parse(wire, b)?;
    let a = &parsed.assertion;
    let key = root_key(&e.root_keys, &a.key_id)?;
    if a.iat < key.valid_from
        || matches!(key.valid_before,ValidityUpperBound::Bounded(end) if a.iat>=end)
        || !digest_eq(&a.grant_digest, &Sha256::digest(grant_wire).into())
        || a.iss != e.issuer
        || a.iss != grant.issuer
        || a.aud != e.audience
        || !grant.audiences.contains(&a.aud)
        || a.window_end > grant.expires_at
        || a.window_start > e.now
        || e.now >= a.window_end
        || a.seq < e.min_seq
    {
        return Err(Invalid);
    }
    ed25519::verify(
        &key.public_key,
        &signing_input_bytes(parsed.header, parsed.payload),
        &parsed.signature,
    )?;
    Ok(Facts {
        version: 2,
        key_id: a.key_id.clone(),
        key_fingerprint: public_key_thumbprint_raw(&key.public_key)?,
        jti: a.jti.clone(),
        iss: a.iss.clone(),
        aud: a.aud.clone(),
        grant_digest: a.grant_digest,
        seq: a.seq,
        window_start: a.window_start,
        window_end: a.window_end,
        iat: a.iat,
        digest: Sha256::digest(wire).into(),
        verification: SignatureAndWindow,
        trust: NotEvaluated,
    })
}

/// Link for this profile; no operational authority is granted.
pub struct Link {
    /// Parent assertion supplied as explicit profile context.
    pub parent_assertion: Vec<u8>,
    /// Parent grant supplied as explicit profile context.
    pub parent_grant: Vec<u8>,
    /// Child assertion supplied as explicit profile context.
    pub child_assertion: Vec<u8>,
    /// Child grant supplied as explicit profile context.
    pub child_grant: Vec<u8>,
}
/// ExpectedLink for this profile; no operational authority is granted.
pub struct ExpectedLink {
    /// Already-trusted historical root public keys supplied by the host.
    pub root_keys: Vec<HistoricalPublicKey>,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Parent min seq supplied as explicit profile context.
    pub parent_min_seq: i64,
    /// Child min seq supplied as explicit profile context.
    pub child_min_seq: i64,
    /// Explicit host-supplied evaluation time in epoch seconds.
    pub now: i64,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}
/// LinkFacts for this profile; no operational authority is granted.
pub struct LinkFacts {
    /// Parent supplied as explicit profile context.
    pub parent: Facts,
    /// Child supplied as explicit profile context.
    pub child: Facts,
}
/// Verify link supplied as explicit profile context.
pub fn verify_link(link: &Link, e: &ExpectedLink) -> Result<LinkFacts> {
    let pe = Expected {
        root_keys: e.root_keys.clone(),
        issuer: e.issuer.clone(),
        audience: e.audience.clone(),
        min_seq: e.parent_min_seq,
        now: e.now,
        bounds: e.bounds,
    };
    let ce = Expected {
        min_seq: e.child_min_seq,
        ..pe.clone()
    };
    validate_expected(&pe)?;
    validate_expected(&ce)?;
    if e.child_min_seq < e.parent_min_seq {
        return Err(Invalid);
    }
    let parent = match root_grant(&link.parent_grant, &e.bounds) {
        Ok(g) => g,
        Err(_) => crate::delegation::decode_grant(&link.parent_grant, &e.bounds)?.grant,
    };
    let child = crate::delegation::decode_grant(&link.child_grant, &e.bounds)?;
    if !digest_eq(
        &child.parent_digest,
        &Sha256::digest(&link.parent_grant).into(),
    ) {
        return Err(Invalid);
    }
    let pf = verify_bound(&link.parent_assertion, &link.parent_grant, &parent, &pe)?;
    let cf = verify_bound(&link.child_assertion, &link.child_grant, &child.grant, &ce)?;
    let pa = parse(&link.parent_assertion, &e.bounds)?.assertion;
    let ca = parse(&link.child_assertion, &e.bounds)?.assertion;
    if ca.window_start < pa.window_start
        || ca.window_end > pa.window_end
        || ca.cap > pa.cap
        || ca.cap - ca.spent > pa.cap - pa.spent
        || ca.currency != pa.currency
    {
        return Err(Invalid);
    }
    Ok(LinkFacts {
        parent: pf,
        child: cf,
    })
}
