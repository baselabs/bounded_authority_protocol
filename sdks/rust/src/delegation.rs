//! Bounded holder delegation with explicitly trusted root keys and fresh withdrawals.
use crate::facts::{EnvelopeFacts, NotEvaluated};
use crate::types::{
    Credentials, ExpectedGrant, ExpectedRequest, GrantDecoded, GrantInput, ProducedSigningInput,
    TrustedIssuer,
};
use crate::types::{HistoricalPublicKey, ValidityUpperBound};
use crate::{
    base64url::{base64url_decode, base64url_encode},
    compact, ed25519,
    jcs::jcs_encode,
    json::json_decode,
    jwk,
};
use crate::{content_assertion as content, offline_grant, v2, Bounds, Invalid, JsonValue, Result};
use sha2::{Digest, Sha256};
/// FORMAT supplied as explicit profile context.
pub const FORMAT: &str = "io.bounded-authority/withdrawal-list";
/// Grant for this profile; no operational authority is granted.
pub struct Grant {
    /// Parent compact supplied as explicit profile context.
    pub parent_compact: Vec<u8>,
    /// Signer public key supplied as explicit profile context.
    pub signer_public_key: [u8; 32],
    /// Exact compact grant bytes.
    pub grant: GrantInput,
    /// Remaining delegation depth.
    pub depth: i64,
    /// Offline supplied as explicit profile context.
    pub offline: Option<offline_grant::Limits>,
}
/// DecodedGrant for this profile; no operational authority is granted.
pub struct DecodedGrant {
    /// Exact compact grant bytes.
    pub grant: GrantDecoded,
    /// Parent digest supplied as explicit profile context.
    pub parent_digest: [u8; 32],
    /// Signer public key supplied as explicit profile context.
    pub signer_public_key: [u8; 32],
    /// Remaining delegation depth.
    pub depth: i64,
    /// Limits supplied as explicit profile context.
    pub limits: Option<offline_grant::Limits>,
}
/// Chain for this profile; no operational authority is granted.
pub struct Chain {
    /// Grants supplied as explicit profile context.
    pub grants: Vec<Vec<u8>>,
    /// Withdrawal assertion supplied as explicit profile context.
    pub withdrawal_assertion: Vec<u8>,
    /// Withdrawal content supplied as explicit profile context.
    pub withdrawal_content: Vec<u8>,
}
/// Expected for this profile; no operational authority is granted.
pub struct Expected {
    /// Already-trusted historical root public keys supplied by the host.
    pub root_keys: Vec<HistoricalPublicKey>,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Max depth supplied as explicit profile context.
    pub max_depth: usize,
    /// Max withdrawal age supplied as explicit profile context.
    pub max_withdrawal_age: i64,
    /// Recorded host evaluation time in epoch seconds.
    pub evaluation_time: i64,
    /// Clock skew supplied as explicit profile context.
    pub clock_skew: u64,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}
/// ExpectedLeaf for this profile; no operational authority is granted.
pub struct ExpectedLeaf {
    /// Exact expected HTTP method.
    pub method: String,
    /// Normalized expected HTTP request URI.
    pub target_uri: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
    /// Maximum proof age in seconds.
    pub proof_max_age: u64,
    /// Host-supplied nonce expectation.
    pub nonce_mode: crate::types::NonceMode,
}
/// ChainFacts for this profile; no operational authority is granted.
pub struct ChainFacts {
    /// Contract-major or sibling-profile version.
    pub version: u8,
    /// Raw SHA-256 digest of the root grant.
    pub root_digest: [u8; 32],
    /// Raw SHA-256 digest of the leaf grant.
    pub leaf_digest: [u8; 32],
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Root key fingerprint supplied as explicit profile context.
    pub root_key_fingerprint: [u8; 32],
    /// Raw RFC 7638 holder-public-key thumbprint.
    pub holder_thumbprint: [u8; 32],
    /// Caller-supplied audience matched by verification.
    pub matched_audience: String,
    /// Remaining delegation depth.
    pub depth: usize,
    /// Withdrawal digest supplied as explicit profile context.
    pub withdrawal_digest: [u8; 32],
    /// Withdrawal issued at supplied as explicit profile context.
    pub withdrawal_issued_at: i64,
    /// Offline window end supplied as explicit profile context.
    pub offline_window_end: Option<i64>,
    /// Authorization remains unevaluated by this pure verifier.
    pub authorization: NotEvaluated,
    /// Offline ceilings in root-to-leaf order for host reservation.
    pub offline_path: Option<Vec<offline_grant::PathEntry>>,
}
impl core::fmt::Debug for ChainFacts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChainFacts(<redacted>)")
    }
}
/// EnvelopeFactsResult for this profile; no operational authority is granted.
pub struct EnvelopeFactsResult {
    /// Verified chain facts or the complete chain input.
    pub chain: ChainFacts,
    /// Verified holder-envelope facts.
    pub envelope: EnvelopeFacts,
}
fn object(v: &JsonValue) -> Result<&Vec<(String, JsonValue)>> {
    if let JsonValue::Object(o) = v {
        Ok(o)
    } else {
        Err(Invalid)
    }
}
fn field<'a>(v: &'a JsonValue, k: &str) -> Result<&'a JsonValue> {
    object(v)?
        .iter()
        .find(|(n, _)| n == k)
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
fn string<'a>(v: &'a JsonValue, k: &str) -> Result<&'a str> {
    if let JsonValue::String(s) = field(v, k)? {
        Ok(s)
    } else {
        Err(Invalid)
    }
}
fn hash(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn header(public: &[u8; 32], typ: &str) -> Result<JsonValue> {
    Ok(JsonValue::Object(vec![
        ("alg".into(), JsonValue::String("EdDSA".into())),
        (
            "jwk".into(),
            json_decode(&jwk::jwk_encode_public(public)?, &Bounds::maximum())?,
        ),
        ("typ".into(), JsonValue::String(typ.into())),
    ]))
}
// The closed decoder returns its six independently validated claim components.
#[allow(clippy::type_complexity)]
fn parsed_claims(
    h: &JsonValue,
    p: &JsonValue,
    hb: &[u8],
    pb: &[u8],
    b: &Bounds,
) -> Result<(
    JsonValue,
    JsonValue,
    [u8; 32],
    [u8; 32],
    i64,
    Option<offline_grant::Limits>,
)> {
    if object(h)?.len() != 3
        || string(h, "alg")? != "EdDSA"
        || string(h, "typ")? != "ba+cap-delegated"
        || jcs_encode(h, b)? != hb
        || jcs_encode(p, b)? != pb
    {
        return Err(Invalid);
    }
    let public = jwk::jwk_decode_public(&jcs_encode(field(h, "jwk")?, b)?)?;
    let kid =
        String::from_utf8(base64url_encode(&jwk::thumbprint_raw(&public)?)).map_err(|_| Invalid)?;
    let parent: [u8; 32] = base64url_decode(string(p, "ba_dlg")?.as_bytes())?
        .try_into()
        .map_err(|_| Invalid)?;
    let depth = int(p, "ba_depth")?;
    if parent == [0; 32] || !(0..=16).contains(&depth) {
        return Err(Invalid);
    }
    let off = object(p)?.iter().any(|(k, _)| k == "ba_offline");
    if object(p)?.len() != if off { 12 } else { 11 } {
        return Err(Invalid);
    }
    let standard = JsonValue::Object(
        object(p)?
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "ba_dlg" | "ba_depth" | "ba_offline"))
            .cloned()
            .collect(),
    );
    let sh = JsonValue::Object(vec![
        ("alg".into(), JsonValue::String("EdDSA".into())),
        ("kid".into(), JsonValue::String(kid.clone())),
        ("typ".into(), JsonValue::String("ba+cap".into())),
    ]);
    let limits = if off {
        let oh = JsonValue::Object(vec![
            ("alg".into(), JsonValue::String("EdDSA".into())),
            ("kid".into(), JsonValue::String(kid)),
            ("typ".into(), JsonValue::String("ba+cap-offline".into())),
        ]);
        let mut members = object(&standard)?.clone();
        members.push(("ba_offline".into(), field(p, "ba_offline")?.clone()));
        let op = JsonValue::Object(members);
        offline_grant::standard_claims(&oh, &op, &jcs_encode(&oh, b)?, &jcs_encode(&op, b)?, b)?;
        Some(offline_grant::limits(&op, b)?)
    } else {
        None
    };
    Ok((sh, standard, parent, public, depth, limits))
}
pub(crate) fn standard_claims(
    h: &JsonValue,
    p: &JsonValue,
    hb: &[u8],
    pb: &[u8],
    b: &Bounds,
) -> Result<(JsonValue, JsonValue)> {
    let (h, p, _, _, _, _) = parsed_claims(h, p, hb, pb, b)?;
    Ok((h, p))
}
/// Decode grant supplied as explicit profile context.
pub fn decode_grant(wire: &[u8], b: &Bounds) -> Result<DecodedGrant> {
    if wire.len() as u64 > b.compact_bytes() {
        return Err(Invalid);
    }
    let (h, p, _) = compact::parse_compact(wire)?;
    let hb = base64url_decode(h)?;
    let pb = base64url_decode(p)?;
    let hv = json_decode(&hb, b)?;
    let pv = json_decode(&pb, b)?;
    let (_, _, parent, public, depth, limits) = parsed_claims(&hv, &pv, &hb, &pb, b)?;
    Ok(DecodedGrant {
        grant: v2::decode_grant_mode(wire, b, 2)?,
        parent_digest: parent,
        signer_public_key: public,
        depth,
        limits,
    })
}
/// Grant signing input supplied as explicit profile context.
pub fn grant_signing_input(g: &Grant, b: &Bounds) -> Result<ProducedSigningInput> {
    crate::v1::scan_compact(&g.parent_compact, b)?;
    if !(0..=16).contains(&g.depth) {
        return Err(Invalid);
    }
    let mut ordinary = g.grant.clone();
    ordinary.key_id = String::from_utf8(base64url_encode(&jwk::thumbprint_raw(
        &g.signer_public_key,
    )?))
    .map_err(|_| Invalid)?;
    let source = if let Some(l) = &g.offline {
        offline_grant::grant_signing_input(
            &offline_grant::Grant {
                grant: ordinary,
                limits: l.clone(),
            },
            b,
        )?
    } else {
        v2::grant_signing_input(&ordinary, b)?
    };
    let payload = json_decode(&base64url_decode(&source.payload_segment)?, b)?;
    let mut members = object(&payload)?.clone();
    members.push((
        "ba_dlg".into(),
        JsonValue::String(
            String::from_utf8(base64url_encode(&hash(&g.parent_compact))).map_err(|_| Invalid)?,
        ),
    ));
    members.push(("ba_depth".into(), JsonValue::Int(g.depth)));
    let h = header(&g.signer_public_key, "ba+cap-delegated")?;
    let p = JsonValue::Object(members);
    let hb = jcs_encode(&h, b)?;
    let pb = jcs_encode(&p, b)?;
    standard_claims(&h, &p, &hb, &pb, b)?;
    json_decode(&hb, b)?;
    json_decode(&pb, b)?;
    let hs = base64url_encode(&hb);
    let ps = base64url_encode(&pb);
    if hb.len() as u64 > b.decoded_segment_bytes()
        || pb.len() as u64 > b.decoded_segment_bytes()
        || hs.len() as u64 > b.encoded_segment_bytes()
        || ps.len() as u64 > b.encoded_segment_bytes()
        || hs.len() + ps.len() + 88 > b.compact_bytes() as usize
    {
        return Err(Invalid);
    }
    let mut message = hs.clone();
    message.push(b'.');
    message.extend_from_slice(&ps);
    Ok(ProducedSigningInput {
        protected_segment: hs,
        payload_segment: ps,
        message,
    })
}
/// Assemble compact supplied as explicit profile context.
pub fn assemble_compact(i: &ProducedSigningInput, sig: &[u8; 64], b: &Bounds) -> Result<Vec<u8>> {
    if !ed25519::signature_gate(sig) {
        return Err(Invalid);
    }
    let mut wire = i.protected_segment.clone();
    wire.push(b'.');
    wire.extend_from_slice(&i.payload_segment);
    if wire != i.message {
        return Err(Invalid);
    }
    wire.push(b'.');
    wire.extend_from_slice(&base64url_encode(sig));
    decode_grant(&wire, b)?;
    Ok(wire)
}
/// Withdrawal content supplied as explicit profile context.
pub fn withdrawal_content(root: &[u8; 32], withdrawn: &[[u8; 32]], b: &Bounds) -> Result<Vec<u8>> {
    if b.content_bytes() < 32
        || withdrawn.len() as u64 > b.content_bytes() / 32 - 1
        || withdrawn.windows(2).any(|p| p[0] >= p[1])
    {
        return Err(Invalid);
    }
    let mut raw = root.to_vec();
    for d in withdrawn {
        raw.extend_from_slice(d)
    }
    Ok(raw)
}
fn root_grant(wire: &[u8], b: &Bounds) -> Result<(GrantDecoded, Option<offline_grant::Limits>)> {
    match v2::decode_grant(wire, b) {
        Ok(g) => Ok((g, None)),
        Err(_) => {
            let o = offline_grant::decode_grant(wire, b)?;
            Ok((o.grant, Some(o.limits)))
        }
    }
}
fn signature(wire: &[u8], public: &[u8; 32]) -> Result<()> {
    let (h, p, s) = compact::parse_compact(wire)?;
    let sig: [u8; 64] = base64url_decode(s)?.try_into().map_err(|_| Invalid)?;
    let mut message = h.to_vec();
    message.push(b'.');
    message.extend_from_slice(p);
    ed25519::verify(public, &message, &sig)
}
fn key<'a>(keys: &'a [HistoricalPublicKey], kid: &str) -> Result<&'a HistoricalPublicKey> {
    keys.iter().find(|k| k.key_id == kid).ok_or(Invalid)
}
fn operations(wire: &[u8], b: &Bounds) -> Result<Vec<(String, Vec<JsonValue>)>> {
    let (_, p, _) = compact::parse_compact(wire)?;
    let payload = json_decode(&base64url_decode(p)?, b)?;
    let ops = if let JsonValue::Array(ops) = field(&payload, "operations")? {
        ops
    } else {
        return Err(Invalid);
    };
    ops.iter()
        .map(|op| {
            let name = string(op, "name")?.into();
            let sels = if let JsonValue::Array(s) = field(op, "selectors")? {
                s
            } else {
                return Err(Invalid);
            };
            Ok((name, sels.clone()))
        })
        .collect()
}
/// Check chain supplied as explicit profile context.
pub fn check_chain(chain: &Chain, e: &Expected) -> Result<ChainFacts> {
    let b = &e.bounds;
    crate::budget_assertion::validate_expected(&crate::budget_assertion::Expected {
        root_keys: e.root_keys.clone(),
        issuer: e.issuer.clone(),
        audience: e.audience.clone(),
        min_seq: 1,
        now: e.evaluation_time,
        bounds: *b,
    })?;
    if !(1..=16).contains(&e.max_depth)
        || e.max_withdrawal_age < 1
        || e.max_withdrawal_age as u64 > b.integer_magnitude()
        || e.clock_skew > b.clock_skew()
        || chain.grants.len() < 2
        || chain.grants.len() - 1 > e.max_depth
        || chain
            .grants
            .iter()
            .any(|g| g.len() as u64 > b.compact_bytes())
    {
        return Err(Invalid);
    }
    let root = &chain.grants[0];
    let (mut parent, mut limits) = root_grant(root, b)?;
    let mut path = Vec::new();
    if let Some(l) = &limits {
        path.push(offline_grant::PathEntry {
            digest: hash(root),
            count: l.count,
            value: l.value,
        });
    }
    let rootkey = key(&e.root_keys, &parent.key_id)?;
    if parent.issued_at < rootkey.valid_from
        || matches!(rootkey.valid_before,ValidityUpperBound::Bounded(end) if parent.issued_at>=end)
    {
        return Err(Invalid);
    }
    let expected_grant = ExpectedGrant {
        issuer: e.issuer.clone(),
        audience: parent.audiences[0].clone(),
        evaluation_time: e.evaluation_time,
        skew: e.clock_skew,
        bounds: *b,
    };
    v2::verify_grant_mode(
        root,
        &TrustedIssuer {
            key_id: rootkey.key_id.clone(),
            public_key: rootkey.public_key,
        },
        &expected_grant,
        u8::from(limits.is_some()),
    )?;
    let mut fresh = limits.as_ref().map_or(e.max_withdrawal_age, |l| {
        e.max_withdrawal_age.min(l.freshness)
    });
    let mut depth = e.max_depth as i64;
    let mut parent_wire = root;
    for wire in &chain.grants[1..] {
        let child = decode_grant(wire, b)?;
        let g = &child.grant;
        if child.parent_digest != hash(parent_wire)
            || jwk::thumbprint_raw(&child.signer_public_key)? != parent.holder_thumbprint
            || e.root_keys
                .iter()
                .any(|k| k.public_key == child.signer_public_key)
        {
            return Err(Invalid);
        }
        signature(wire, &child.signer_public_key)?;
        if g.not_before < parent.not_before
            || g.expires_at > parent.expires_at
            || child.depth > depth - 1
            || g.audiences.iter().any(|a| !parent.audiences.contains(a))
        {
            return Err(Invalid);
        }
        let po = operations(parent_wire, b)?;
        let co = operations(wire, b)?;
        for (name, sels) in co {
            let required = &po.iter().find(|(n, _)| *n == name).ok_or(Invalid)?.1;
            if required.iter().any(|r| {
                !sels
                    .iter()
                    .any(|s| crate::selector::semantic_identity(r, s))
            }) {
                return Err(Invalid);
            }
        }
        if let Some(c) = &child.limits {
            let p = limits.as_ref().ok_or(Invalid)?;
            if c.count > p.count
                || c.value > p.value
                || c.window_end > p.window_end
                || c.freshness > p.freshness
                || c.currency != p.currency
            {
                return Err(Invalid);
            }
            fresh = fresh.min(c.freshness)
        }
        if let Some(l) = &child.limits {
            path.push(offline_grant::PathEntry {
                digest: hash(wire),
                count: l.count,
                value: l.value,
            });
        }
        parent_wire = wire;
        parent = child.grant;
        limits = child.limits;
        depth = child.depth;
    }
    let skew = e.clock_skew as i64;
    if parent.issuer != e.issuer
        || !parent.audiences.contains(&e.audience)
        || parent.issued_at > e.evaluation_time + skew
        || parent.not_before > e.evaluation_time + skew
        || parent.expires_at <= e.evaluation_time - skew
    {
        return Err(Invalid);
    }
    let raw = &chain.withdrawal_content;
    if raw.len() < 32 || !raw.len().is_multiple_of(32) || raw.len() as u64 > b.content_bytes() {
        return Err(Invalid);
    }
    let withdrawn = raw[32..]
        .chunks_exact(32)
        .map(|x| x.try_into().map_err(|_| Invalid))
        .collect::<Result<Vec<[u8; 32]>>>()?;
    if withdrawal_content(&hash(root), &withdrawn, b)? != *raw {
        return Err(Invalid);
    }
    let a = content::decode_content_assertion(&chain.withdrawal_assertion, b)?;
    let attestor = key(&e.root_keys, &a.attestor_key_id)?;
    let cd = content::content_digest(raw, b)?;
    content::verify_content_assertion(
        &chain.withdrawal_assertion,
        &content::ExpectedContentAssertion {
            attestor: attestor.clone(),
            issuer: e.issuer.clone(),
            audience: e.audience.clone(),
            subject: String::from_utf8(base64url_encode(&hash(root))).map_err(|_| Invalid)?,
            profile: FORMAT.into(),
            profile_digest: hash(FORMAT.as_bytes()),
            content_digest: cd,
            now: e.evaluation_time,
            bounds: *b,
        },
    )?;
    if e.evaluation_time - a.issued_at > fresh
        || chain.grants.iter().any(|g| withdrawn.contains(&hash(g)))
    {
        return Err(Invalid);
    }
    Ok(ChainFacts {
        version: 2,
        root_digest: hash(root),
        leaf_digest: hash(parent_wire),
        issuer: e.issuer.clone(),
        root_key_fingerprint: jwk::thumbprint_raw(&rootkey.public_key)?,
        holder_thumbprint: parent.holder_thumbprint,
        matched_audience: e.audience.clone(),
        depth: chain.grants.len() - 1,
        withdrawal_digest: cd,
        withdrawal_issued_at: a.issued_at,
        offline_window_end: limits.as_ref().map(|l| l.window_end),
        authorization: NotEvaluated,
        offline_path: limits.map(|_| path),
    })
}
/// Check envelope for this profile; no operational authority is granted.
pub fn check_envelope(
    chain: &Chain,
    proof: &[u8],
    e: &Expected,
    leaf: &ExpectedLeaf,
) -> Result<EnvelopeFactsResult> {
    let facts = check_chain(chain, e)?;
    let wire = chain.grants.last().ok_or(Invalid)?;
    let g = decode_grant(wire, &e.bounds)?;
    let expected = ExpectedRequest {
        trusted_issuer: TrustedIssuer {
            key_id: g.grant.key_id,
            public_key: g.signer_public_key,
        },
        issuer: e.issuer.clone(),
        audience: e.audience.clone(),
        evaluation_time: e.evaluation_time,
        skew: e.clock_skew,
        bounds: e.bounds,
        method: leaf.method.clone(),
        target_uri: leaf.target_uri.clone(),
        invocation_id: leaf.invocation_id.clone(),
        operation: leaf.operation.clone(),
        cast_arguments: leaf.cast_arguments.clone(),
        proof_max_age: leaf.proof_max_age,
        nonce_mode: leaf.nonce_mode.clone(),
    };
    let envelope = v2::check_http_envelope_mode(
        &Credentials {
            grant: wire.clone(),
            proof: proof.to_vec(),
        },
        &expected,
        2,
    )?;
    Ok(EnvelopeFactsResult {
        chain: facts,
        envelope,
    })
}
