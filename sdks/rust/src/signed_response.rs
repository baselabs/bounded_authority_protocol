//! Standalone `bap-signed-response/http/1` producer, decoder, verifier, and digests,
//! implemented independently from `spec/bap-signed-response-http-v1.md`. Verification
//! consults no clock and returns facts, never authority.

use crate::base64url::base64url_encode;
use crate::bounds::Bounds;
use crate::compact::signing_input_bytes;
use crate::content_assertion::{
    b64_string, build_produced, decode_segment, projected_compact_len, split_compact, take_digest,
    take_identifier, take_integer, validate_compact_size, validate_magnitude,
    validate_sibling_header,
};
use crate::ed25519;
use crate::error::{Invalid, Result};
use crate::facts::NotEvaluated;
use crate::json::{json_decode, JsonValue};
use crate::jwk::public_key_thumbprint_raw;
use crate::role_attestation::{validate_identifier, validate_kid};
use crate::types::{
    HistoricalPublicKey, ProducedSigningInput, SigningInput, SigningKind, ValidityUpperBound,
};
use sha2::{Digest, Sha256};

const TYP_SIGNED_RESPONSE: &str = "ba+signed-response";
const SIGNATURE_SEGMENT_BYTES: usize = 86;
const PROVENANCE_TOKENS: usize = 8;
const TOKEN_BYTES: usize = 256;
const BODY_PREFIX: &[u8] = b"BAP1-RESPONSE-BODY\0";

/// The signature-and-binding marker of verified signed-response facts. It names what a
/// verification proved (the signature and the bindings) and is never an authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureAndBinding;

/// Producer input. `content` is the HTTP message content with no content coding applied;
/// the signing input computes the body digest itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResponseInput {
    /// Responder key id supplied as explicit profile context.
    pub responder_key_id: String,
    /// Signed issuer identifier.
    pub iss: String,
    /// Signed audience identifier.
    pub aud: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Status supplied as explicit profile context.
    pub status: i64,
    /// Request digest supplied as explicit profile context.
    pub request_digest: [u8; 32],
    /// Content supplied as explicit profile context.
    pub content: Vec<u8>,
    /// Context digest supplied as explicit profile context.
    pub context_digest: [u8; 32],
    /// Provenance supplied as explicit profile context.
    pub provenance: Vec<String>,
}

/// The complete caller-supplied verification context. There is no `now`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedSignedResponse {
    /// Responder supplied as explicit profile context.
    pub responder: HistoricalPublicKey,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Request digest supplied as explicit profile context.
    pub request_digest: [u8; 32],
    /// Status supplied as explicit profile context.
    pub status: i64,
    /// Content supplied as explicit profile context.
    pub content: Vec<u8>,
    /// Context digest supplied as explicit profile context.
    pub context_digest: [u8; 32],
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}

/// Structural decode only; no signature, binding, or trust is evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSignedResponse {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Responder key id supplied as explicit profile context.
    pub responder_key_id: String,
    /// Signed issuer identifier.
    pub iss: String,
    /// Signed audience identifier.
    pub aud: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Status supplied as explicit profile context.
    pub status: i64,
    /// Request digest supplied as explicit profile context.
    pub request_digest: [u8; 32],
    /// Body digest supplied as explicit profile context.
    pub body_digest: [u8; 32],
    /// Context digest supplied as explicit profile context.
    pub context_digest: [u8; 32],
    /// Provenance supplied as explicit profile context.
    pub provenance: Vec<String>,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}

/// Redacted, non-authorizing facts: no key, signature, content, or decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedResponseFacts {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Responder key id supplied as explicit profile context.
    pub responder_key_id: String,
    /// Responder key fingerprint supplied as explicit profile context.
    pub responder_key_fingerprint: [u8; 32],
    /// Signed issuer identifier.
    pub iss: String,
    /// Signed audience identifier.
    pub aud: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Status supplied as explicit profile context.
    pub status: i64,
    /// Request digest supplied as explicit profile context.
    pub request_digest: [u8; 32],
    /// Body digest supplied as explicit profile context.
    pub body_digest: [u8; 32],
    /// Context digest supplied as explicit profile context.
    pub context_digest: [u8; 32],
    /// Provenance supplied as explicit profile context.
    pub provenance: Vec<String>,
    /// Raw 32-byte SHA-256 digest.
    pub digest: [u8; 32],
    /// Fixed marker describing which checks have been evaluated.
    pub verification: SignatureAndBinding,
    /// Trust remains unevaluated by this pure verifier.
    pub trust: NotEvaluated,
}

struct ResponseClaims {
    iss: String,
    aud: String,
    issued_at: i64,
    status: i64,
    request_digest: [u8; 32],
    body_digest: [u8; 32],
    context_digest: [u8; 32],
    provenance: Vec<String>,
}

struct DecodedResponse<'a> {
    protected_segment: &'a [u8],
    payload_segment: &'a [u8],
    signature: [u8; 64],
    key_id: String,
    claims: ResponseClaims,
}

/// Fixed-width digest equality that inspects every byte (no early exit).
pub(crate) fn digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn hash_body(content: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BODY_PREFIX);
    hasher.update(content);
    hasher.finalize().into()
}

/// Hashes exact content bytes (no content coding applied); empty content is valid.
pub fn body_digest(content: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    if content.len() as u64 > bounds.response_body_bytes() {
        return Err(Invalid);
    }
    Ok(hash_body(content))
}

fn validate_status(status: i64) -> Result<()> {
    if (200..=599).contains(&status) {
        Ok(())
    } else {
        Err(Invalid)
    }
}

fn validate_nonzero(digest: &[u8; 32]) -> Result<()> {
    if *digest == [0u8; 32] {
        Err(Invalid)
    } else {
        Ok(())
    }
}

fn validate_provenance(tokens: &[String]) -> Result<()> {
    if tokens.len() > PROVENANCE_TOKENS {
        return Err(Invalid);
    }
    for (index, token) in tokens.iter().enumerate() {
        if token.is_empty()
            || token.len() > TOKEN_BYTES
            || !token.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'.' | b'_' | b'~' | b':' | b'@' | b'/' | b'+' | b'=' | b'-'
                    )
            })
            || tokens[..index].contains(token)
        {
            return Err(Invalid);
        }
    }
    Ok(())
}

fn validate_claims(key_id: &str, claims: &ResponseClaims, bounds: &Bounds) -> Result<()> {
    validate_kid(key_id, bounds)?;
    validate_identifier(&claims.iss, bounds)?;
    validate_identifier(&claims.aud, bounds)?;
    validate_magnitude(claims.issued_at, bounds)?;
    validate_status(claims.status)?;
    validate_nonzero(&claims.request_digest)?;
    validate_nonzero(&claims.context_digest)?;
    validate_provenance(&claims.provenance)
}

/// Produces the deterministic signing bytes for this closed profile.
pub fn response_signing_input(
    response: &SignedResponseInput,
    bounds: &Bounds,
) -> Result<ProducedSigningInput> {
    if response.content.len() as u64 > bounds.response_body_bytes() {
        return Err(Invalid);
    }
    let claims = ResponseClaims {
        iss: response.iss.clone(),
        aud: response.aud.clone(),
        issued_at: response.issued_at,
        status: response.status,
        request_digest: response.request_digest,
        body_digest: hash_body(&response.content),
        context_digest: response.context_digest,
        provenance: response.provenance.clone(),
    };
    validate_claims(&response.responder_key_id, &claims, bounds)?;
    let header = JsonValue::Object(vec![
        ("alg".into(), JsonValue::String("EdDSA".into())),
        (
            "kid".into(),
            JsonValue::String(response.responder_key_id.clone()),
        ),
        ("typ".into(), JsonValue::String(TYP_SIGNED_RESPONSE.into())),
    ]);
    let payload = JsonValue::Object(vec![
        ("aud".into(), JsonValue::String(claims.aud.clone())),
        (
            "body_digest".into(),
            JsonValue::String(b64_string(&claims.body_digest)?),
        ),
        (
            "context_digest".into(),
            JsonValue::String(b64_string(&claims.context_digest)?),
        ),
        ("iat".into(), JsonValue::Int(claims.issued_at)),
        ("iss".into(), JsonValue::String(claims.iss.clone())),
        (
            "provenance".into(),
            JsonValue::Array(
                claims
                    .provenance
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        ),
        (
            "request_digest".into(),
            JsonValue::String(b64_string(&claims.request_digest)?),
        ),
        ("status".into(), JsonValue::Int(claims.status)),
        ("v".into(), JsonValue::Int(1)),
    ]);
    build_produced(&header, &payload, bounds)
}

/// Assembles and revalidates this profile from an external 64-byte signature.
pub fn assemble_signed_response_compact(
    input: &SigningInput,
    signature: &[u8; 64],
    bounds: Option<&Bounds>,
) -> Result<Vec<u8>> {
    if input.kind != SigningKind::SignedResponse {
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

/// Decodes bounded fields without evaluating the signature, the bindings, or trust.
pub fn decode_signed_response(compact: &[u8], bounds: &Bounds) -> Result<DecodedSignedResponse> {
    let decoded = decode_parts(compact, bounds)?;
    let c = decoded.claims;
    Ok(DecodedSignedResponse {
        version: 1,
        responder_key_id: decoded.key_id,
        iss: c.iss,
        aud: c.aud,
        issued_at: c.issued_at,
        status: c.status,
        request_digest: c.request_digest,
        body_digest: c.body_digest,
        context_digest: c.context_digest,
        provenance: c.provenance,
        verification: NotEvaluated,
    })
}

/// Hashes exact profile-parseable compact bytes; establishes no signature or trust.
pub fn response_digest(compact: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    decode_parts(compact, bounds)?;
    Ok(Sha256::digest(compact).into())
}

/// Verifies in order: the expected context with no hashing, the structure, the bindings,
/// key-window containment, the signature, then the body digest computed once.
pub fn verify_signed_response(
    compact: &[u8],
    expected: &ExpectedSignedResponse,
) -> Result<SignedResponseFacts> {
    verify_signed_response_core(compact, expected, hash_body)
}

pub(crate) fn verify_signed_response_core(
    compact: &[u8],
    expected: &ExpectedSignedResponse,
    mut body_hash: impl FnMut(&[u8]) -> [u8; 32],
) -> Result<SignedResponseFacts> {
    validate_expected(expected)?;
    let decoded = decode_parts(compact, &expected.bounds)?;
    let c = decoded.claims;
    if decoded.key_id != expected.responder.key_id
        || c.iss != expected.issuer
        || c.aud != expected.audience
        || c.status != expected.status
        || !digest_eq(&c.request_digest, &expected.request_digest)
        || !digest_eq(&c.context_digest, &expected.context_digest)
    {
        return Err(Invalid);
    }
    if c.issued_at < expected.responder.valid_from {
        return Err(Invalid);
    }
    if let ValidityUpperBound::Bounded(valid_before) = expected.responder.valid_before {
        if c.issued_at >= valid_before {
            return Err(Invalid);
        }
    }
    let message = signing_input_bytes(decoded.protected_segment, decoded.payload_segment);
    ed25519::verify(&expected.responder.public_key, &message, &decoded.signature)?;
    let received = body_hash(&expected.content);
    if !digest_eq(&c.body_digest, &received) {
        return Err(Invalid);
    }
    Ok(SignedResponseFacts {
        version: 1,
        responder_key_id: decoded.key_id,
        responder_key_fingerprint: public_key_thumbprint_raw(&expected.responder.public_key)?,
        iss: c.iss,
        aud: c.aud,
        issued_at: c.issued_at,
        status: c.status,
        request_digest: c.request_digest,
        body_digest: c.body_digest,
        context_digest: c.context_digest,
        provenance: c.provenance,
        digest: Sha256::digest(compact).into(),
        verification: SignatureAndBinding,
        trust: NotEvaluated,
    })
}

fn validate_expected(expected: &ExpectedSignedResponse) -> Result<()> {
    let bounds = &expected.bounds;
    validate_kid(&expected.responder.key_id, bounds)?;
    validate_identifier(&expected.issuer, bounds)?;
    validate_identifier(&expected.audience, bounds)?;
    validate_nonzero(&expected.request_digest)?;
    validate_nonzero(&expected.context_digest)?;
    validate_status(expected.status)?;
    if expected.content.len() as u64 > bounds.response_body_bytes() {
        return Err(Invalid);
    }
    validate_magnitude(expected.responder.valid_from, bounds)?;
    if let ValidityUpperBound::Bounded(valid_before) = expected.responder.valid_before {
        validate_magnitude(valid_before, bounds)?;
        if valid_before <= expected.responder.valid_from {
            return Err(Invalid);
        }
    }
    Ok(())
}

fn decode_parts<'a>(compact: &'a [u8], bounds: &Bounds) -> Result<DecodedResponse<'a>> {
    validate_compact_size(compact.len(), bounds)?;
    let (protected_segment, payload_segment, signature_segment) = split_compact(compact, bounds)?;
    let protected_bytes = decode_segment(protected_segment, bounds)?;
    let payload_bytes = decode_segment(payload_segment, bounds)?;
    let signature_bytes = decode_segment(signature_segment, bounds)?;
    let signature: [u8; 64] = signature_bytes.try_into().map_err(|_| Invalid)?;
    let header = json_decode(&protected_bytes, bounds)?;
    let payload = json_decode(&payload_bytes, bounds)?;
    let key_id = validate_sibling_header(&header, &protected_bytes, bounds, TYP_SIGNED_RESPONSE)?;
    let claims = validate_payload(&payload, &payload_bytes, bounds)?;
    validate_claims(&key_id, &claims, bounds)?;
    Ok(DecodedResponse {
        protected_segment,
        payload_segment,
        signature,
        key_id,
        claims,
    })
}

fn validate_payload(payload: &JsonValue, raw: &[u8], bounds: &Bounds) -> Result<ResponseClaims> {
    let members = match payload {
        JsonValue::Object(members) if members.len() == 9 => members,
        _ => return Err(Invalid),
    };
    let (mut version, mut iss, mut aud, mut iat, mut status) = (None, None, None, None, None);
    let (mut request, mut body, mut context, mut provenance) = (None, None, None, None);
    for (name, value) in members {
        let slot = match name.as_str() {
            "v" => &mut version,
            "iss" => &mut iss,
            "aud" => &mut aud,
            "iat" => &mut iat,
            "status" => &mut status,
            "request_digest" => &mut request,
            "body_digest" => &mut body,
            "context_digest" => &mut context,
            "provenance" => &mut provenance,
            _ => return Err(Invalid),
        };
        if slot.replace(value).is_some() {
            return Err(Invalid);
        }
    }
    if !matches!(version, Some(JsonValue::Int(1))) {
        return Err(Invalid);
    }
    let status = match status {
        Some(JsonValue::Int(value)) => *value,
        _ => return Err(Invalid),
    };
    let provenance = match provenance {
        Some(JsonValue::Array(items)) => items
            .iter()
            .map(|item| match item {
                JsonValue::String(token) => Ok(token.clone()),
                _ => Err(Invalid),
            })
            .collect::<Result<Vec<_>>>()?,
        _ => return Err(Invalid),
    };
    let claims = ResponseClaims {
        iss: take_identifier(iss, bounds)?,
        aud: take_identifier(aud, bounds)?,
        issued_at: take_integer(iat, bounds)?,
        status,
        request_digest: take_digest(request)?,
        body_digest: take_digest(body)?,
        context_digest: take_digest(context)?,
        provenance,
    };
    if crate::jcs::jcs_encode(payload, bounds)?.as_slice() != raw {
        return Err(Invalid);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_digest_domain_and_bound() {
        let digest = body_digest(b"content", &Bounds::maximum()).unwrap();
        let mut h = Sha256::new();
        h.update(b"BAP1-RESPONSE-BODY\0content");
        assert_eq!(digest, <[u8; 32]>::from(h.finalize()));
        assert!(body_digest(b"", &Bounds::maximum()).is_ok());
        assert_ne!(digest, <[u8; 32]>::from(Sha256::digest(b"content")));
    }

    /// The body-hash work pin: the verification core takes the hasher as a parameter, so
    /// this test observes how many body hashes each certified case performs.
    #[test]
    fn certified_corpus_body_hash_work_pin() {
        use crate::json::json_decode;
        use crate::types::ValidityUpperBound;
        use serde_json::Value;
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("conformance/priv/conformance/attestation-profiles/signed-response-http/v1");
        let read = |name: &str| std::fs::read(root.join(name)).unwrap();
        let b64 = |s: &str| crate::base64url::base64url_decode(s.as_bytes()).unwrap();
        let profile: Value = serde_json::from_slice(&read("profile.json")).unwrap();
        let mut checked = 0;
        for name in [
            "response-structure-cases.json",
            "response-claim-cases.json",
            "response-verification-cases.json",
            "response-bound-cases.json",
        ] {
            let cases: Vec<Value> = serde_json::from_slice(&read(name)).unwrap();
            for case in cases {
                let raw = serde_json::to_vec(
                    case.get("bounds")
                        .unwrap_or(&Value::Object(Default::default())),
                )
                .unwrap();
                let Ok(bounds) = Bounds::new(Some(&json_decode(&raw, &Bounds::maximum()).unwrap()))
                else {
                    continue;
                };
                let mut values = profile["expected"].as_object().unwrap().clone();
                let overrides = case
                    .get("expected_overrides")
                    .cloned()
                    .unwrap_or(Value::Null);
                if let Some(o) = overrides.as_object() {
                    for (k, v) in o {
                        values.insert(k.clone(), v.clone());
                    }
                }
                let name = case
                    .get("responder")
                    .and_then(Value::as_str)
                    .unwrap_or("primary");
                let key = &profile["responders"][name];
                let field = |f: &str| {
                    overrides
                        .get(format!("responder_{f}"))
                        .cloned()
                        .unwrap_or_else(|| key[f].clone())
                };
                let expected = ExpectedSignedResponse {
                    responder: HistoricalPublicKey {
                        key_id: field("key_id").as_str().unwrap().to_string(),
                        public_key: b64(field("public_key").as_str().unwrap())
                            .try_into()
                            .unwrap(),
                        valid_from: field("valid_from").as_i64().unwrap(),
                        valid_before: match field("valid_before") {
                            Value::String(_) => ValidityUpperBound::Unbounded,
                            v => ValidityUpperBound::Bounded(v.as_i64().unwrap()),
                        },
                    },
                    issuer: values["issuer"].as_str().unwrap().to_string(),
                    audience: values["audience"].as_str().unwrap().to_string(),
                    request_digest: match b64(values["request_digest"].as_str().unwrap()).try_into()
                    {
                        Ok(d) => d,
                        Err(_) => continue,
                    },
                    status: values["status"].as_i64().unwrap(),
                    content: match values.get("content_base64url") {
                        Some(Value::String(s)) => b64(s),
                        _ => read(profile["content"]["path"].as_str().unwrap()),
                    },
                    context_digest: match b64(values["context_digest"].as_str().unwrap()).try_into()
                    {
                        Ok(d) => d,
                        Err(_) => continue,
                    },
                    bounds,
                };
                let mut calls = 0u64;
                let _ = verify_signed_response_core(
                    case["compact"].as_str().unwrap().as_bytes(),
                    &expected,
                    |content| {
                        calls += 1;
                        hash_body(content)
                    },
                );
                assert_eq!(
                    calls,
                    case["expected"]["body_hashes"].as_u64().unwrap(),
                    "{}",
                    case["id"]
                );
                checked += 1;
            }
        }
        assert!(checked > 180, "work pin covered only {checked} cases");
    }

    #[test]
    fn provenance_rules() {
        let ok = |t: &[&str]| {
            validate_provenance(&t.iter().map(|s| s.to_string()).collect::<Vec<_>>()).is_ok()
        };
        assert!(ok(&[]));
        assert!(ok(&["build=1", "A-Za-z0-9._~:@/+="]));
        assert!(!ok(&[""]));
        assert!(!ok(&["a", "a"]));
        assert!(!ok(&["a b"]));
        assert!(!ok(&["a,b"]));
        assert!(!ok(&["\u{e9}"]));
        assert!(!ok(&["1", "2", "3", "4", "5", "6", "7", "8", "9"]));
        assert!(ok(&[&"t".repeat(256)]));
        assert!(!ok(&[&"t".repeat(257)]));
    }
}
