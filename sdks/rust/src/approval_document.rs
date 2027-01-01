//! Canonical approval documents and passkey answer verification.

use crate::content_assertion::validate_magnitude;
use crate::error::{Invalid, Result};
use crate::facts::NotEvaluated;
use crate::json::JsonValue as J;
use crate::types::{GrantInput, SigningInput, ValidityUpperBound};
use crate::{base64url_decode, base64url_encode, jcs_encode, json_decode, v1, v2, v3, Bounds};
use crypto_bigint::{
    modular::{FixedMontyForm, FixedMontyParams},
    U4096, U64,
};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

const DOCUMENT: &str = "io.bounded-authority/approval-document";
const ANSWER: &str = "io.bounded-authority/approval-answer";
pub(crate) const DOC_DOMAIN: &[u8] = b"BAP-APPROVAL-DOCUMENT\0DOCUMENT\0";
const CHALLENGE_DOMAIN: &[u8] = b"BAP-APPROVAL-DOCUMENT\0CHALLENGE\0";
pub(crate) const MEMBERS: [&str; 11] = [
    "v",
    "profile",
    "context",
    "requester",
    "initiator",
    "basis",
    "profile_revision",
    "grant",
    "effects",
    "form",
    "expires_at",
];
const SHA256_DIGEST_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// The host-resolved context of a proposed grant.
#[derive(Clone, PartialEq, Eq)]
pub struct Context {
    /// Isolation boundary.
    pub domain: String,
    /// Execution environment.
    pub environment: String,
    /// Authority realm.
    pub realm: String,
    /// Proposing application.
    pub application: String,
}

/// The basis on which the requester proposes the grant.
#[derive(Clone, PartialEq, Eq)]
pub enum Basis {
    /// A parent grant ID.
    ParentGrant(String),
    /// An authority profile path.
    AuthorityProfile(String),
}

/// One grant-operation effect commitment.
#[derive(Clone, PartialEq, Eq)]
pub struct Effect {
    /// Name of the operation.
    pub operation: String,
    /// Assertion digest, or an explicit absence.
    pub statement: Option<[u8; 32]>,
}

/// Limit enforced by the host on a standing grant.
#[derive(Clone, PartialEq, Eq)]
pub struct Cap {
    /// Cap window.
    pub window_seconds: i64,
    /// Optional operation count maximum.
    pub max_count: Option<i64>,
    /// Optional sum path and maximum.
    pub sum: Option<(Vec<String>, i64)>,
    /// Optional distinct-count path and maximum.
    pub distinct: Option<(Vec<String>, i64)>,
    /// Host release policy for final results.
    pub release_on_final_result: bool,
}

/// The use form the approver sees.
#[derive(Clone, PartialEq, Eq)]
pub enum Form {
    /// One invocation with an exact request digest.
    OneOperation([u8; 32]),
    /// Standing grant with an optional cap.
    Standing(Option<Cap>),
}

/// A canonical approval document and the exact grant payload bytes it binds.
#[derive(Clone, PartialEq, Eq)]
pub struct Document {
    /// Host-resolved context.
    pub context: Context,
    /// Requester identity.
    pub requester: String,
    /// Work initiator, if recorded.
    pub initiator: Option<String>,
    /// Basis for the requested grant.
    pub basis: Basis,
    /// Immutable policy revision.
    pub profile_revision: String,
    /// Exact canonical grant payload.
    pub grant: Vec<u8>,
    /// One effect per grant operation, in that order.
    pub effects: Vec<Effect>,
    /// One-operation or standing approval.
    pub form: Form,
    /// Exclusive answer expiry.
    pub expires_at: i64,
}

/// Validated payload terms for a proposed grant.
#[derive(Clone, PartialEq)]
pub struct GrantTerms {
    /// Grant contract major.
    pub version: i64,
    /// Grant issuer.
    pub issuer: String,
    /// Grant identifier.
    pub grant_id: String,
    /// Grant audiences.
    pub audiences: Vec<String>,
    /// Grant issued-at time.
    pub issued_at: i64,
    /// Grant inclusive start.
    pub not_before: i64,
    /// Grant exclusive end.
    pub expires_at: i64,
    /// Holder's confirmation thumbprint.
    pub holder_thumbprint: [u8; 32],
    /// Ordered operation and selector values.
    pub operations: Vec<J>,
}

/// Expected inputs for a single WebAuthn ceremony.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge {
    /// Digest of the approved document.
    pub document_digest: Vec<u8>,
    /// Host case identifier.
    pub case_id: String,
    /// Immutable revision within the case.
    pub revision: i64,
    /// Assigned answer slot.
    pub slot: String,
    /// Slot role.
    pub role: String,
    /// Expected approval or refusal.
    pub action: String,
    /// Ceremony nonce, as raw bytes.
    pub nonce: Vec<u8>,
}

/// The answer's original WebAuthn values.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    /// Ceremony nonce.
    pub nonce: Vec<u8>,
    /// Registered credential identity.
    pub credential_id: Vec<u8>,
    /// Original authenticator data.
    pub authenticator_data: Vec<u8>,
    /// Original client data.
    pub client_data_json: Vec<u8>,
    /// Original assertion signature.
    pub signature: Vec<u8>,
}

/// A signature suite selected by the caller's trusted credential.
#[derive(Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// The uncompressed ES256 point.
    Es256(Vec<u8>),
    /// An RS256 public key.
    Rs256 {
        /// The unsigned modulus, with no leading zero.
        modulus: Vec<u8>,
        /// The public exponent, which must be 65,537.
        exponent: u64,
    },
}

/// One key and credential identity selected from the host's trusted store.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    /// Registered credential ID.
    pub credential_id: Vec<u8>,
    /// Registered credential owner.
    pub person: String,
    /// Public verification key.
    pub public_key: PublicKey,
    /// Inclusive validity start.
    pub valid_from: i64,
    /// Exclusive validity end, or explicitly unbounded.
    pub valid_before: ValidityUpperBound,
}

/// Exact caller-supplied context and credential for answer verification.
#[derive(Clone)]
pub struct ExpectedAnswer {
    /// Exact document context.
    pub context: Context,
    /// Expected case.
    pub case_id: String,
    /// Expected revision.
    pub revision: i64,
    /// Expected slot.
    pub slot: String,
    /// Expected role.
    pub role: String,
    /// Expected approval or refusal.
    pub action: String,
    /// Expected credential owner.
    pub person: String,
    /// Expected ceremony nonce.
    pub nonce: Vec<u8>,
    /// Exact relying party identifier.
    pub rp_id: String,
    /// Exact expected origin.
    pub origin: String,
    /// Verification time.
    pub time: i64,
    /// Whether requester and initiator separation is required.
    pub separation: String,
    /// Caller-selected trusted credential. Absence refuses.
    pub credential: Option<Credential>,
    /// Tightened verification ceilings.
    pub bounds: Bounds,
}

/// Authenticated choice and ceremony bindings for the caller to evaluate.
#[derive(Clone, PartialEq, Eq)]
pub struct AnswerFacts {
    /// Approval answer revision.
    pub version: i64,
    /// Exact document digest.
    pub document_digest: [u8; 32],
    /// Verified context.
    pub context: Context,
    /// Expected case.
    pub case_id: String,
    /// Expected revision.
    pub revision: i64,
    /// Expected slot.
    pub slot: String,
    /// Expected role.
    pub role: String,
    /// Authenticated approval or refusal.
    pub action: String,
    /// Authenticated ceremony nonce.
    pub nonce: Vec<u8>,
    /// Verified registered owner.
    pub person: String,
    /// Matched credential ID.
    pub credential_id: Vec<u8>,
    /// Verified relying party identifier.
    pub rp_id: String,
    /// Matched origin.
    pub origin: String,
    /// Reported authenticator counter.
    pub sign_count: u32,
    /// Whether the key is eligible for backup.
    pub backup_eligible: bool,
    /// Whether the key is backed up.
    pub backed_up: bool,
    /// Proposed grant ID.
    pub grant_id: String,
    /// Caller trust evaluation marker.
    pub trust: NotEvaluated,
}

macro_rules! redact {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "<redacted>"))
            }
        }
    )+};
}
redact!(
    Context,
    Basis,
    Cap,
    Effect,
    Form,
    Document,
    GrantTerms,
    Challenge,
    Answer,
    PublicKey,
    Credential,
    ExpectedAnswer,
    AnswerFacts
);

pub(crate) fn canonical(bytes: &[u8], bounds: &Bounds) -> Result<J> {
    let value = json_decode(bytes, bounds)?;
    if !matches!(value, J::Object(_)) || jcs_encode(&value, bounds)? != bytes {
        return Err(Invalid);
    }
    Ok(value)
}

pub(crate) fn object(fields: impl IntoIterator<Item = (&'static str, J)>) -> J {
    J::Object(
        fields
            .into_iter()
            .map(|(name, value)| (name.into(), value))
            .collect(),
    )
}

pub(crate) fn members(value: &J) -> Result<&[(String, J)]> {
    match value {
        J::Object(fields) => Ok(fields),
        _ => Err(Invalid),
    }
}

pub(crate) fn field<'a>(fields: &'a [(String, J)], name: &str) -> Result<&'a J> {
    fields
        .iter()
        .find_map(|(key, value)| (key == name).then_some(value))
        .ok_or(Invalid)
}

pub(crate) fn closed<'a>(value: &'a J, names: &[&str]) -> Result<&'a [(String, J)]> {
    let fields = members(value)?;
    if fields.len() != names.len() || names.iter().any(|name| field(fields, name).is_err()) {
        return Err(Invalid);
    }
    Ok(fields)
}

pub(crate) fn string(value: &J) -> Result<&str> {
    match value {
        J::String(value) => Ok(value),
        _ => Err(Invalid),
    }
}

pub(crate) fn integer(value: &J) -> Result<i64> {
    match value {
        J::Int(value) => Ok(*value),
        _ => Err(Invalid),
    }
}

pub(crate) fn identifier(value: &str, bounds: &Bounds) -> Result<()> {
    if value.is_empty()
        || value.len() as u64 > bounds.identifier_bytes()
        || value.bytes().any(|value| value < 32 || value == 127)
    {
        return Err(Invalid);
    }
    Ok(())
}

fn bytes(value: &J, min: usize, max: usize) -> Result<Vec<u8>> {
    let encoded = string(value)?;
    if encoded.len() > (4 * max).div_ceil(3) {
        return Err(Invalid);
    }
    let raw = base64url_decode(encoded.as_bytes())?;
    if !(min..=max).contains(&raw.len()) {
        return Err(Invalid);
    }
    Ok(raw)
}

pub(crate) fn nonzero(value: &[u8]) -> Result<[u8; 32]> {
    let digest: [u8; 32] = value.try_into().map_err(|_| Invalid)?;
    if digest == [0; 32] {
        return Err(Invalid);
    }
    Ok(digest)
}

pub(crate) fn digest_value(value: &J) -> Result<[u8; 32]> {
    nonzero(&bytes(value, 32, 32)?)
}

pub(crate) fn b64(value: &[u8]) -> Result<J> {
    Ok(J::String(
        String::from_utf8(base64url_encode(value)).map_err(|_| Invalid)?,
    ))
}

pub(crate) fn hash(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut state = Sha256::new();
    state.update(domain);
    state.update(bytes);
    state.finalize().into()
}

fn es256(point: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    if point.len() != 65 || point.first() != Some(&4) {
        return Err(Invalid);
    }
    let key = VerifyingKey::from_sec1_bytes(point).map_err(|_| Invalid)?;
    let value = Signature::from_der(signature).map_err(|_| Invalid)?;
    if value.to_der().as_bytes() != signature {
        return Err(Invalid);
    }
    let value = value.normalize_s();
    key.verify(message, &value).map_err(|_| Invalid)
}

fn rs256(modulus: &[u8], exponent: u64, signature: &[u8], message: &[u8]) -> Result<()> {
    let len = modulus.len();
    if !(256..=512).contains(&len)
        || signature.len() != len
        || exponent != 65_537
        || modulus[0] == 0
        || (len == 256 && modulus[0] < 128)
        || modulus[len - 1] & 1 == 0
        || signature >= modulus
    {
        return Err(Invalid);
    }
    let to_uint = |bytes: &[u8]| {
        let mut padded = [0; 512];
        padded[512 - bytes.len()..].copy_from_slice(bytes);
        U4096::from_be_slice(&padded)
    };
    let params =
        FixedMontyParams::new_vartime(to_uint(modulus).to_odd().into_option().ok_or(Invalid)?);
    let signature = FixedMontyForm::new(&to_uint(signature), &params);
    let decoded = signature
        .pow_vartime(&U64::from_u64(exponent))
        .retrieve()
        .to_be_bytes();
    let hash = Sha256::digest(message);
    let end_of_padding = len - SHA256_DIGEST_INFO.len() - hash.len() - 1;
    let mut expected = [0u8; 512];
    let block = &mut expected[512 - len..];
    block[1] = 1;
    block[2..end_of_padding].fill(0xff);
    block[end_of_padding + 1..end_of_padding + 1 + SHA256_DIGEST_INFO.len()]
        .copy_from_slice(SHA256_DIGEST_INFO);
    block[len - hash.len()..].copy_from_slice(&hash);
    if decoded.as_slice() == expected {
        Ok(())
    } else {
        Err(Invalid)
    }
}

pub(crate) fn payload(value: &J, bounds: &Bounds) -> Result<(Vec<u8>, GrantTerms)> {
    let encoded = jcs_encode(value, bounds)?;
    if encoded.len() as u64 > bounds.decoded_segment_bytes()
        || (encoded.len() * 4).div_ceil(3) as u64 > bounds.encoded_segment_bytes()
    {
        return Err(Invalid);
    }
    let major = integer(field(members(value)?, "v")?)?;
    let terms = match major {
        1 => v1::validate_grant_payload(value, bounds)?,
        2 => v2::validate_grant_payload(value, bounds)?,
        3 => v3::validate_grant_payload(value, bounds)?,
        _ => return Err(Invalid),
    };
    Ok((encoded, terms))
}

/// Produce exact canonical payload bytes with a standard grant producer.
pub fn grant_payload(major: i64, value: &GrantInput, bounds: &Bounds) -> Result<Vec<u8>> {
    let input = match major {
        1 => v1::grant_signing_input(value, bounds)?,
        2 => v2::grant_signing_input(value, bounds)?,
        3 => v3::grant_signing_input(value, bounds)?,
        _ => return Err(Invalid),
    };
    let body = base64url_decode(&input.payload_segment)?;
    payload(&canonical(&body, bounds)?, bounds)?;
    Ok(body)
}

fn array(value: &J) -> Result<&[J]> {
    match value {
        J::Array(items) => Ok(items),
        _ => Err(Invalid),
    }
}

fn single_operation(terms: &GrantTerms) -> Result<(&str, &[J])> {
    let [op] = terms.operations.as_slice() else {
        return Err(Invalid);
    };
    let op = closed(op, &["name", "selectors"])?;
    let selectors = array(field(op, "selectors")?)?;
    let kinds: Vec<&str> = selectors
        .iter()
        .map(|value| string(field(members(value)?, "kind")?))
        .collect::<Result<_>>()?;
    if kinds != ["all"]
        && (!kinds.contains(&"equals")
            || kinds
                .iter()
                .any(|kind| !matches!(*kind, "equals" | "lte" | "gte")))
    {
        return Err(Invalid);
    }
    Ok((string(field(op, "name")?)?, selectors))
}

fn path(value: &J, bounds: &Bounds) -> Result<Vec<String>> {
    let names = array(value)?;
    if names.is_empty() || names.len() as u64 > bounds.path_segments() {
        return Err(Invalid);
    }
    names
        .iter()
        .map(|value| {
            let name = string(value)?;
            if name.is_empty() || name.len() as u64 > bounds.key_bytes() {
                return Err(Invalid);
            }
            Ok(name.to_owned())
        })
        .collect()
}

fn coverage<'a>(
    fields: &'a [(String, J)],
    paths: &[Vec<String>],
    trail: &mut Vec<&'a str>,
) -> bool {
    for (name, value) in fields {
        trail.push(name);
        let covered = paths
            .iter()
            .any(|path| path.iter().map(String::as_str).eq(trail.iter().copied()))
            || matches!(value, J::Object(children) if !children.is_empty() && coverage(children, paths, trail));
        trail.pop();
        if !covered {
            return false;
        }
    }
    true
}

/// Compute the digest of a fully covered one-operation request.
pub fn invocation_digest(
    grant: &[u8],
    operation: &str,
    arguments: &J,
    bounds: &Bounds,
) -> Result<[u8; 32]> {
    let (_, terms) = payload(&canonical(grant, bounds)?, bounds)?;
    let (name, selectors) = single_operation(&terms)?;
    let fields = members(arguments)?;
    if name != operation {
        return Err(Invalid);
    }
    let digest = match terms.version {
        1 => crate::request_digest(operation, arguments, bounds)?,
        2 => v2::request_digest(operation, arguments, bounds)?,
        3 => v3::request_digest(operation, arguments, bounds)?,
        _ => return Err(Invalid),
    };
    let mut paths = Vec::new();
    let mut all = false;
    for value in selectors {
        let conforms = if terms.version == 1 {
            crate::selector::evaluate(value, arguments, bounds)?
        } else {
            crate::selector::evaluate_v2(value, arguments, bounds)?
        };
        if !conforms {
            return Err(Invalid);
        }
        let sel = members(value)?;
        match string(field(sel, "kind")?)? {
            "equals" => paths.push(path(field(sel, "path")?, bounds)?),
            "all" => all = selectors.len() == 1,
            _ => {}
        }
    }
    if (fields.is_empty() && all)
        || (!fields.is_empty() && coverage(fields, &paths, &mut Vec::new()))
    {
        base64url_decode(&digest)?.try_into().map_err(|_| Invalid)
    } else {
        Err(Invalid)
    }
}

fn text_id(value: &J, bounds: &Bounds) -> Result<String> {
    let text = string(value)?;
    identifier(text, bounds)?;
    Ok(text.into())
}

fn cap_pair(
    path_value: &J,
    limit: &J,
    minimum: i64,
    bounds: &Bounds,
) -> Result<Option<(Vec<String>, i64)>> {
    match (path_value, limit) {
        (J::Null, J::Null) => Ok(None),
        (path_value, J::Int(limit)) if *limit >= minimum => {
            Ok(Some((path(path_value, bounds)?, *limit)))
        }
        _ => Err(Invalid),
    }
}

fn decode_cap(value: &J, bounds: &Bounds) -> Result<Option<Cap>> {
    if matches!(value, J::Null) {
        return Ok(None);
    }
    let f = closed(
        value,
        &[
            "window_seconds",
            "max_count",
            "sum_path",
            "max_sum",
            "distinct_path",
            "max_distinct",
            "release_on_final_result",
        ],
    )?;
    let window = integer(field(f, "window_seconds")?)?;
    let count = match field(f, "max_count")? {
        J::Null => None,
        J::Int(value) if *value >= 1 => Some(*value),
        _ => return Err(Invalid),
    };
    let sum = cap_pair(field(f, "sum_path")?, field(f, "max_sum")?, 0, bounds)?;
    let distinct = cap_pair(
        field(f, "distinct_path")?,
        field(f, "max_distinct")?,
        1,
        bounds,
    )?;
    let J::Bool(release) = field(f, "release_on_final_result")? else {
        return Err(Invalid);
    };
    if window < 1 || (count.is_none() && sum.is_none() && distinct.is_none()) {
        return Err(Invalid);
    }
    Ok(Some(Cap {
        window_seconds: window,
        max_count: count,
        sum,
        distinct,
        release_on_final_result: *release,
    }))
}

pub(crate) fn decode_document(raw: &[u8], b: &Bounds) -> Result<(Document, GrantTerms)> {
    let value = canonical(raw, b)?;
    decode_members(closed(&value, &MEMBERS)?, 1, b)
}

/// Validate the members shared by both revisions, for the revision the caller names.
pub(crate) fn decode_members(
    f: &[(String, J)],
    revision: i64,
    b: &Bounds,
) -> Result<(Document, GrantTerms)> {
    if integer(field(f, "v")?)? != revision || string(field(f, "profile")?)? != DOCUMENT {
        return Err(Invalid);
    }
    let context = closed(
        field(f, "context")?,
        &["domain", "environment", "realm", "application"],
    )?;
    let context = Context {
        domain: text_id(field(context, "domain")?, b)?,
        environment: text_id(field(context, "environment")?, b)?,
        realm: text_id(field(context, "realm")?, b)?,
        application: text_id(field(context, "application")?, b)?,
    };
    let basis = field(f, "basis")?;
    let basis = match string(field(members(basis)?, "kind")?)? {
        "parent_grant" => {
            Basis::ParentGrant(text_id(field(closed(basis, &["kind", "id"])?, "id")?, b)?)
        }
        "authority_profile" => Basis::AuthorityProfile(text_id(
            field(closed(basis, &["kind", "path"])?, "path")?,
            b,
        )?),
        _ => return Err(Invalid),
    };
    let (grant, terms) = payload(field(f, "grant")?, b)?;
    let effects = array(field(f, "effects")?)?;
    if effects.len() != terms.operations.len() {
        return Err(Invalid);
    }
    let effects = effects
        .iter()
        .zip(&terms.operations)
        .map(|(effect, operation)| {
            let fields = members(effect)?;
            let name = string(field(fields, "operation")?)?;
            if name != string(field(members(operation)?, "name")?)? {
                return Err(Invalid);
            }
            let statement = match string(field(fields, "kind")?)? {
                "absent" => {
                    closed(effect, &["operation", "kind"])?;
                    None
                }
                "statement" => Some(digest_value(field(
                    closed(effect, &["operation", "kind", "digest"])?,
                    "digest",
                )?)?),
                _ => return Err(Invalid),
            };
            Ok(Effect {
                operation: name.into(),
                statement,
            })
        })
        .collect::<Result<_>>()?;
    let expires_at = integer(field(f, "expires_at")?)?;
    let form = field(f, "form")?;
    let form = match string(field(members(form)?, "kind")?)? {
        "one_operation" => {
            single_operation(&terms)?;
            if terms.expires_at > expires_at {
                return Err(Invalid);
            }
            Form::OneOperation(digest_value(field(
                closed(form, &["kind", "invocation"])?,
                "invocation",
            )?)?)
        }
        "standing" => Form::Standing(decode_cap(
            field(closed(form, &["kind", "cap"])?, "cap")?,
            b,
        )?),
        _ => return Err(Invalid),
    };
    let initiator = match field(f, "initiator")? {
        J::Null => None,
        value => Some(text_id(value, b)?),
    };
    Ok((
        Document {
            context,
            requester: text_id(field(f, "requester")?, b)?,
            initiator,
            basis,
            profile_revision: text_id(field(f, "profile_revision")?, b)?,
            grant,
            effects,
            form,
            expires_at,
        },
        terms,
    ))
}

/// Decode closed, canonical approval bytes.
pub fn decode(raw: &[u8], bounds: &Bounds) -> Result<Document> {
    Ok(decode_document(raw, bounds)?.0)
}

/// Decode and return the terms of the exact grant proposed in the document.
pub fn decode_grant(raw: &[u8], bounds: &Bounds) -> Result<GrantTerms> {
    Ok(decode_document(raw, bounds)?.1)
}

/// Hash the exact validated approval bytes.
pub fn digest(raw: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    decode_document(raw, bounds)?;
    Ok(hash(DOC_DOMAIN, raw))
}

fn pair_json(pair: &Option<(Vec<String>, i64)>) -> (J, J) {
    match pair {
        Some((path, max)) => (
            J::Array(path.iter().cloned().map(J::String).collect()),
            J::Int(*max),
        ),
        None => (J::Null, J::Null),
    }
}

fn form_json(form: &Form, bounds: &Bounds) -> Result<J> {
    match form {
        Form::OneOperation(digest) => Ok(object([
            ("kind", J::String("one_operation".into())),
            ("invocation", b64(digest)?),
        ])),
        Form::Standing(cap) => {
            let cap = match cap {
                Some(cap) => {
                    for pair in [&cap.sum, &cap.distinct].into_iter().flatten() {
                        if pair.0.len() as u64 > bounds.path_segments() {
                            return Err(Invalid);
                        }
                    }
                    let (sum_path, max_sum) = pair_json(&cap.sum);
                    let (distinct_path, max_distinct) = pair_json(&cap.distinct);
                    object([
                        ("window_seconds", J::Int(cap.window_seconds)),
                        ("max_count", cap.max_count.map_or(J::Null, J::Int)),
                        ("sum_path", sum_path),
                        ("max_sum", max_sum),
                        ("distinct_path", distinct_path),
                        ("max_distinct", max_distinct),
                        (
                            "release_on_final_result",
                            J::Bool(cap.release_on_final_result),
                        ),
                    ])
                }
                None => J::Null,
            };
            Ok(object([
                ("kind", J::String("standing".into())),
                ("cap", cap),
            ]))
        }
    }
}

/// Encode a document around its exact approved grant payload.
pub fn encode(doc: &Document, bounds: &Bounds) -> Result<Vec<u8>> {
    let bytes = jcs_encode(&object(document_members(doc, 1, bounds)?), bounds)?;
    decode_document(&bytes, bounds)?;
    Ok(bytes)
}

/// Build the members shared by both revisions, for the revision the caller names.
pub(crate) fn document_members(
    doc: &Document,
    revision: i64,
    bounds: &Bounds,
) -> Result<[(&'static str, J); 11]> {
    let grant = canonical(&doc.grant, bounds)?;
    let (_, terms) = payload(&grant, bounds)?;
    if doc.effects.len() != terms.operations.len() {
        return Err(Invalid);
    }
    let effects = doc
        .effects
        .iter()
        .map(|effect| {
            let op = ("operation", J::String(effect.operation.clone()));
            match effect.statement {
                Some(digest) => Ok(object([
                    op,
                    ("kind", J::String("statement".into())),
                    ("digest", b64(&digest)?),
                ])),
                None => Ok(object([op, ("kind", J::String("absent".into()))])),
            }
        })
        .collect::<Result<_>>()?;
    let (kind, member, id) = match &doc.basis {
        Basis::ParentGrant(id) => ("parent_grant", "id", id),
        Basis::AuthorityProfile(path) => ("authority_profile", "path", path),
    };
    Ok([
        ("v", J::Int(revision)),
        ("profile", J::String(DOCUMENT.into())),
        (
            "context",
            object([
                ("domain", J::String(doc.context.domain.clone())),
                ("environment", J::String(doc.context.environment.clone())),
                ("realm", J::String(doc.context.realm.clone())),
                ("application", J::String(doc.context.application.clone())),
            ]),
        ),
        ("requester", J::String(doc.requester.clone())),
        (
            "initiator",
            doc.initiator.clone().map_or(J::Null, J::String),
        ),
        (
            "basis",
            object([
                ("kind", J::String(kind.into())),
                (member, J::String(id.clone())),
            ]),
        ),
        ("profile_revision", J::String(doc.profile_revision.clone())),
        ("grant", grant),
        ("effects", J::Array(effects)),
        ("form", form_json(&doc.form, bounds)?),
        ("expires_at", J::Int(doc.expires_at)),
    ])
}

/// Build a standard JWS signing input without reserializing the grant payload.
pub fn grant_signing_input(raw: &[u8], key_id: &str, bounds: &Bounds) -> Result<SigningInput> {
    let (doc, terms) = decode_document(raw, bounds)?;
    signing_input(&doc, &terms, key_id, bounds)
}

/// Build the signing input for the grant of a validated document.
pub(crate) fn signing_input(
    doc: &Document,
    terms: &GrantTerms,
    key_id: &str,
    bounds: &Bounds,
) -> Result<SigningInput> {
    if key_id.is_empty()
        || key_id.len() as u64 > bounds.kid_bytes()
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return Err(Invalid);
    }
    let alg = if terms.version == 3 { "ES256" } else { "EdDSA" };
    let protected = jcs_encode(
        &object([
            ("alg", J::String(alg.into())),
            ("kid", J::String(key_id.into())),
            ("typ", J::String("ba+cap".into())),
        ]),
        bounds,
    )?;
    if protected.len() as u64 > bounds.decoded_segment_bytes() {
        return Err(Invalid);
    }
    let protected_segment = base64url_encode(&protected);
    let payload_segment = base64url_encode(&doc.grant);
    if protected_segment.len() as u64 > bounds.encoded_segment_bytes()
        || (protected_segment.len() + payload_segment.len() + 88) as u64 > bounds.compact_bytes()
    {
        return Err(Invalid);
    }
    Ok(SigningInput {
        kind: crate::types::SigningKind::Grant,
        protected_segment,
        payload_segment,
    })
}

/// Compute the raw WebAuthn challenge for the expected slot and choice.
pub fn challenge(value: &Challenge, bounds: &Bounds) -> Result<[u8; 32]> {
    for name in [&value.case_id, &value.slot, &value.role] {
        identifier(name, bounds)?;
    }
    nonzero(&value.document_digest)?;
    nonzero(&value.nonce)?;
    if value.revision < 1 || !matches!(value.action.as_str(), "approve" | "refuse") {
        return Err(Invalid);
    }
    let raw = jcs_encode(
        &object([
            ("digest", b64(&value.document_digest)?),
            ("nonce", b64(&value.nonce)?),
            ("case_id", J::String(value.case_id.clone())),
            ("revision", J::Int(value.revision)),
            ("slot", J::String(value.slot.clone())),
            ("role", J::String(value.role.clone())),
            ("action", J::String(value.action.clone())),
        ]),
        bounds,
    )?;
    if raw.len() as u64 > bounds.json_bytes() {
        return Err(Invalid);
    }
    Ok(hash(CHALLENGE_DOMAIN, &raw))
}

/// Decode canonical answer bytes without evaluating their signature.
pub fn decode_answer(raw: &[u8], bounds: &Bounds) -> Result<Answer> {
    let value = canonical(raw, bounds)?;
    let f = closed(
        &value,
        &[
            "v",
            "profile",
            "nonce",
            "credential_id",
            "authenticator_data",
            "client_data_json",
            "signature",
        ],
    )?;
    if integer(field(f, "v")?)? != 1 || string(field(f, "profile")?)? != ANSWER {
        return Err(Invalid);
    }
    Ok(Answer {
        nonce: digest_value(field(f, "nonce")?)?.to_vec(),
        credential_id: bytes(field(f, "credential_id")?, 1, 1023)?,
        authenticator_data: bytes(field(f, "authenticator_data")?, 37, 6144)?,
        client_data_json: bytes(field(f, "client_data_json")?, 1, 6144)?,
        signature: bytes(field(f, "signature")?, 1, 512)?,
    })
}

/// Encode the answer without changing the original signed assertion data.
pub fn encode_answer(value: &Answer, bounds: &Bounds) -> Result<Vec<u8>> {
    nonzero(&value.nonce)?;
    for (value, min, max) in [
        (&value.credential_id, 1, 1023),
        (&value.authenticator_data, 37, 6144),
        (&value.client_data_json, 1, 6144),
        (&value.signature, 1, 512),
    ] {
        if !(min..=max).contains(&value.len()) {
            return Err(Invalid);
        }
    }
    let raw = jcs_encode(
        &object([
            ("v", J::Int(1)),
            ("profile", J::String(ANSWER.into())),
            ("nonce", b64(&value.nonce)?),
            ("credential_id", b64(&value.credential_id)?),
            ("authenticator_data", b64(&value.authenticator_data)?),
            ("client_data_json", b64(&value.client_data_json)?),
            ("signature", b64(&value.signature)?),
        ]),
        bounds,
    )?;
    if raw.len() as u64 > bounds.json_bytes() {
        return Err(Invalid);
    }
    Ok(raw)
}

fn verify_client(answer: &Answer, origin: &str, expected: [u8; 32], bounds: &Bounds) -> Result<()> {
    let data = json_decode(&answer.client_data_json, bounds)?;
    let f = members(&data)?;
    if string(field(f, "type")?)? != "webauthn.get"
        || string(field(f, "origin")?)? != origin
        || field(f, "challenge")? != &b64(&expected)?
        || field(f, "topOrigin").is_ok()
        || !matches!(field(f, "crossOrigin"), Err(Invalid) | Ok(J::Bool(false)))
    {
        return Err(Invalid);
    }
    Ok(())
}

fn verify_authenticator(key: &PublicKey, answer: &Answer, rp: &str) -> Result<(u32, bool, bool)> {
    let data = &answer.authenticator_data;
    let flags = data[32];
    let eligible = flags & 8 != 0;
    let backed_up = flags & 16 != 0;
    if &data[..32] != Sha256::digest(rp.as_bytes()).as_slice()
        || flags & 5 != 5
        || (backed_up && !eligible)
        || flags & 64 != 0
        || (flags & 128 != 0) != (data.len() > 37)
    {
        return Err(Invalid);
    }
    let count = u32::from_be_bytes(data[33..37].try_into().map_err(|_| Invalid)?);
    let mut message = data.to_vec();
    message.extend_from_slice(&Sha256::digest(&answer.client_data_json));
    match key {
        PublicKey::Es256(point) => es256(point, &answer.signature, &message)?,
        PublicKey::Rs256 { modulus, exponent } => {
            rs256(modulus, *exponent, &answer.signature, &message)?
        }
    }
    Ok((count, eligible, backed_up))
}

/// Verify the authenticated choice against the exact context and trusted credential.
pub fn verify_answer(
    document: &[u8],
    raw: &[u8],
    expected: &ExpectedAnswer,
) -> Result<AnswerFacts> {
    let decoded = decode_document(document, &expected.bounds)?;
    verify_decoded(document, decoded, raw, expected)
}

/// Verify the answer to a document that the calling revision has already validated.
pub(crate) fn verify_decoded(
    document: &[u8],
    (doc, terms): (Document, GrantTerms),
    raw: &[u8],
    expected: &ExpectedAnswer,
) -> Result<AnswerFacts> {
    let b = &expected.bounds;
    let key = expected.credential.as_ref().ok_or(Invalid)?;
    let answer = decode_answer(raw, b)?;
    if doc.context != expected.context
        || doc.expires_at <= expected.time
        || key.valid_from > expected.time
        || key.person != expected.person
        || key.credential_id != answer.credential_id
        || expected.nonce != answer.nonce
    {
        return Err(Invalid);
    }
    for value in [expected.time, key.valid_from] {
        validate_magnitude(value, b)?;
    }
    if let ValidityUpperBound::Bounded(end) = key.valid_before {
        validate_magnitude(end, b)?;
        if expected.time >= end {
            return Err(Invalid);
        }
    }
    for value in [&expected.person, &expected.rp_id, &expected.origin] {
        identifier(value, b)?;
    }
    match expected.separation.as_str() {
        "not_required" => {}
        "required"
            if doc
                .initiator
                .as_deref()
                .is_some_and(|value| value != expected.person)
                && doc.requester != expected.person => {}
        _ => return Err(Invalid),
    }
    let digest = hash(DOC_DOMAIN, document);
    let raw_challenge = challenge(
        &Challenge {
            document_digest: digest.to_vec(),
            nonce: expected.nonce.clone(),
            case_id: expected.case_id.clone(),
            revision: expected.revision,
            slot: expected.slot.clone(),
            role: expected.role.clone(),
            action: expected.action.clone(),
        },
        b,
    )?;
    verify_client(&answer, &expected.origin, raw_challenge, b)?;
    let (counter, eligible, backed_up) =
        verify_authenticator(&key.public_key, &answer, &expected.rp_id)?;
    Ok(AnswerFacts {
        version: 1,
        document_digest: digest,
        context: doc.context,
        case_id: expected.case_id.clone(),
        revision: expected.revision,
        slot: expected.slot.clone(),
        role: expected.role.clone(),
        action: expected.action.clone(),
        nonce: answer.nonce,
        person: expected.person.clone(),
        credential_id: answer.credential_id,
        rp_id: expected.rp_id.clone(),
        origin: expected.origin.clone(),
        sign_count: counter,
        backup_eligible: eligible,
        backed_up,
        grant_id: terms.grant_id,
        trust: NotEvaluated,
    })
}
