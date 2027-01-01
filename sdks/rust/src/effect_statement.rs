//! Effect statements bound to a canonical approval document.

use crate::{
    approval_document::{
        self, b64, canonical, closed, digest_value, field, hash, identifier, integer, nonzero,
        object, payload, string, Document, Form, GrantTerms, DOC_DOMAIN,
    },
    content_assertion::{
        assertion_digest, content_digest, verify_content_assertion, ExpectedContentAssertion,
    },
    error::{Invalid, Result},
    facts::NotEvaluated,
    jcs_encode,
    types::HistoricalPublicKey,
    Bounds, JsonValue as J,
};
use sha2::{Digest, Sha256};
use std::fmt;

const PROFILE: &str = "io.bounded-authority/effect-statement";

/// A request digest bound by a signed effect.
#[derive(Clone, PartialEq, Eq)]
pub enum Request {
    /// A digest of the one approved invocation.
    Invocation([u8; 32]),
    /// A digest of the exact standing grant.
    Grant([u8; 32]),
}

/// The application statement content.
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    /// Application that describes the effect.
    pub application: String,
    /// Grant operation.
    pub operation: String,
    /// Bound invocation or grant digest.
    pub request: Request,
    /// Target ID and immutable target version.
    pub target: (String, String),
    /// Optional precondition digest.
    pub preconditions: Option<[u8; 32]>,
    /// Expected statement purpose.
    pub purpose: String,
    /// Effect text for display.
    pub effect: String,
}

/// Caller-supplied context and attestor for the statement.
#[derive(Clone)]
pub struct Expected {
    /// Expected approval document digest.
    pub document_digest: Vec<u8>,
    /// Trusted attestor selected by the caller.
    pub attestor: HistoricalPublicKey,
    /// Expected issuer.
    pub issuer: String,
    /// Expected audience.
    pub audience: String,
    /// Expected purpose.
    pub purpose: String,
    /// Explicit verification time.
    pub time: i64,
    /// Tightening bounds.
    pub bounds: Bounds,
}

/// Verified effect text and its document bindings.
#[derive(Clone, PartialEq, Eq)]
pub struct Facts {
    /// Statement content revision.
    pub version: i64,
    /// Digest of the exact assertion bytes.
    pub assertion_digest: [u8; 32],
    /// Approval document digest.
    pub document_digest: [u8; 32],
    /// Matched attestor key ID.
    pub attestor_key_id: String,
    /// Verified application.
    pub application: String,
    /// Verified operation.
    pub operation: String,
    /// Verified request binding.
    pub request: Request,
    /// Target ID and version.
    pub target: (String, String),
    /// Optional precondition digest.
    pub preconditions: Option<[u8; 32]>,
    /// Matched purpose.
    pub purpose: String,
    /// Effect text for display.
    pub effect: String,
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
redact!(Statement, Request, Expected, Facts);

/// Hash the canonical payload of the standing grant.
pub fn grant_digest(grant: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    payload(&canonical(grant, bounds)?, bounds)?;
    Ok(hash_grant(grant))
}

fn hash_grant(grant: &[u8]) -> [u8; 32] {
    hash(b"BAP-EFFECT-STATEMENT\0GRANT\0", grant)
}

/// Return the profile digest to bind inside the content assertion.
pub fn profile_digest() -> [u8; 32] {
    Sha256::digest(PROFILE.as_bytes()).into()
}

/// Decode canonical statement content.
pub fn decode(content: &[u8], bounds: &Bounds) -> Result<Statement> {
    let value = canonical(content, bounds)?;
    let f = closed(
        &value,
        &[
            "v",
            "profile",
            "application",
            "operation",
            "request",
            "target",
            "preconditions",
            "purpose",
            "effect",
        ],
    )?;
    if integer(field(f, "v")?)? != 1 || string(field(f, "profile")?)? != PROFILE {
        return Err(Invalid);
    }
    let application = string(field(f, "application")?)?;
    let operation = string(field(f, "operation")?)?;
    let purpose = string(field(f, "purpose")?)?;
    let effect = string(field(f, "effect")?)?;
    for id in [application, purpose] {
        identifier(id, bounds)?;
    }
    if operation.is_empty()
        || operation.len() as u64 > bounds.operation_bytes()
        || operation.bytes().any(|value| !(32..=126).contains(&value))
        || effect.is_empty()
    {
        return Err(Invalid);
    }
    let target = closed(field(f, "target")?, &["id", "version"])?;
    let id = string(field(target, "id")?)?;
    let version = string(field(target, "version")?)?;
    for value in [id, version] {
        identifier(value, bounds)?;
    }
    let request = closed(field(f, "request")?, &["kind", "digest"])?;
    let request_digest = digest_value(field(request, "digest")?)?;
    let request = match string(field(request, "kind")?)? {
        "invocation" => Request::Invocation(request_digest),
        "grant" => Request::Grant(request_digest),
        _ => return Err(Invalid),
    };
    let preconditions = match field(f, "preconditions")? {
        J::Null => None,
        value => Some(digest_value(value)?),
    };
    Ok(Statement {
        application: application.into(),
        operation: operation.into(),
        purpose: purpose.into(),
        effect: effect.into(),
        request,
        target: (id.into(), version.into()),
        preconditions,
    })
}

/// Encode the exact content to be bound by a content assertion.
pub fn encode(value: &Statement, bounds: &Bounds) -> Result<Vec<u8>> {
    let (kind, digest) = match value.request {
        Request::Invocation(digest) => ("invocation", digest),
        Request::Grant(digest) => ("grant", digest),
    };
    let content = object([
        ("v", J::Int(1)),
        ("profile", J::String(PROFILE.into())),
        ("application", J::String(value.application.clone())),
        ("operation", J::String(value.operation.clone())),
        ("purpose", J::String(value.purpose.clone())),
        ("effect", J::String(value.effect.clone())),
        (
            "request",
            object([("kind", J::String(kind.into())), ("digest", b64(&digest)?)]),
        ),
        (
            "target",
            object([
                ("id", J::String(value.target.0.clone())),
                ("version", J::String(value.target.1.clone())),
            ]),
        ),
        (
            "preconditions",
            match value.preconditions {
                Some(digest) => b64(&digest)?,
                None => J::Null,
            },
        ),
    ]);
    let bytes = jcs_encode(&content, bounds)?;
    decode(&bytes, bounds)?;
    Ok(bytes)
}

/// Verify the statement with the expected approval document and trusted attestor.
pub fn verify(
    document: &[u8],
    assertion: &[u8],
    content: &[u8],
    expected: &Expected,
) -> Result<Facts> {
    let decoded = approval_document::decode_document(document, &expected.bounds)?;
    verify_decoded(document, decoded, assertion, content, expected)
}

/// Verify a statement against a document that the calling revision has already validated.
pub(crate) fn verify_decoded(
    document: &[u8],
    (doc, grant): (Document, GrantTerms),
    assertion: &[u8],
    content: &[u8],
    expected: &Expected,
) -> Result<Facts> {
    let bounds = &expected.bounds;
    let digest = hash(DOC_DOMAIN, document);
    if digest != nonzero(&expected.document_digest)? {
        return Err(Invalid);
    }
    let statement = decode(content, bounds)?;
    let request = match doc.form {
        Form::OneOperation(digest) => Request::Invocation(digest),
        Form::Standing(_) => Request::Grant(hash_grant(&doc.grant)),
    };
    if statement.application != doc.context.application
        || statement.purpose != expected.purpose
        || statement.request != request
    {
        return Err(Invalid);
    }
    let assertion_digest = assertion_digest(assertion, bounds)?;
    if !doc.effects.iter().any(|effect| {
        effect.operation == statement.operation && effect.statement == Some(assertion_digest)
    }) {
        return Err(Invalid);
    }
    let signed = verify_content_assertion(
        assertion,
        &ExpectedContentAssertion {
            attestor: expected.attestor.clone(),
            issuer: expected.issuer.clone(),
            audience: expected.audience.clone(),
            subject: grant.grant_id,
            profile: PROFILE.into(),
            profile_digest: profile_digest(),
            content_digest: content_digest(content, bounds)?,
            now: expected.time,
            bounds: *bounds,
        },
    )?;
    Ok(Facts {
        version: 1,
        assertion_digest,
        document_digest: digest,
        attestor_key_id: signed.attestor_key_id,
        application: statement.application,
        operation: statement.operation,
        request: statement.request,
        target: statement.target,
        preconditions: statement.preconditions,
        purpose: statement.purpose,
        effect: statement.effect,
        trust: NotEvaluated,
    })
}
