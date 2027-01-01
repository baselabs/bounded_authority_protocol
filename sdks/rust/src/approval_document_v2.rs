//! Approval documents, revision 2: an exact grant with the digest of the host's own terms.
//!
//! [`approval_document`] supplies the values that are the same in both revisions: grant payloads,
//! invocation digests, challenges and answer encoding.

use crate::approval_document::{
    self, b64, canonical, closed, decode_members, digest_value, document_members, field, hash,
    nonzero, object, GrantTerms, DOC_DOMAIN, MEMBERS,
};
use crate::error::{Invalid, Result};
use crate::types::SigningInput;
use crate::{effect_statement, jcs_encode, Bounds};
use std::fmt;

const TERMS: &str = "terms_digest";

/// An approval document and the digest of the host's terms.
#[derive(Clone, PartialEq, Eq)]
pub struct Document {
    /// The values that both revisions share.
    pub document: approval_document::Document,
    /// Digest of the host's terms.
    pub terms_digest: [u8; 32],
}

/// Expected answer context and the digest of the host's own stored terms.
#[derive(Clone)]
pub struct ExpectedAnswer {
    /// The context and credential that both revisions share.
    pub answer: approval_document::ExpectedAnswer,
    /// Digest the host computes from its own stored terms, as raw bytes.
    pub terms_digest: Vec<u8>,
}

/// Authenticated choice and the terms digest that it covers.
#[derive(Clone, PartialEq, Eq)]
pub struct AnswerFacts {
    /// The facts that both revisions share, with `version` 2.
    pub answer: approval_document::AnswerFacts,
    /// Terms digest in the approved document.
    pub terms_digest: [u8; 32],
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
redact!(Document, ExpectedAnswer, AnswerFacts);

type Shared = (approval_document::Document, GrantTerms);

fn decode_document(raw: &[u8], bounds: &Bounds) -> Result<(Shared, [u8; 32])> {
    let value = canonical(raw, bounds)?;
    let names: Vec<&str> = MEMBERS.into_iter().chain([TERMS]).collect();
    let fields = closed(&value, &names)?;
    let terms_digest = digest_value(field(fields, TERMS)?)?;
    Ok((decode_members(fields, 2, bounds)?, terms_digest))
}

/// Encode a document around its exact grant payload and the host's terms digest.
pub fn encode(value: &Document, bounds: &Bounds) -> Result<Vec<u8>> {
    let terms_digest = b64(&nonzero(&value.terms_digest)?)?;
    let members = document_members(&value.document, 2, bounds)?;
    let value = object(members.into_iter().chain([(TERMS, terms_digest)]));
    let bytes = jcs_encode(&value, bounds)?;
    decode_document(&bytes, bounds)?;
    Ok(bytes)
}

/// Decode closed, canonical revision 2 bytes.
pub fn decode(raw: &[u8], bounds: &Bounds) -> Result<Document> {
    let ((document, _), terms_digest) = decode_document(raw, bounds)?;
    Ok(Document {
        document,
        terms_digest,
    })
}

/// Decode and return the terms of the exact grant proposed in the document.
pub fn decode_grant(raw: &[u8], bounds: &Bounds) -> Result<GrantTerms> {
    let ((_, terms), _) = decode_document(raw, bounds)?;
    Ok(terms)
}

/// Hash the exact validated revision 2 bytes.
pub fn digest(raw: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {
    decode_document(raw, bounds)?;
    Ok(hash(DOC_DOMAIN, raw))
}

/// Verify the authenticated choice and require the caller's terms digest.
pub fn verify_answer(
    document: &[u8],
    raw: &[u8],
    expected: &ExpectedAnswer,
) -> Result<AnswerFacts> {
    let (decoded, terms_digest) = decode_document(document, &expected.answer.bounds)?;
    if nonzero(&expected.terms_digest)? != terms_digest {
        return Err(Invalid);
    }
    let mut answer = approval_document::verify_decoded(document, decoded, raw, &expected.answer)?;
    answer.version = 2;
    Ok(AnswerFacts {
        answer,
        terms_digest,
    })
}

/// Build a standard JWS signing input when the document carries the caller's terms digest.
pub fn grant_signing_input(
    raw: &[u8],
    terms_digest: &[u8],
    key_id: &str,
    bounds: &Bounds,
) -> Result<SigningInput> {
    let ((document, terms), approved) = decode_document(raw, bounds)?;
    if nonzero(terms_digest)? != approved {
        return Err(Invalid);
    }
    approval_document::signing_input(&document, &terms, key_id, bounds)
}

/// Verify an effect statement with a revision 2 document and trusted attestor.
pub fn verify_effect_statement(
    document: &[u8],
    assertion: &[u8],
    content: &[u8],
    expected: &effect_statement::Expected,
) -> Result<effect_statement::Facts> {
    let (decoded, _) = decode_document(document, &expected.bounds)?;
    effect_statement::verify_decoded(document, decoded, assertion, content, expected)
}
