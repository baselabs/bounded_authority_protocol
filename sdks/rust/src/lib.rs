//! Bounded proof-of-possession authority verification: contract-majors 1 and 2
//! (Ed25519), contract-major 3 (ES256), the local-loopback HTTP proof profile,
//! the role-attestation, content-assertion, action-approval, detached-artifact,
//! signed-response, and budget-window profiles.
//!
//! Pure, deterministic, fail-closed implementation of `spec/bap-v1.md`,
//! `spec/bap-v2.md`, `spec/bap-v3.md`, and the sibling profile specifications,
//! checked against the certified conformance corpora. Contract-major 1 is
//! re-exported at the crate root; [`v2`] and [`v3`] hold the other majors.
//! **Verification is not authority**: a successful result proves only that
//! caller-supplied bytes satisfy caller-supplied trusted inputs and expected
//! context. It never selects keys, reserves replay, grants execution, or
//! overrides a host policy.
//!
//! Protocol facades return [`Result<T>`](crate::Result), the
//! Rust spelling of `{:ok, value}` / `{:error, :invalid}`. There is exactly one
//! error shape ([`Invalid`]); the protocol forbids variants. A few functions
//! cannot fail and return plain values (`verify_strict`, `acceptable_public_key`,
//! and `torsion_free` return `bool`; `base64url_encode` returns bytes).
//! The candidate [action_approval] facade exposes closed, value-free diagnostics
//! for the host; its presenter result uses the same [Invalid] error.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod action_approval;
pub mod approval_document;
pub mod approval_document_v2;
pub mod approval_record;
pub mod base64url;
pub mod bounds;
pub mod budget_assertion;
pub mod budget_window;
pub mod content_assertion;
pub mod content_assertion_es256;
pub mod detached_artifact;
pub mod effect_statement;
pub mod error;
pub mod facts;
mod inspect;
pub mod jcs;
pub mod json;
pub mod jwk;
pub mod offline_grant;
pub mod permission_answer;
pub mod query_projection;
pub mod role_attestation;
pub mod role_attestation_es256;
pub mod session_bounds;
pub mod signed_response;
pub mod tool_call_artifact;
pub mod types;
pub mod uri;
pub mod v1;
pub mod v2;
pub mod v3;

// `compact`, `digest`, `ed25519`, `es256`, and `selector` are internal mechanics behind
// the facades (spec/bap-v1.md §lines 329–330 names only `jcs`/`jwk`/`uri`/
// `base64url`/`bounds`/`json` as public primitives, and notes that request-
// digest, selector, and compact-JWS composition mechanics "remain internal
// implementation behind the supported facade; their modules are not additional
// stable facade contracts"). The MODULES are `pub(crate)` so the facades can
// call them; they are intentionally NOT re-exported as module contracts and do
// not widen the 0.1.0 public module surface. `assemble_compact` is `pub fn` so
// the facade can `pub use` re-export it, but the module itself stays
// internal. All five are wired by the v1/v2/v3 facade call chains.
//
// One distinction the line-329 note draws: request-digest, selector, and
// compact-JWS MODULES are not additional stable facade contracts, BUT
// `request_digest/3` IS named in the 17-function public verification contract
// (spec/bap-v1.md line 304). So the `digest` MODULE stays `pub(crate)` while
// its `request_digest` FUNCTION is re-exported at the crate root as a public
// facade entry point (the conformance runner dispatches the 9-case
// `request_digest` corpus through this public re-export). `selector` and
// `compact` have no equivalently-named facade function and stay fully internal.
pub(crate) mod compact;
pub(crate) mod digest;
pub(crate) mod ed25519;
pub(crate) mod es256;
pub(crate) mod selector;

// Facade A/B/C/D re-exports: the public v1 entry points reachable
// at the crate root. `assemble_compact` is re-exported from the `v1` facade
// (compose + per-kind content validation); the pure composer lives internal to
// `compact`. `request_digest` is re-exported from the internal `digest` MODULE
// (the function is public (spec/bap-v1.md line 304) even though the module is
// not a stable facade contract: line 329).
//
// The v2 and v3 facades keep their entry points on the `v2`/`v3` modules
// (`v2::verify_grant`, `v3::verify_grant`, etc.): the majors expose
// same-named functions with byte-distinct contracts, so a root-level
// re-export set would collide; the module path IS the major namespace.
pub use budget_window::{
    allotment_headroom, assemble_budget_window_compact, budget_window_digest,
    budget_window_equivocation, budget_window_grant_digest, budget_window_signing_input,
    decode_budget_window, verify_budget_window, verify_budget_window_successor, BudgetWindowClaims,
    BudgetWindowFacts, BudgetWindowInput, DecodedBudgetWindow, Exceeded, ExpectedBudgetWindow,
};
pub use content_assertion::{
    assemble_content_assertion_compact, assertion_digest, assertion_signing_input, content_digest,
    decode_content_assertion, verify_content_assertion, verify_content_assertion_successor,
    ContentAssertionFacts, ContentAssertionInput, DecodedContentAssertion,
    ExpectedContentAssertion, Succession,
};
pub use digest::request_digest;
pub use ed25519::{acceptable_public_key, torsion_free, verify_strict};
pub use role_attestation::{
    assemble_attestation_compact, attestation_signing_input, decode_attestation, verify_attestation,
};
pub use signed_response::{
    assemble_signed_response_compact, body_digest, decode_signed_response, response_digest,
    response_signing_input, verify_signed_response, DecodedSignedResponse, ExpectedSignedResponse,
    SignatureAndBinding, SignedResponseFacts, SignedResponseInput,
};
pub use v1::assemble_compact;
pub use v1::{
    assemble_local_loopback_http_compact, boundary_anchor_signing_input, check_chain,
    check_envelope, check_local_loopback_http_envelope, decode_grant,
    decode_local_loopback_http_proof, decode_proof, encode_anchored_export,
    encode_consumption_entry, grant_signing_input, key_transition_signing_input,
    local_loopback_http_proof_signing_input, proof_signing_input, untrusted_key_locator,
    verify_anchored_export, verify_grant, verify_historical_anchor, verify_key_transition,
};

pub use base64url::{base64url_decode, base64url_encode};
pub use bounds::Bounds;
pub use error::{Invalid, Result};
pub use jcs::jcs_encode;
pub use json::{json_decode, JsonValue};
pub use jwk::{
    jwk_decode_public, jwk_encode_public, public_key_thumbprint_raw, thumbprint,
    thumbprint_preimage, thumbprint_raw,
};
pub use uri::{local_loopback_http_uri_normalize, uri_normalize};
pub use v1::{require_bounds_equal, resolve_bounds};

/// Runs the README's Rust blocks as doctests, so its quickstart cannot drift from the API.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

pub mod consumption_record;

pub mod delegation;
