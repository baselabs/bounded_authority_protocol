//! Session-bounds attestations, lexical containment, and ordinary major-2 session proofs.
//! All trust, time, replay observations, and configuration are explicit inputs.
use crate::compact::signing_input_bytes;
use crate::content_assertion::{
    b64_string, build_produced, decode_segment, projected_compact_len, split_compact, take_digest,
    take_integer, validate_compact_size, validate_magnitude, validate_sibling_header,
};
use crate::facts::{EnvelopeFacts, NotEvaluated};
use crate::role_attestation::{validate_identifier, validate_kid};
use crate::signed_response::SignatureAndBinding;
use crate::types::{
    Credentials, ExpectedRequest, HistoricalPublicKey, NonceMode, ProducedSigningInput, ProofInput,
    SigningInput, SigningKind, TrustedIssuer, ValidityUpperBound,
};
use crate::{base64url_decode, jcs_encode, json_decode, Bounds, Invalid, JsonValue, Result};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const STATEMENT_TYP: &str = "ba+session-bounds";
const ACK_TYP: &str = "ba+enforcement-acknowledgment";
const SESSION_OPERATION: &str = "ba.acp.session.create";

/// Closed lexical policy; resource limits remain a separate Bounds value.
#[derive(Clone, PartialEq)]
pub struct SandboxBounds {
    /// File system roots supplied as explicit profile context.
    pub file_system_roots: Vec<JsonValue>,
    /// Command patterns supplied as explicit profile context.
    pub command_patterns: Vec<JsonValue>,
    /// Network destinations supplied as explicit profile context.
    pub network_destinations: Vec<String>,
    /// Publication supplied as explicit profile context.
    pub publication: Option<JsonValue>,
}
impl fmt::Debug for SandboxBounds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SandboxBounds<redacted>")
    }
}

/// Public-only statement producer input; the policy digest is computed.
#[derive(Clone, PartialEq)]
pub struct BoundsStatement {
    /// Issuer key id supplied as explicit profile context.
    pub issuer_key_id: String,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Build identity supplied as explicit profile context.
    pub build_identity: String,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Inclusive grant validity start in epoch seconds.
    pub not_before: i64,
    /// Exclusive grant validity end in epoch seconds.
    pub expires_at: i64,
    /// Decision id supplied as explicit profile context.
    pub decision_id: String,
    /// Sandbox bounds supplied as explicit profile context.
    pub sandbox_bounds: SandboxBounds,
}
impl fmt::Debug for BoundsStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoundsStatement<redacted>")
    }
}

/// Pinned issuer and explicit freshness context; seen nonces are never updated.
#[derive(Clone, PartialEq)]
pub struct ExpectedBoundsStatement {
    /// Trusted issuer supplied as explicit profile context.
    pub trusted_issuer: HistoricalPublicKey,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Build identity supplied as explicit profile context.
    pub build_identity: String,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: String,
    /// Decision id supplied as explicit profile context.
    pub decision_id: String,
    /// Recorded host evaluation time in epoch seconds.
    pub evaluation_time: i64,
    /// Clock skew supplied as explicit profile context.
    pub clock_skew: u64,
    /// Seen nonces supplied as explicit profile context.
    pub seen_nonces: Vec<String>,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}
impl fmt::Debug for ExpectedBoundsStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedBoundsStatement<redacted>")
    }
}

/// Complete effective roots and tool-server configuration.
#[derive(Clone, PartialEq)]
pub struct SessionContext {
    /// Working directory supplied as explicit profile context.
    pub working_directory: String,
    /// Roots supplied as explicit profile context.
    pub roots: Vec<JsonValue>,
    /// Tool servers supplied as explicit profile context.
    pub tool_servers: Vec<JsonValue>,
    /// Validated resource ceilings; callers may only tighten them.
    pub bounds: Bounds,
}
impl fmt::Debug for SessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionContext<redacted>")
    }
}

/// Canonical session arguments with both nonzero digests required.
#[derive(Clone, PartialEq)]
pub struct SessionIntent {
    /// Working directory supplied as explicit profile context.
    pub working_directory: String,
    /// Roots supplied as explicit profile context.
    pub roots: Vec<JsonValue>,
    /// Tool servers supplied as explicit profile context.
    pub tool_servers: Vec<JsonValue>,
    /// Bounds digest supplied as explicit profile context.
    pub bounds_digest: [u8; 32],
    /// Statement digest supplied as explicit profile context.
    pub statement_digest: [u8; 32],
}
impl fmt::Debug for SessionIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionIntent<redacted>")
    }
}

/// Public holder input for an ordinary challenged major-2 POST proof.
#[derive(Clone, PartialEq)]
pub struct SessionProof {
    /// Holder public key; private key material is never accepted.
    pub holder_public_key: [u8; 32],
    /// Grant compact supplied as explicit profile context.
    pub grant_compact: Vec<u8>,
    /// Signed holder-proof identifier.
    pub proof_id: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: String,
    /// Normalized expected HTTP request URI.
    pub target_uri: String,
    /// Intent supplied as explicit profile context.
    pub intent: SessionIntent,
}
impl fmt::Debug for SessionProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionProof<redacted>")
    }
}

/// Raw statement plus independently obtained statement and grant context.
#[derive(Clone, PartialEq)]
pub struct ExpectedSession {
    /// Trusted issuer supplied as explicit profile context.
    pub trusted_issuer: TrustedIssuer,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Normalized expected HTTP request URI.
    pub target_uri: String,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Maximum proof age in seconds.
    pub proof_max_age: u64,
    /// Intent supplied as explicit profile context.
    pub intent: SessionIntent,
    /// Bounds statement supplied as explicit profile context.
    pub bounds_statement: Vec<u8>,
    /// Statement context supplied as explicit profile context.
    pub statement_context: ExpectedBoundsStatement,
}
impl fmt::Debug for ExpectedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedSession<redacted>")
    }
}

/// Public host producer input; every member must name a closed mechanism.
#[derive(Clone, PartialEq)]
pub struct EnforcementAcknowledgment {
    /// Host key id supplied as explicit profile context.
    pub host_key_id: String,
    /// Bounds digest supplied as explicit profile context.
    pub bounds_digest: [u8; 32],
    /// Statement digest supplied as explicit profile context.
    pub statement_digest: [u8; 32],
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Session id supplied as explicit profile context.
    pub session_id: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Mechanisms supplied as explicit profile context.
    pub mechanisms: Vec<JsonValue>,
}
impl fmt::Debug for EnforcementAcknowledgment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnforcementAcknowledgment<redacted>")
    }
}

/// Pinned host key, actual returned session, and raw bounds statement.
#[derive(Clone, PartialEq)]
pub struct ExpectedAcknowledgment {
    /// Trusted host supplied as explicit profile context.
    pub trusted_host: HistoricalPublicKey,
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Session id supplied as explicit profile context.
    pub session_id: String,
    /// Bounds statement supplied as explicit profile context.
    pub bounds_statement: Vec<u8>,
    /// Statement context supplied as explicit profile context.
    pub statement_context: ExpectedBoundsStatement,
    /// Session context supplied as explicit profile context.
    pub session_context: SessionContext,
}
impl fmt::Debug for ExpectedAcknowledgment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedAcknowledgment<redacted>")
    }
}

/// Structural data with no claim of signature validity.
#[derive(Clone, PartialEq)]
pub struct DecodedBoundsStatement {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Issuer key id supplied as explicit profile context.
    pub issuer_key_id: String,
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Build identity supplied as explicit profile context.
    pub build_identity: String,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Inclusive grant validity start in epoch seconds.
    pub not_before: i64,
    /// Exclusive grant validity end in epoch seconds.
    pub expires_at: i64,
    /// Decision id supplied as explicit profile context.
    pub decision_id: String,
    /// Sandbox bounds supplied as explicit profile context.
    pub sandbox_bounds: SandboxBounds,
    /// Bounds digest supplied as explicit profile context.
    pub bounds_digest: [u8; 32],
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}
impl fmt::Debug for DecodedBoundsStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DecodedBoundsStatement<redacted>")
    }
}

/// Verified binding facts, not evidence of correct derivation or authorization.
#[derive(Clone, PartialEq)]
pub struct BoundsStatementFacts {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Issuer key id supplied as explicit profile context.
    pub issuer_key_id: String,
    /// Raw RFC 7638 issuer-public-key fingerprint.
    pub issuer_key_fingerprint: [u8; 32],
    /// Expected or signed issuer identifier.
    pub issuer: String,
    /// Expected audience identifier.
    pub audience: String,
    /// Build identity supplied as explicit profile context.
    pub build_identity: String,
    /// Optional signed nonce; diagnostic formatting redacts it.
    pub nonce: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Inclusive grant validity start in epoch seconds.
    pub not_before: i64,
    /// Exclusive grant validity end in epoch seconds.
    pub expires_at: i64,
    /// Decision id supplied as explicit profile context.
    pub decision_id: String,
    /// Sandbox bounds supplied as explicit profile context.
    pub sandbox_bounds: SandboxBounds,
    /// Bounds digest supplied as explicit profile context.
    pub bounds_digest: [u8; 32],
    /// Statement digest supplied as explicit profile context.
    pub statement_digest: [u8; 32],
    /// Fixed marker describing which checks have been evaluated.
    pub verification: SignatureAndBinding,
    /// Trust remains unevaluated by this pure verifier.
    pub trust: NotEvaluated,
}
impl fmt::Debug for BoundsStatementFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoundsStatementFacts<redacted>")
    }
}

/// Structural acknowledgment data; installation is not measured.
#[derive(Clone, PartialEq)]
pub struct DecodedEnforcementAcknowledgment {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Host key id supplied as explicit profile context.
    pub host_key_id: String,
    /// Bounds digest supplied as explicit profile context.
    pub bounds_digest: [u8; 32],
    /// Statement digest supplied as explicit profile context.
    pub statement_digest: [u8; 32],
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Session id supplied as explicit profile context.
    pub session_id: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Mechanisms supplied as explicit profile context.
    pub mechanisms: Vec<JsonValue>,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}
impl fmt::Debug for DecodedEnforcementAcknowledgment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DecodedEnforcementAcknowledgment<redacted>")
    }
}

/// A verified host claim, not an execution decision or installation measurement.
#[derive(Clone, PartialEq)]
pub struct EnforcementAcknowledgmentFacts {
    /// Contract-major or sibling-profile version.
    pub version: i64,
    /// Host key id supplied as explicit profile context.
    pub host_key_id: String,
    /// Host key fingerprint supplied as explicit profile context.
    pub host_key_fingerprint: [u8; 32],
    /// Bounds digest supplied as explicit profile context.
    pub bounds_digest: [u8; 32],
    /// Statement digest supplied as explicit profile context.
    pub statement_digest: [u8; 32],
    /// Invocation UUID binding the request.
    pub invocation_id: String,
    /// Session id supplied as explicit profile context.
    pub session_id: String,
    /// Signed issuance time in epoch seconds.
    pub issued_at: i64,
    /// Mechanisms supplied as explicit profile context.
    pub mechanisms: Vec<JsonValue>,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: SignatureAndBinding,
    /// Trust remains unevaluated by this pure verifier.
    pub trust: NotEvaluated,
}
impl fmt::Debug for EnforcementAcknowledgmentFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnforcementAcknowledgmentFacts<redacted>")
    }
}

fn require(condition: bool) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Invalid)
    }
}
fn object(value: &JsonValue, required: &[&str], optional: &[&str]) -> Result<()> {
    let JsonValue::Object(m) = value else {
        return Err(Invalid);
    };
    let mut seen = BTreeSet::new();
    for (k, _) in m {
        require(
            (required.contains(&k.as_str()) || optional.contains(&k.as_str()))
                && seen.insert(k.as_str()),
        )?;
    }
    require(required.iter().all(|k| seen.contains(k)))
}
fn get<'a>(value: &'a JsonValue, name: &str) -> Result<&'a JsonValue> {
    if let JsonValue::Object(m) = value {
        m.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or(Invalid)
    } else {
        Err(Invalid)
    }
}
fn optional<'a>(value: &'a JsonValue, name: &str) -> Option<&'a JsonValue> {
    get(value, name).ok()
}
fn string(value: &JsonValue) -> Result<&str> {
    if let JsonValue::String(s) = value {
        Ok(s)
    } else {
        Err(Invalid)
    }
}
fn array(value: &JsonValue) -> Result<&[JsonValue]> {
    if let JsonValue::Array(a) = value {
        Ok(a)
    } else {
        Err(Invalid)
    }
}
fn text(value: &str) -> JsonValue {
    JsonValue::String(value.into())
}
fn obj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}
fn bounded(value: &JsonValue, b: &Bounds) -> Result<()> {
    require(jcs_encode(value, b)?.len() as u64 <= b.json_bytes())
}
fn nonzero(value: &[u8; 32]) -> Result<()> {
    require(value.iter().any(|v| *v != 0))
}
fn digest(value: &JsonValue) -> Result<[u8; 32]> {
    let d = take_digest(Some(value))?;
    nonzero(&d)?;
    Ok(d)
}
fn nonce(value: &str, b: &Bounds) -> Result<()> {
    require(!value.is_empty() && value.len() as u64 <= b.nonce_bytes())
}
fn opaque_build(value: &str, b: &Bounds) -> Result<()> {
    require(!value.is_empty() && value.len() as u64 <= b.identifier_bytes())
}
fn path(value: &str, b: &Bounds) -> Result<()> {
    require(
        value.starts_with('/')
            && value.len() as u64 <= b.string_bytes()
            && !value
                .chars()
                .any(|c| c == '\\' || c <= '\u{1f}' || c == '\u{7f}'),
    )?;
    if value == "/" {
        return Ok(());
    }
    let segments: Vec<_> = value[1..].split('/').collect();
    require(
        segments.len() as u64 <= b.path_segments()
            && segments
                .iter()
                .all(|s| !s.is_empty() && *s != "." && *s != ".."),
    )
}
fn endpoint(value: &str, b: &Bounds) -> Result<()> {
    require(crate::uri_normalize(value, b)? == value && !value.contains('*'))?;
    let authority = value
        .strip_prefix("https://")
        .ok_or(Invalid)?
        .split('/')
        .next()
        .ok_or(Invalid)?;
    require(!(authority.starts_with("[v") || authority.starts_with('[') && authority.contains('%')))
}
fn argv(values: &JsonValue, pattern: bool, b: &Bounds) -> Result<()> {
    let values = array(values)?;
    require(values.len() as u64 <= b.array_items())?;
    for (i, v) in values.iter().enumerate() {
        match v {
            JsonValue::String(s) => {
                require(s.len() as u64 <= b.string_bytes() && !s.contains('\0'))?
            }
            _ if pattern && i + 1 == values.len() => {
                object(v, &["rest"], &[])?;
                require(get(v, "rest")? == &JsonValue::Bool(true))?;
            }
            _ => return Err(Invalid),
        }
    }
    Ok(())
}
fn roots(values: &[JsonValue], b: &Bounds) -> Result<Vec<JsonValue>> {
    require(values.len() as u64 <= b.array_items().min(64))?;
    let mut sorted = BTreeMap::new();
    for value in values {
        object(value, &["path", "mode"], &[])?;
        let p = string(get(value, "path")?)?;
        path(p, b)?;
        require(
            matches!(string(get(value, "mode")?)?, "read" | "write")
                && sorted.insert(p, value.clone()).is_none(),
        )?;
    }
    Ok(sorted.into_values().collect())
}
fn canonical_policy(policy: &SandboxBounds, b: &Bounds) -> Result<JsonValue> {
    let rs = roots(&policy.file_system_roots, b)?;
    let mut commands = BTreeMap::new();
    require(policy.command_patterns.len() as u64 <= b.array_items().min(64))?;
    for command in &policy.command_patterns {
        object(command, &["executable", "arguments"], &[])?;
        path(string(get(command, "executable")?)?, b)?;
        argv(get(command, "arguments")?, true, b)?;
        require(
            commands
                .insert(jcs_encode(command, b)?, command.clone())
                .is_none(),
        )?;
    }
    require(policy.network_destinations.len() as u64 <= b.array_items().min(64))?;
    let mut destinations = BTreeSet::new();
    for d in &policy.network_destinations {
        endpoint(d, b)?;
        require(destinations.insert(d.clone()))?;
    }
    if let Some(p) = &policy.publication {
        object(p, &["broker"], &[])?;
        endpoint(string(get(p, "broker")?)?, b)?;
    }
    let canonical = policy_value(&SandboxBounds {
        file_system_roots: rs,
        command_patterns: commands.into_values().collect(),
        network_destinations: destinations.into_iter().collect(),
        publication: policy.publication.clone(),
    });
    require(coverage(&canonical)?.len() as u64 <= b.array_items())?;
    bounded(&canonical, b)?;
    Ok(canonical)
}
fn policy_value(policy: &SandboxBounds) -> JsonValue {
    let mut value = obj(vec![
        (
            "file_system_roots",
            JsonValue::Array(policy.file_system_roots.clone()),
        ),
        (
            "command_patterns",
            JsonValue::Array(policy.command_patterns.clone()),
        ),
        (
            "network_destinations",
            JsonValue::Array(
                policy
                    .network_destinations
                    .iter()
                    .map(|s| text(s))
                    .collect(),
            ),
        ),
    ]);
    if let (Some(p), JsonValue::Object(m)) = (&policy.publication, &mut value) {
        m.push(("publication".into(), p.clone()));
    }
    value
}
fn policy_from_wire(value: &JsonValue, b: &Bounds) -> Result<SandboxBounds> {
    object(
        value,
        &[
            "file_system_roots",
            "command_patterns",
            "network_destinations",
        ],
        &["publication"],
    )?;
    let policy = SandboxBounds {
        file_system_roots: array(get(value, "file_system_roots")?)?.to_vec(),
        command_patterns: array(get(value, "command_patterns")?)?.to_vec(),
        network_destinations: array(get(value, "network_destinations")?)?
            .iter()
            .map(|v| string(v).map(str::to_owned))
            .collect::<Result<_>>()?,
        publication: optional(value, "publication").cloned(),
    };
    require(jcs_encode(&canonical_policy(&policy, b)?, b)? == jcs_encode(value, b)?)?;
    Ok(policy)
}
/// Canonical closed policy bytes; producer input list order is immaterial.
pub fn canonical_bounds(policy: &SandboxBounds, b: &Bounds) -> Result<Vec<u8>> {
    jcs_encode(&canonical_policy(policy, b)?, b)
}
/// Domain-separated, unsigned length-framed policy content digest.
pub fn bounds_digest(policy: &SandboxBounds, b: &Bounds) -> Result<[u8; 32]> {
    let bytes = canonical_bounds(policy, b)?;
    let mut hash = Sha256::new();
    hash.update(b"BAP-SESSION-BOUNDS\0BOUNDS\0");
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
    Ok(hash.finalize().into())
}
fn covers(root: &str, candidate: &str) -> bool {
    root == "/"
        || candidate == root
        || candidate
            .strip_prefix(root)
            .is_some_and(|tail| tail.starts_with('/'))
}
fn readable(roots: &[JsonValue], path: &str, mode: &str) -> bool {
    roots.iter().any(|r| {
        match (
            get(r, "path").and_then(string),
            get(r, "mode").and_then(string),
        ) {
            (Ok(p), Ok(m)) => covers(p, path) && (m == "write" || mode == "read"),
            _ => false,
        }
    })
}
fn context_value(
    directory: &str,
    requested: &[JsonValue],
    servers: &[JsonValue],
    b: &Bounds,
) -> Result<JsonValue> {
    path(directory, b)?;
    let rs = roots(requested, b)?;
    require(readable(&rs, directory, "read"))?;
    require(servers.len() as u64 <= b.array_items().min(64))?;
    let mut tools = BTreeMap::new();
    for server in servers {
        let name = string(get(server, "name")?)?;
        crate::permission_answer::opaque_identifier(name, b)?;
        if let Some(kind) = optional(server, "type") {
            object(server, &["type", "name", "url", "headers"], &[])?;
            require(
                matches!(string(kind)?, "http" | "sse")
                    && array(get(server, "headers")?)?.is_empty(),
            )?;
            endpoint(string(get(server, "url")?)?, b)?;
        } else {
            object(server, &["name", "command", "args", "env"], &[])?;
            path(string(get(server, "command")?)?, b)?;
            argv(get(server, "args")?, false, b)?;
            require(array(get(server, "env")?)?.is_empty())?;
        }
        require(tools.insert(name, server.clone()).is_none())?;
    }
    let canonical = obj(vec![
        ("working_directory", text(directory)),
        ("roots", JsonValue::Array(rs)),
        (
            "tool_servers",
            JsonValue::Array(tools.into_values().collect()),
        ),
    ]);
    bounded(&canonical, b)?;
    Ok(canonical)
}
fn command_matches(pattern: &JsonValue, server: &JsonValue) -> Result<bool> {
    if string(get(pattern, "executable")?)? != string(get(server, "command")?)? {
        return Ok(false);
    }
    let expected = array(get(pattern, "arguments")?)?;
    let actual = array(get(server, "args")?)?;
    let rest = matches!(expected.last(), Some(JsonValue::Object(_)));
    let exact = expected.len() - usize::from(rest);
    Ok(actual.len() >= exact
        && (rest || actual.len() == exact)
        && expected[..exact] == actual[..exact])
}
fn contains(policy: &JsonValue, context: &JsonValue) -> Result<bool> {
    let rs = array(get(policy, "file_system_roots")?)?;
    if !readable(rs, string(get(context, "working_directory")?)?, "read") {
        return Ok(false);
    }
    for root in array(get(context, "roots")?)? {
        if !readable(rs, string(get(root, "path")?)?, string(get(root, "mode")?)?) {
            return Ok(false);
        }
    }
    for server in array(get(context, "tool_servers")?)? {
        if optional(server, "type").is_some() {
            if !array(get(policy, "network_destinations")?)?.contains(get(server, "url")?) {
                return Ok(false);
            }
        } else {
            if !readable(rs, string(get(server, "command")?)?, "read") {
                return Ok(false);
            }
            let mut matched = false;
            for pattern in array(get(policy, "command_patterns")?)? {
                matched |= command_matches(pattern, server)?;
            }
            if !matched {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
/// Pure lexical containment; malformed inputs also return false.
pub fn within_bounds(policy: &SandboxBounds, context: &SessionContext) -> bool {
    (|| {
        let p = canonical_policy(policy, &context.bounds)?;
        let c = context_value(
            &context.working_directory,
            &context.roots,
            &context.tool_servers,
            &context.bounds,
        )?;
        contains(&p, &c)
    })()
    .unwrap_or(false)
}
/// Constructs all five required arguments, sorted by root path and tool name.
pub fn session_arguments(intent: &SessionIntent, b: &Bounds) -> Result<JsonValue> {
    nonzero(&intent.bounds_digest)?;
    nonzero(&intent.statement_digest)?;
    let mut value = context_value(
        &intent.working_directory,
        &intent.roots,
        &intent.tool_servers,
        b,
    )?;
    if let JsonValue::Object(m) = &mut value {
        m.push((
            "bounds_digest".into(),
            text(&b64_string(&intent.bounds_digest)?),
        ));
        m.push((
            "statement_digest".into(),
            text(&b64_string(&intent.statement_digest)?),
        ));
    }
    bounded(&value, b)?;
    Ok(value)
}

fn coverage(policy: &JsonValue) -> Result<BTreeMap<String, Vec<&'static str>>> {
    let mut out = BTreeMap::new();
    for (category, mechanism) in [
        ("file_system_roots", "filesystem-mediation"),
        ("command_patterns", "process-mediation"),
        ("network_destinations", "network-mediation"),
    ] {
        let values = array(get(policy, category)?)?;
        let mut choices = vec![mechanism];
        if values.is_empty() {
            choices.push("deny-all");
        }
        out.insert(format!("/{category}"), choices);
        for i in 0..values.len() {
            out.insert(format!("/{category}/{i}"), vec![mechanism]);
        }
    }
    if optional(policy, "publication").is_some() {
        out.insert("/publication".into(), vec!["publication-broker"]);
        out.insert("/publication/broker".into(), vec!["publication-broker"]);
    } else {
        out.insert("/publication".into(), vec!["deny-all"]);
    }
    Ok(out)
}
fn member(value: &str) -> Result<()> {
    if matches!(
        value,
        "/publication"
            | "/publication/broker"
            | "/file_system_roots"
            | "/command_patterns"
            | "/network_destinations"
    ) {
        return Ok(());
    }
    let (category, index) = value.rsplit_once('/').ok_or(Invalid)?;
    require(matches!(
        category,
        "/file_system_roots" | "/command_patterns" | "/network_destinations"
    ))?;
    require(
        !index.is_empty()
            && index.bytes().all(|c| c.is_ascii_digit())
            && (index == "0" || !index.starts_with('0')),
    )?;
    Ok(())
}
fn mechanisms(values: &[JsonValue], b: &Bounds, wire: bool) -> Result<Vec<JsonValue>> {
    require(values.len() as u64 <= b.array_items())?;
    let mut sorted = BTreeMap::new();
    for v in values {
        object(v, &["member", "mechanism"], &[])?;
        let path = string(get(v, "member")?)?;
        member(path)?;
        require(matches!(
            string(get(v, "mechanism")?)?,
            "filesystem-mediation"
                | "process-mediation"
                | "network-mediation"
                | "publication-broker"
                | "deny-all"
        ))?;
        require(sorted.insert(path, v.clone()).is_none())?;
    }
    let canonical: Vec<_> = sorted.into_values().collect();
    bounded(&JsonValue::Array(canonical.clone()), b)?;
    if wire {
        require(values == canonical)?;
    }
    Ok(canonical)
}
fn validate_key(key: &HistoricalPublicKey, b: &Bounds) -> Result<()> {
    validate_kid(&key.key_id, b)?;
    require(crate::acceptable_public_key(&key.public_key))?;
    validate_magnitude(key.valid_from, b)?;
    if let ValidityUpperBound::Bounded(end) = key.valid_before {
        validate_magnitude(end, b)?;
        require(end > key.valid_from)?;
    }
    Ok(())
}
fn key_time(key: &HistoricalPublicKey, time: i64) -> Result<()> {
    require(time >= key.valid_from)?;
    if let ValidityUpperBound::Bounded(end) = key.valid_before {
        require(time < end)?;
    }
    Ok(())
}
fn statement_context(x: &ExpectedBoundsStatement) -> Result<()> {
    let b = &x.bounds;
    validate_key(&x.trusted_issuer, b)?;
    for id in [&x.issuer, &x.audience, &x.decision_id] {
        validate_identifier(id, b)?;
    }
    opaque_build(&x.build_identity, b)?;
    nonce(&x.nonce, b)?;
    validate_magnitude(x.evaluation_time, b)?;
    require(x.clock_skew <= b.clock_skew())?;
    require(x.seen_nonces.len() as u64 <= b.array_items())?;
    let mut seen = BTreeSet::new();
    for n in &x.seen_nonces {
        nonce(n, b)?;
        require(seen.insert(n))?;
    }
    require(!seen.contains(&x.nonce))
}
fn header(key: &str, typ: &str, b: &Bounds) -> Result<JsonValue> {
    validate_kid(key, b)?;
    Ok(obj(vec![
        ("alg", text("EdDSA")),
        ("typ", text(typ)),
        ("kid", text(key)),
    ]))
}
fn parse_compact(compact: &[u8], typ: &str, b: &Bounds) -> Result<(String, JsonValue)> {
    validate_compact_size(compact.len(), b)?;
    let (h, p, s) = split_compact(compact, b)?;
    require(base64url_decode(s)?.len() == 64)?;
    let hraw = decode_segment(h, b)?;
    let praw = decode_segment(p, b)?;
    let hv = json_decode(&hraw, b)?;
    let pv = json_decode(&praw, b)?;
    let key = validate_sibling_header(&hv, &hraw, b, typ)?;
    require(jcs_encode(&pv, b)? == praw)?;
    Ok((key, pv))
}
fn verify_signature(compact: &[u8], key: &[u8; 32], b: &Bounds) -> Result<()> {
    let (h, p, s) = split_compact(compact, b)?;
    let sig: [u8; 64] = base64url_decode(s)?.try_into().map_err(|_| Invalid)?;
    crate::ed25519::verify(key, &signing_input_bytes(h, p), &sig)
}
fn assemble(
    input: &SigningInput,
    signature: &[u8; 64],
    kind: SigningKind,
    b: &Bounds,
) -> Result<Vec<u8>> {
    require(input.kind == kind && b.encoded_segment_bytes() >= 86)?;
    validate_compact_size(
        projected_compact_len(input.protected_segment.len(), input.payload_segment.len())?,
        b,
    )?;
    // Applying the encoding gate with R in both point positions checks R and S
    // without introducing a key or claiming signature validity.
    let r: [u8; 32] = signature[..32].try_into().map_err(|_| Invalid)?;
    require(crate::ed25519::strict_gate(signature, &r))?;
    let compact = crate::compact::compose_compact(input, signature)?;
    match kind {
        SigningKind::SessionBounds => {
            decode_bounds_statement(&compact, b)?;
        }
        SigningKind::EnforcementAcknowledgment => {
            decode_enforcement_acknowledgment(&compact, b)?;
        }
        _ => return Err(Invalid),
    }
    Ok(compact)
}
fn decode_statement(key: String, value: &JsonValue, b: &Bounds) -> Result<DecodedBoundsStatement> {
    object(
        value,
        &[
            "v",
            "iss",
            "aud",
            "build_identity",
            "nonce",
            "iat",
            "nbf",
            "exp",
            "decision_id",
            "bounds",
            "bounds_digest",
        ],
        &[],
    )?;
    require(get(value, "v")? == &JsonValue::Int(1))?;
    let issuer = string(get(value, "iss")?)?.to_owned();
    let audience = string(get(value, "aud")?)?.to_owned();
    let decision = string(get(value, "decision_id")?)?.to_owned();
    for id in [&issuer, &audience, &decision] {
        validate_identifier(id, b)?;
    }
    let build = string(get(value, "build_identity")?)?.to_owned();
    opaque_build(&build, b)?;
    let challenge = string(get(value, "nonce")?)?.to_owned();
    nonce(&challenge, b)?;
    let iat = take_integer(Some(get(value, "iat")?), b)?;
    let nbf = take_integer(Some(get(value, "nbf")?), b)?;
    let exp = take_integer(Some(get(value, "exp")?), b)?;
    require(iat < exp && nbf < exp)?;
    Ok(DecodedBoundsStatement {
        version: 1,
        issuer_key_id: key,
        issuer,
        audience,
        build_identity: build,
        nonce: challenge,
        issued_at: iat,
        not_before: nbf,
        expires_at: exp,
        decision_id: decision,
        sandbox_bounds: policy_from_wire(get(value, "bounds")?, b)?,
        bounds_digest: digest(get(value, "bounds_digest")?)?,
        verification: NotEvaluated,
    })
}
/// Produces canonical statement signing bytes and computes the policy digest.
pub fn bounds_statement_signing_input(
    value: &BoundsStatement,
    b: &Bounds,
) -> Result<ProducedSigningInput> {
    let h = header(&value.issuer_key_id, STATEMENT_TYP, b)?;
    let p = obj(vec![
        ("v", JsonValue::Int(1)),
        ("iss", text(&value.issuer)),
        ("aud", text(&value.audience)),
        ("build_identity", text(&value.build_identity)),
        ("nonce", text(&value.nonce)),
        ("iat", JsonValue::Int(value.issued_at)),
        ("nbf", JsonValue::Int(value.not_before)),
        ("exp", JsonValue::Int(value.expires_at)),
        ("decision_id", text(&value.decision_id)),
        ("bounds", canonical_policy(&value.sandbox_bounds, b)?),
        (
            "bounds_digest",
            text(&b64_string(&bounds_digest(&value.sandbox_bounds, b)?)?),
        ),
    ]);
    decode_statement(value.issuer_key_id.clone(), &p, b)?;
    build_produced(&h, &p, b)
}
/// Assembles only a session-bounds statement, preserving supplied signature bytes.
pub fn assemble_bounds_statement(
    input: &SigningInput,
    signature: &[u8; 64],
    b: Option<&Bounds>,
) -> Result<Vec<u8>> {
    assemble(
        input,
        signature,
        SigningKind::SessionBounds,
        &b.copied().unwrap_or_else(Bounds::maximum),
    )
}
/// Decodes structure only. The bounds digest binding is checked by the verifier.
pub fn decode_bounds_statement(compact: &[u8], b: &Bounds) -> Result<DecodedBoundsStatement> {
    let (key, p) = parse_compact(compact, STATEMENT_TYP, b)?;
    decode_statement(key, &p, b)
}
/// Verifies raw bytes, expected identities, time, observed replay state, and digest binding.
pub fn check_bounds_statement(
    compact: &[u8],
    x: &ExpectedBoundsStatement,
) -> Result<BoundsStatementFacts> {
    statement_context(x)?;
    let b = &x.bounds;
    let d = decode_bounds_statement(compact, b)?;
    require(
        d.issuer_key_id == x.trusted_issuer.key_id
            && d.issuer == x.issuer
            && d.audience == x.audience
            && d.build_identity == x.build_identity
            && d.nonce == x.nonce
            && d.decision_id == x.decision_id,
    )?;
    require(d.bounds_digest == bounds_digest(&d.sandbox_bounds, b)?)?;
    let upper = x.evaluation_time as i128 + x.clock_skew as i128;
    let lower = x.evaluation_time as i128 - x.clock_skew as i128;
    require(
        d.issued_at as i128 <= upper
            && d.not_before as i128 <= upper
            && d.expires_at as i128 > lower,
    )?;
    key_time(&x.trusted_issuer, d.issued_at)?;
    verify_signature(compact, &x.trusted_issuer.public_key, b)?;
    Ok(BoundsStatementFacts {
        version: 1,
        issuer_key_id: d.issuer_key_id,
        issuer_key_fingerprint: crate::thumbprint_raw(&x.trusted_issuer.public_key)?,
        issuer: d.issuer,
        audience: d.audience,
        build_identity: d.build_identity,
        nonce: d.nonce,
        issued_at: d.issued_at,
        not_before: d.not_before,
        expires_at: d.expires_at,
        decision_id: d.decision_id,
        sandbox_bounds: d.sandbox_bounds,
        bounds_digest: d.bounds_digest,
        statement_digest: Sha256::digest(compact).into(),
        verification: SignatureAndBinding,
        trust: NotEvaluated,
    })
}
fn decode_ack(
    key: String,
    value: &JsonValue,
    b: &Bounds,
) -> Result<DecodedEnforcementAcknowledgment> {
    object(
        value,
        &[
            "v",
            "bounds_digest",
            "statement_digest",
            "ba_inv",
            "session_id",
            "iat",
            "mechanisms",
        ],
        &[],
    )?;
    require(get(value, "v")? == &JsonValue::Int(1))?;
    let invocation = string(get(value, "ba_inv")?)?.to_owned();
    crate::v2::validate_uuid(&invocation)?;
    let session = string(get(value, "session_id")?)?.to_owned();
    crate::permission_answer::opaque_identifier(&session, b)?;
    Ok(DecodedEnforcementAcknowledgment {
        version: 1,
        host_key_id: key,
        bounds_digest: digest(get(value, "bounds_digest")?)?,
        statement_digest: digest(get(value, "statement_digest")?)?,
        invocation_id: invocation,
        session_id: session,
        issued_at: take_integer(Some(get(value, "iat")?), b)?,
        mechanisms: mechanisms(array(get(value, "mechanisms")?)?, b, true)?,
        verification: NotEvaluated,
    })
}
/// Produces the closed host acknowledgment, canonicalizing the member order.
pub fn enforcement_acknowledgment_signing_input(
    value: &EnforcementAcknowledgment,
    b: &Bounds,
) -> Result<ProducedSigningInput> {
    let h = header(&value.host_key_id, ACK_TYP, b)?;
    let p = obj(vec![
        ("v", JsonValue::Int(1)),
        ("bounds_digest", text(&b64_string(&value.bounds_digest)?)),
        (
            "statement_digest",
            text(&b64_string(&value.statement_digest)?),
        ),
        ("ba_inv", text(&value.invocation_id)),
        ("session_id", text(&value.session_id)),
        ("iat", JsonValue::Int(value.issued_at)),
        (
            "mechanisms",
            JsonValue::Array(mechanisms(&value.mechanisms, b, false)?),
        ),
    ]);
    decode_ack(value.host_key_id.clone(), &p, b)?;
    build_produced(&h, &p, b)
}
/// Assembles only a host enforcement acknowledgment.
pub fn assemble_enforcement_acknowledgment(
    input: &SigningInput,
    signature: &[u8; 64],
    b: Option<&Bounds>,
) -> Result<Vec<u8>> {
    assemble(
        input,
        signature,
        SigningKind::EnforcementAcknowledgment,
        &b.copied().unwrap_or_else(Bounds::maximum),
    )
}
/// Decodes structure only. Coverage and mechanism applicability require the statement.
pub fn decode_enforcement_acknowledgment(
    compact: &[u8],
    b: &Bounds,
) -> Result<DecodedEnforcementAcknowledgment> {
    let (key, p) = parse_compact(compact, ACK_TYP, b)?;
    decode_ack(key, &p, b)
}
/// Re-verifies the raw statement, containment, exact coverage, and the pinned host signature.
pub fn check_enforcement_acknowledgment(
    compact: &[u8],
    x: &ExpectedAcknowledgment,
) -> Result<EnforcementAcknowledgmentFacts> {
    let b = &x.statement_context.bounds;
    validate_key(&x.trusted_host, b)?;
    crate::v2::validate_uuid(&x.invocation_id)?;
    crate::permission_answer::opaque_identifier(&x.session_id, b)?;
    let statement = check_bounds_statement(&x.bounds_statement, &x.statement_context)?;
    let policy = canonical_policy(&statement.sandbox_bounds, b)?;
    // Bounds is already a validated, tighten-only value. Statement limits govern this check.
    let c = context_value(
        &x.session_context.working_directory,
        &x.session_context.roots,
        &x.session_context.tool_servers,
        b,
    )?;
    require(contains(&policy, &c)?)?;
    let d = decode_enforcement_acknowledgment(compact, b)?;
    require(
        d.host_key_id == x.trusted_host.key_id
            && d.bounds_digest == statement.bounds_digest
            && d.statement_digest == statement.statement_digest
            && d.invocation_id == x.invocation_id
            && d.session_id == x.session_id,
    )?;
    let wanted = coverage(&policy)?;
    require(wanted.len() == d.mechanisms.len())?;
    for entry in &d.mechanisms {
        let path = string(get(entry, "member")?)?;
        let mechanism = string(get(entry, "mechanism")?)?;
        require(
            wanted
                .get(path)
                .is_some_and(|choices| choices.contains(&mechanism)),
        )?;
    }
    key_time(&x.trusted_host, d.issued_at)?;
    verify_signature(compact, &x.trusted_host.public_key, b)?;
    Ok(EnforcementAcknowledgmentFacts {
        version: 1,
        host_key_id: d.host_key_id,
        host_key_fingerprint: crate::thumbprint_raw(&x.trusted_host.public_key)?,
        bounds_digest: d.bounds_digest,
        statement_digest: d.statement_digest,
        invocation_id: d.invocation_id,
        session_id: d.session_id,
        issued_at: d.issued_at,
        mechanisms: d.mechanisms,
        verification: SignatureAndBinding,
        trust: NotEvaluated,
    })
}
/// Produces an ordinary major-2 proof with POST, fixed session operation, and required nonce.
pub fn session_proof_signing_input(
    value: &SessionProof,
    b: &Bounds,
) -> Result<ProducedSigningInput> {
    nonce(&value.nonce, b)?;
    crate::v2::decode_grant(&value.grant_compact, b)?;
    let base = crate::v2::proof_signing_input(
        &ProofInput {
            holder_public_key: value.holder_public_key,
            grant_compact: value.grant_compact.clone(),
            proof_id: value.proof_id.clone(),
            invocation_id: value.invocation_id.clone(),
            issued_at: value.issued_at,
            method: "POST".into(),
            target_uri: value.target_uri.clone(),
            operation: SESSION_OPERATION.into(),
            cast_arguments: session_arguments(&value.intent, b)?,
        },
        b,
    )?;
    let h = json_decode(&decode_segment(&base.protected_segment, b)?, b)?;
    let mut p = json_decode(&decode_segment(&base.payload_segment, b)?, b)?;
    if let JsonValue::Object(m) = &mut p {
        m.push(("nonce".into(), text(&value.nonce)));
    }
    build_produced(&h, &p, b)
}
/// Reconstructs the exact ordinary major-2 context after checking the raw statement.
pub fn check_session_proof(
    credentials: &Credentials,
    x: &ExpectedSession,
) -> Result<EnvelopeFacts> {
    let sx = &x.statement_context;
    let b = &sx.bounds;
    let statement = check_bounds_statement(&x.bounds_statement, sx)?;
    let args = session_arguments(&x.intent, b)?;
    require(
        x.intent.bounds_digest == statement.bounds_digest
            && x.intent.statement_digest == statement.statement_digest,
    )?;
    let c = context_value(
        &x.intent.working_directory,
        &x.intent.roots,
        &x.intent.tool_servers,
        b,
    )?;
    require(contains(
        &canonical_policy(&statement.sandbox_bounds, b)?,
        &c,
    )?)?;
    crate::v2::check_envelope(
        credentials,
        &ExpectedRequest {
            issuer: x.issuer.clone(),
            audience: x.audience.clone(),
            evaluation_time: sx.evaluation_time,
            skew: sx.clock_skew,
            bounds: *b,
            method: "POST".into(),
            target_uri: x.target_uri.clone(),
            invocation_id: x.invocation_id.clone(),
            operation: SESSION_OPERATION.into(),
            cast_arguments: args,
            proof_max_age: x.proof_max_age,
            nonce_mode: NonceMode::Required(statement.nonce),
            trusted_issuer: x.trusted_issuer.clone(),
        },
    )
}
