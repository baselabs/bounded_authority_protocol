//! Canonical MCP tool-call parameters with separate raw credential carriage.
//! Preparation never evaluates authorization, replay, trust, or a tool effect.
use crate::detached_artifact::artifact_digest;
use crate::facts::NotEvaluated;
use crate::types::Credentials;
use crate::{Bounds, Invalid, JsonValue, Result};
use std::fmt;
mod schema;
const FORMAT: &str = "io.bounded-authority/mcp-tool-call";
const REVISION: &str = "2026-07-28";
const CARRIER: &str = "io.bounded-authority/capability-authorization";
const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const CLIENT_KEY: &str = "io.modelcontextprotocol/clientInfo";
const LOG_KEY: &str = "io.modelcontextprotocol/logLevel";
const FIXED_META: &[&str] = &[
    CARRIER,
    VERSION_KEY,
    CAPABILITIES_KEY,
    CLIENT_KEY,
    LOG_KEY,
    "progressToken",
];
// These names attempt to configure effect/context controls as unsigned transit.
const OVERRIDE_META: &[&str] = &[
    "name",
    "arguments",
    "projection",
    "format",
    "artifact_format",
    "authority",
    "skip-check",
];
/// Host-configured construction. Paths name declarations in this request only.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolCallContext {
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Required capabilities supplied as explicit profile context.
    pub required_capabilities: Vec<Vec<String>>,
    /// Transit metadata keys supplied as explicit profile context.
    pub transit_metadata_keys: Vec<String>,
}
impl fmt::Debug for ToolCallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ToolCallContext([REDACTED])")
    }
}
/// Bounded preparation output, never a credential accepted instead of raw bytes.
#[derive(Clone, PartialEq)]
pub struct PreparedToolCall {
    /// Artifact supplied as explicit profile context.
    pub artifact: Vec<u8>,
    /// Raw profile-domain digest of the exact artifact bytes.
    pub artifact_digest: [u8; 32],
    /// Immutable artifact projection-format identifier.
    pub artifact_format: String,
    /// Operation name binding the request.
    pub operation: String,
    /// Tagged, bounded arguments after host coercion.
    pub cast_arguments: JsonValue,
    /// Credentials supplied as explicit profile context.
    pub credentials: Credentials,
    /// Dispatch parameters supplied as explicit profile context.
    pub dispatch_parameters: JsonValue,
    /// Fixed marker describing which checks have been evaluated.
    pub verification: NotEvaluated,
}
impl fmt::Debug for PreparedToolCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedToolCall([REDACTED])")
    }
}
/// Validates received bytes, excludes only params._meta, and re-decodes the
/// canonical artifact so dispatch and typed request arguments name its bytes.
/// Every refusal is the value-free Invalid error.
pub fn prepare(raw: &[u8], context: &ToolCallContext, bounds: &Bounds) -> Result<PreparedToolCall> {
    validate_context(context, bounds)?;
    let frame = crate::json::json_decode(raw, bounds)?;
    // This binding-local walk includes excluded metadata and all member names.
    if !ijson_strings(&frame) {
        return Err(Invalid);
    }
    let object = schema::object(&frame).ok_or(Invalid)?;
    if object.len() != 4
        || !object
            .iter()
            .all(|(k, _)| matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params"))
        || schema::get(object, "jsonrpc") != Some(&JsonValue::String("2.0".into()))
        || schema::get(object, "method") != Some(&JsonValue::String("tools/call".into()))
        || !matches!(
            schema::get(object, "id"),
            Some(JsonValue::String(_) | JsonValue::Int(_))
        )
    {
        return Err(Invalid);
    }
    let params = schema::get(object, "params").ok_or(Invalid)?;
    let credentials = schema::validate_params(params, context, bounds)?;
    let original = schema::object(params).ok_or(Invalid)?;
    let metadata = schema::object(schema::get(original, "_meta").ok_or(Invalid)?).ok_or(Invalid)?;
    let capabilities = schema::get(metadata, CAPABILITIES_KEY).ok_or(Invalid)?;
    for path in &context.required_capabilities {
        let mut current = capabilities;
        for part in path {
            current = schema::get(schema::object(current).ok_or(Invalid)?, part).ok_or(Invalid)?;
        }
        // Presence is checked after the complete ClientCapabilities assertion.
        // The schema remains OPEN for custom declarations, including null/false;
        // terminal presence is sufficient and never an authority decision.
    }
    let dispatch = JsonValue::Object(
        original
            .iter()
            .filter(|(name, _)| name != "_meta")
            .cloned()
            .collect(),
    );
    let artifact = crate::jcs::jcs_encode(&dispatch, bounds)?;
    if artifact.len() as u64 > bounds.artifact_bytes() {
        return Err(Invalid);
    }
    let dispatch_parameters = crate::json::json_decode(&artifact, bounds)?;
    let canonical = schema::object(&dispatch_parameters).ok_or(Invalid)?;
    let cast_arguments = schema::get(canonical, "arguments")
        .cloned()
        .unwrap_or_else(|| JsonValue::Object(Vec::new()));
    // Apply the existing typed request bounds before any artifact hash. This
    // is the real shared P encoder, without computing a discarded request hash.
    let _ = crate::digest::canonical_request_preimage(&context.operation, &cast_arguments, bounds)?;
    let digest = artifact_digest(&artifact, bounds)?;
    Ok(PreparedToolCall {
        artifact,
        artifact_digest: digest,
        artifact_format: context.artifact_format.clone(),
        operation: context.operation.clone(),
        cast_arguments,
        credentials,
        dispatch_parameters,
        verification: NotEvaluated,
    })
}
fn validate_context(context: &ToolCallContext, bounds: &Bounds) -> Result<()> {
    if context.artifact_format != FORMAT {
        return Err(Invalid);
    }
    crate::digest::validate_operation_name(&context.operation, bounds)?;
    crate::digest::validate_operation_name(&context.artifact_format, bounds)?;
    if context.required_capabilities.len() as u64 > bounds.array_items()
        || context.transit_metadata_keys.len() > 16
        || context.transit_metadata_keys.len() as u64 > bounds.array_items()
    {
        return Err(Invalid);
    }
    for path in &context.required_capabilities {
        if path.is_empty() || path.len() as u64 > bounds.path_segments() {
            return Err(Invalid);
        }
        for part in path {
            if part.len() as u64 > bounds.key_bytes() {
                return Err(Invalid);
            }
        }
    }
    for key in &context.transit_metadata_keys {
        if key.len() as u64 > bounds.key_bytes()
            || !schema::meta_key(key, false)
            || FIXED_META.contains(&key.as_str())
            || OVERRIDE_META.contains(&key.as_str())
            || key
                .split_once('/')
                .is_some_and(|(prefix, _)| prefix.eq_ignore_ascii_case("io.bounded-authority"))
            || schema::reserved_prefix(key)
        {
            return Err(Invalid);
        }
    }
    Ok(())
}
fn ijson_strings(value: &JsonValue) -> bool {
    match value {
        JsonValue::String(text) => ijson_text(text),
        JsonValue::Array(values) => values.iter().all(ijson_strings),
        JsonValue::Object(members) => members
            .iter()
            .all(|(key, v)| ijson_text(key) && ijson_strings(v)),
        _ => true,
    }
}
fn ijson_text(text: &str) -> bool {
    text.chars().all(|c| {
        let p = u32::from(c);
        !(0xfdd0..=0xfdef).contains(&p) && p & 0xffff != 0xfffe && p & 0xffff != 0xffff
    })
}
