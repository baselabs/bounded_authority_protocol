//! Pinned MCP CallToolRequestParams closure, hand-written structural assertions.
//! Source: official dae694f61a31f7a3ec2af3aff709e11f70f61e48 schema,
//! SHA-256 ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203.
//! The 29 reachable definitions share this one private owner. OPEN objects
//! retain extra bounded data. Format annotations do not become extra parsers.
use super::{
    ToolCallContext, CAPABILITIES_KEY, CARRIER, CLIENT_KEY, FIXED_META, LOG_KEY, REVISION,
    VERSION_KEY,
};
use crate::types::Credentials;
use crate::{Bounds, Invalid, JsonValue as V, Result};
pub(super) fn object(v: &V) -> Option<&[(String, V)]> {
    if let V::Object(m) = v {
        Some(m)
    } else {
        None
    }
}
pub(super) fn get<'a>(m: &'a [(String, V)], name: &str) -> Option<&'a V> {
    m.iter().find_map(|(k, v)| (k == name).then_some(v))
}
fn string(v: &V) -> bool {
    matches!(v, V::String(_))
}
fn boolean(v: &V) -> bool {
    matches!(v, V::Bool(_))
}
fn integer(v: &V) -> bool {
    match v {
        V::Int(_) => true,
        V::Float(f) => f.is_finite() && f.fract() == 0.0,
        _ => false,
    }
}
fn number(v: &V) -> Option<f64> {
    match v {
        V::Int(i) => Some(*i as f64),
        V::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}
fn is_object(v: &V) -> bool {
    object(v).is_some()
}
fn array(v: &V, p: fn(&V) -> bool) -> bool {
    if let V::Array(a) = v {
        a.iter().all(p)
    } else {
        false
    }
}
fn optional(m: &[(String, V)], key: &str, p: fn(&V) -> bool) -> bool {
    get(m, key).is_none_or(p)
}
fn required(m: &[(String, V)], key: &str, p: fn(&V) -> bool) -> bool {
    get(m, key).is_some_and(p)
}
fn literal(v: &V, s: &str) -> bool {
    matches!(v,V::String(t) if t==s)
}
fn one_string(v: &V, values: &[&str]) -> bool {
    matches!(v,V::String(s) if values.contains(&s.as_str()))
}
fn common_meta(m: &[(String, V)]) -> bool {
    optional(m, "_meta", meta_object)
}
fn content_common(m: &[(String, V)]) -> bool {
    common_meta(m) && optional(m, "annotations", annotations)
}
pub(super) fn validate_params(
    value: &V,
    context: &ToolCallContext,
    bounds: &Bounds,
) -> Result<Credentials> {
    if !call_tool_request_params(value) {
        return Err(Invalid);
    }
    let p = object(value).ok_or(Invalid)?;
    if !p.iter().all(|(k, _)| {
        matches!(
            k.as_str(),
            "_meta" | "name" | "arguments" | "inputResponses" | "requestState"
        )
    }) || get(p, "name") != Some(&V::String(context.operation.clone()))
    {
        return Err(Invalid);
    }
    let m = object(get(p, "_meta").ok_or(Invalid)?).ok_or(Invalid)?;
    if get(m, VERSION_KEY) != Some(&V::String(REVISION.into()))
        || !m.iter().all(|(k, _)| {
            FIXED_META.contains(&k.as_str()) || context.transit_metadata_keys.contains(k)
        })
    {
        return Err(Invalid);
    }
    let c = object(get(m, CARRIER).ok_or(Invalid)?).ok_or(Invalid)?;
    if c.len() != 2
        || !c
            .iter()
            .all(|(k, _)| matches!(k.as_str(), "grant" | "proof"))
    {
        return Err(Invalid);
    }
    let compact = |name| -> Result<Vec<u8>> {
        let Some(V::String(s)) = get(c, name) else {
            return Err(Invalid);
        };
        // Shape/size scan only: no base64, JSON, header, or signature decode.
        crate::v1::scan_compact(s.as_bytes(), bounds)?;
        Ok(s.as_bytes().to_vec())
    };
    Ok(Credentials {
        grant: compact("grant")?,
        proof: compact("proof")?,
    })
}
// CallToolRequestParams (the binding separately closes these five fields).
fn call_tool_request_params(v: &V) -> bool {
    object(v).is_some_and(|m| {
        required(m, "_meta", request_meta_object)
            && required(m, "name", string)
            && optional(m, "arguments", is_object)
            && optional(m, "inputResponses", input_responses)
            && optional(m, "requestState", string)
    })
}
// RequestMetaObject inherits the MetaObject key grammar by explicit prose.
fn request_meta_object(v: &V) -> bool {
    object(v).is_some_and(|m| {
        m.iter().all(|(k, _)| meta_key(k, false))
            && required(m, CAPABILITIES_KEY, client_capabilities)
            && required(m, VERSION_KEY, string)
            && optional(m, CLIENT_KEY, implementation)
            && optional(m, LOG_KEY, logging_level)
            && optional(m, "progressToken", progress_token)
    })
}
fn client_capabilities(v: &V) -> bool {
    object(v).is_some_and(|m| {
        optional(m, "elicitation", elicitation_capability)
            && optional(m, "sampling", sampling_capability)
            && optional(m, "roots", is_object)
            && optional(m, "experimental", experimental_capability)
            && optional(m, "extensions", extensions_capability)
    })
}
fn elicitation_capability(v: &V) -> bool {
    object(v).is_some_and(|m| optional(m, "form", json_object) && optional(m, "url", json_object))
}
fn sampling_capability(v: &V) -> bool {
    object(v)
        .is_some_and(|m| optional(m, "context", json_object) && optional(m, "tools", json_object))
}
fn experimental_capability(v: &V) -> bool {
    object(v).is_some_and(|m| m.iter().all(|(_, v)| json_object(v)))
}
fn extensions_capability(v: &V) -> bool {
    object(v).is_some_and(|m| m.iter().all(|(k, v)| meta_key(k, true) && json_object(v)))
}
fn input_responses(v: &V) -> bool {
    object(v).is_some_and(|m| m.iter().all(|(_, v)| input_response(v)))
}
fn input_response(v: &V) -> bool {
    create_message_result(v) || list_roots_result(v) || elicit_result(v)
}
fn create_message_result(v: &V) -> bool {
    object(v).is_some_and(|m| {
        common_meta(m)
            && required(m, "role", role)
            && required(m, "model", string)
            && required(m, "content", sampling_content)
            && optional(m, "stopReason", string)
    })
}
fn sampling_content(v: &V) -> bool {
    sampling_message_content_block(v) || array(v, sampling_message_content_block)
}
fn list_roots_result(v: &V) -> bool {
    object(v).is_some_and(|m| required(m, "roots", roots))
}
fn roots(v: &V) -> bool {
    array(v, root)
}
fn elicit_result(v: &V) -> bool {
    object(v).is_some_and(|m| {
        required(m, "action", elicit_action) && optional(m, "content", elicit_content)
    })
}
fn elicit_action(v: &V) -> bool {
    one_string(v, &["accept", "cancel", "decline"])
}
fn elicit_content(v: &V) -> bool {
    object(v).is_some_and(|m| {
        m.iter()
            .all(|(_, v)| string(v) || integer(v) || boolean(v) || array(v, string))
    })
}
// These named schema aliases exclude null and fractional numbers recursively.
fn json_object(v: &V) -> bool {
    object(v).is_some_and(|m| m.iter().all(|(_, v)| json_value(v)))
}
fn json_value(v: &V) -> bool {
    string(v) || integer(v) || boolean(v) || json_object(v) || array(v, json_value)
}
fn implementation(v: &V) -> bool {
    object(v).is_some_and(|m| {
        required(m, "name", string)
            && required(m, "version", string)
            && optional(m, "description", string)
            && optional(m, "title", string)
            && optional(m, "websiteUrl", string)
            && optional(m, "icons", icons)
    })
}
fn icons(v: &V) -> bool {
    array(v, icon)
}
fn icon(v: &V) -> bool {
    object(v).is_some_and(|m| {
        required(m, "src", string)
            && optional(m, "mimeType", string)
            && optional(m, "sizes", strings)
            && optional(m, "theme", theme)
    })
}
fn strings(v: &V) -> bool {
    array(v, string)
}
fn theme(v: &V) -> bool {
    one_string(v, &["dark", "light"])
}
fn logging_level(v: &V) -> bool {
    one_string(
        v,
        &[
            "alert",
            "critical",
            "debug",
            "emergency",
            "error",
            "info",
            "notice",
            "warning",
        ],
    )
}
fn progress_token(v: &V) -> bool {
    string(v) || integer(v)
}
fn meta_object(v: &V) -> bool {
    object(v).is_some_and(|m| m.iter().all(|(k, _)| meta_key(k, false)))
}
fn text_content(v: &V) -> bool {
    object(v).is_some_and(|m| {
        content_common(m)
            && get(m, "type").is_some_and(|v| literal(v, "text"))
            && required(m, "text", string)
    })
}
fn image_content(v: &V) -> bool {
    media_content(v, "image")
}
fn audio_content(v: &V) -> bool {
    media_content(v, "audio")
}
fn media_content(v: &V, kind: &str) -> bool {
    object(v).is_some_and(|m| {
        content_common(m)
            && get(m, "type").is_some_and(|v| literal(v, kind))
            && required(m, "data", string)
            && required(m, "mimeType", string)
    })
}
fn tool_use_content(v: &V) -> bool {
    object(v).is_some_and(|m| {
        common_meta(m)
            && get(m, "type").is_some_and(|v| literal(v, "tool_use"))
            && required(m, "id", string)
            && required(m, "name", string)
            && required(m, "input", is_object)
    })
}
fn tool_result_content(v: &V) -> bool {
    object(v).is_some_and(|m| {
        common_meta(m)
            && get(m, "type").is_some_and(|v| literal(v, "tool_result"))
            && required(m, "toolUseId", string)
            && required(m, "content", content_blocks)
            && optional(m, "isError", boolean)
    })
    // structuredContent is {}, deliberately unconstrained within bounded I-JSON.
}
fn content_blocks(v: &V) -> bool {
    array(v, content_block)
}
fn sampling_message_content_block(v: &V) -> bool {
    text_content(v)
        || image_content(v)
        || audio_content(v)
        || tool_use_content(v)
        || tool_result_content(v)
}
fn role(v: &V) -> bool {
    one_string(v, &["assistant", "user"])
}
fn root(v: &V) -> bool {
    object(v).is_some_and(|m| {
        common_meta(m)
            && optional(m, "name", string)
            && get(m, "uri").is_some_and(|v| matches!(v,V::String(s) if s.starts_with("file://")))
    })
}
fn annotations(v: &V) -> bool {
    object(v).is_some_and(|m| {
        optional(m, "audience", roles)
            && optional(m, "lastModified", string)
            && optional(m, "priority", priority)
    })
}
fn roles(v: &V) -> bool {
    array(v, role)
}
fn priority(v: &V) -> bool {
    number(v).is_some_and(|n| (0.0..=1.0).contains(&n))
}
fn content_block(v: &V) -> bool {
    text_content(v)
        || image_content(v)
        || audio_content(v)
        || resource_link(v)
        || embedded_resource(v)
}
fn resource_link(v: &V) -> bool {
    object(v).is_some_and(|m| {
        content_common(m)
            && get(m, "type").is_some_and(|v| literal(v, "resource_link"))
            && required(m, "name", string)
            && required(m, "uri", string)
            && optional(m, "description", string)
            && optional(m, "title", string)
            && optional(m, "icons", icons)
            && optional(m, "mimeType", string)
            && optional(m, "size", integer)
    })
}
fn embedded_resource(v: &V) -> bool {
    object(v).is_some_and(|m| {
        content_common(m)
            && get(m, "type").is_some_and(|v| literal(v, "resource"))
            && required(m, "resource", resource_contents)
    })
}
fn resource_contents(v: &V) -> bool {
    text_resource_contents(v) || blob_resource_contents(v)
}
fn text_resource_contents(v: &V) -> bool {
    object(v).is_some_and(|m| {
        common_meta(m)
            && required(m, "uri", string)
            && required(m, "text", string)
            && optional(m, "mimeType", string)
    })
}
fn blob_resource_contents(v: &V) -> bool {
    object(v).is_some_and(|m| {
        common_meta(m)
            && required(m, "uri", string)
            && required(m, "blob", string)
            && optional(m, "mimeType", string)
    })
}
pub(super) fn meta_key(key: &str, prefix_required: bool) -> bool {
    let (prefix, name) = match key.split_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, key),
    };
    if prefix_required && prefix.is_none() {
        return false;
    }
    if let Some(p) = prefix {
        if p.is_empty()
            || !p.split('.').all(|label| {
                let b = label.as_bytes();
                !b.is_empty()
                    && b[0].is_ascii_alphabetic()
                    && b[b.len() - 1].is_ascii_alphanumeric()
                    && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            })
        {
            return false;
        }
    }
    let b = name.as_bytes();
    b.is_empty()
        || (b[0].is_ascii_alphanumeric()
            && b[b.len() - 1].is_ascii_alphanumeric()
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'-' | b'_' | b'.')))
}
pub(super) fn reserved_prefix(key: &str) -> bool {
    key.split_once('/')
        .and_then(|(p, _)| p.split('.').nth(1))
        .is_some_and(|label| {
            label.eq_ignore_ascii_case("mcp") || label.eq_ignore_ascii_case("modelcontextprotocol")
        })
}
