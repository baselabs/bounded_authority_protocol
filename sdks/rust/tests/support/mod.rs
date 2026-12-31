//! Shared corpus helpers for the signed-response and budget-window integration tests.
#![allow(dead_code)]

use bounded_authority_protocol::types::{HistoricalPublicKey, ValidityUpperBound};
use bounded_authority_protocol::{base64url_decode, json_decode, Bounds};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

pub fn root(profile: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/attestation-profiles")
        .join(profile)
        .join("v1")
}

pub fn read(profile: &str, name: &str) -> Vec<u8> {
    fs::read(root(profile).join(name)).expect("corpus file")
}

pub fn json(profile: &str, name: &str) -> Value {
    serde_json::from_slice(&read(profile, name)).expect("corpus JSON")
}

pub fn cases(profile: &str, names: &[&str]) -> Vec<Value> {
    names
        .iter()
        .flat_map(|name| json(profile, name).as_array().unwrap().clone())
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

pub fn assert_index(profile: &str, want: &str) -> Value {
    let raw = read(profile, "index.json");
    assert_eq!(hex(&Sha256::digest(&raw)), want, "certified index sha256");
    let index: Value = serde_json::from_slice(&raw).unwrap();
    for entry in index["files"].as_array().unwrap() {
        let file = read(profile, entry["path"].as_str().unwrap());
        assert_eq!(
            hex(&Sha256::digest(&file)),
            entry["sha256"].as_str().unwrap()
        );
    }
    index
}

pub fn bounds(value: &Value) -> Option<Bounds> {
    let raw = match value.get("bounds") {
        Some(b) => serde_json::to_vec(b).unwrap(),
        None => b"{}".to_vec(),
    };
    let parsed = json_decode(&raw, &Bounds::maximum()).ok()?;
    Bounds::new(Some(&parsed)).ok()
}

pub fn b64(s: &str) -> Vec<u8> {
    base64url_decode(s.as_bytes()).expect("corpus base64url")
}

pub fn digest(s: &str) -> [u8; 32] {
    b64(s).try_into().expect("32 bytes")
}

/// A fixed-width digest, or `None` when the corpus deliberately supplies another width
/// (a context the typed Rust call cannot express, so the case is a refusal by construction).
pub fn typed_digest(s: &str) -> Option<[u8; 32]> {
    b64(s).try_into().ok()
}

pub fn merged(profile: &Value, case: &Value) -> serde_json::Map<String, Value> {
    let mut values = profile["expected"].as_object().unwrap().clone();
    if let Some(overrides) = case.get("expected_overrides").and_then(Value::as_object) {
        for (k, v) in overrides {
            values.insert(k.clone(), v.clone());
        }
    }
    values
}

pub fn key(keys: &Value, case: &Value, name_field: &str, prefix: &str) -> HistoricalPublicKey {
    let name = case
        .get(name_field)
        .and_then(Value::as_str)
        .unwrap_or("primary");
    let entry = &keys[name];
    let overrides = case
        .get("expected_overrides")
        .cloned()
        .unwrap_or(Value::Null);
    let field = |f: &str| {
        overrides
            .get(format!("{prefix}{f}"))
            .cloned()
            .unwrap_or_else(|| entry[f].clone())
    };
    HistoricalPublicKey {
        key_id: field("key_id").as_str().unwrap().to_string(),
        public_key: b64(field("public_key").as_str().unwrap())
            .try_into()
            .unwrap(),
        valid_from: field("valid_from").as_i64().unwrap(),
        valid_before: match field("valid_before") {
            Value::String(s) if s == "unbounded" => ValidityUpperBound::Unbounded,
            v => ValidityUpperBound::Bounded(v.as_i64().unwrap()),
        },
    }
}

pub fn accepts(case: &Value, name: &str) -> bool {
    case.get("legacy_accepts")
        .and_then(Value::as_array)
        .map(|list| list.iter().any(|v| v == name))
        .unwrap_or(false)
}

/// The six non-sibling decoders: (v1 grant, v2 grant, v3 grant, loopback, role attestation,
/// content assertion), each `true` when it accepts the bytes.
pub fn legacy_verdicts(compact: &[u8]) -> Vec<(&'static str, bool)> {
    let max = Bounds::maximum();
    vec![
        (
            "v1_grant",
            bounded_authority_protocol::decode_grant(compact, &max).is_ok(),
        ),
        (
            "v2_grant",
            bounded_authority_protocol::v2::decode_grant(compact, &max).is_ok(),
        ),
        (
            "v3_grant",
            bounded_authority_protocol::v3::decode_grant(compact, &max).is_ok(),
        ),
        (
            "loopback",
            bounded_authority_protocol::decode_local_loopback_http_proof(compact, &max).is_ok(),
        ),
        (
            "role_attestation",
            bounded_authority_protocol::decode_attestation(compact, &max).is_ok(),
        ),
        (
            "content_assertion",
            bounded_authority_protocol::decode_content_assertion(compact, &max).is_ok(),
        ),
    ]
}
