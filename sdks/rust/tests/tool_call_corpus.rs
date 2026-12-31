//! Mandatory independent raw-frame vectors.
//! serde_json reads only already hash-pinned fixture metadata. Received frames
//! are borrowed unchanged from raw-frames.bin and reach public prepare first.
use bap::facts::NotEvaluated;
use bap::tool_call_artifact::{prepare, ToolCallContext};
use bap::{Bounds, Invalid, JsonValue};
use bounded_authority_protocol as bap;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const INDEX_SHA: &str = "962f445cc63b6c5df912817bbba8e2d8d9b59c8e432444836a291d9a0fb17dd5";
const SCHEMA_SHA: &str = "ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203";
const FORMAT: &str = "io.bounded-authority/mcp-tool-call";
const METADATA_BYTES: u64 = 1_048_576;

fn object(value: &Value) -> &Map<String, Value> {
    value.as_object().expect("trusted corpus object")
}
fn closed(value: &Value, keys: &[&str]) {
    let map = object(value);
    assert_eq!(map.len(), keys.len(), "closed fixture fields");
    assert!(keys.iter().all(|name| map.contains_key(*name)));
}
fn text(value: &Value) -> &str {
    value.as_str().expect("trusted fixture string")
}
fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("trusted string list")
        .iter()
        .map(|v| text(v).to_owned())
        .collect()
}
fn size(value: &Value) -> usize {
    usize::try_from(value.as_u64().expect("nonnegative fixture integer")).unwrap()
}
fn sha(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        use std::fmt::Write;
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}
fn read_bounded(path: &Path, ceiling: u64) -> Vec<u8> {
    let meta = std::fs::metadata(path).expect("mandatory corpus file");
    assert!(
        meta.is_file() && meta.len() <= ceiling,
        "bounded fixture file"
    );
    let raw = std::fs::read(path).expect("mandatory corpus bytes");
    assert_eq!(raw.len() as u64, meta.len());
    raw
}
fn un64(value: &Value) -> Vec<u8> {
    let spelling = text(value).as_bytes();
    let bytes = bap::base64url_decode(spelling).expect("canonical fixture base64url");
    assert_eq!(bap::base64url_encode(&bytes), spelling);
    bytes
}
// Bounds metadata is trusted and type-preserving. This is not a replacement
// decoder on the production input path; no received raw frame passes here.
fn bounds_value(value: &Value) -> JsonValue {
    JsonValue::Object(
        object(value)
            .iter()
            .map(|(key, v)| {
                (
                    key.clone(),
                    JsonValue::Int(v.as_i64().expect("fixture bound integer")),
                )
            })
            .collect(),
    )
}
fn context(value: &Value) -> ToolCallContext {
    closed(
        value,
        &[
            "artifact_format",
            "operation",
            "required_capabilities",
            "transit_metadata_keys",
        ],
    );
    ToolCallContext {
        artifact_format: text(&value["artifact_format"]).to_owned(),
        operation: text(&value["operation"]).to_owned(),
        required_capabilities: value["required_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(strings)
            .collect(),
        transit_metadata_keys: strings(&value["transit_metadata_keys"]),
    }
}
// Interpret explicit reference tags, never infer an argument tag from a JSON
// number's metadata spelling. Object order follows canonical unsigned UTF-16.
fn typed(value: &Value) -> JsonValue {
    let parts = value.as_array().expect("typed reference array");
    let kind = text(parts.first().expect("typed reference kind"));
    if kind == "null" {
        assert_eq!(parts.len(), 1);
        return JsonValue::Null;
    }
    assert_eq!(parts.len(), 2);
    match kind {
        "boolean" => JsonValue::Bool(parts[1].as_bool().expect("Boolean payload")),
        "integer" => JsonValue::Int(parts[1].as_i64().expect("integer payload")),
        "float" => {
            let number = parts[1].as_f64().expect("numeric float payload");
            assert!(number.is_finite());
            JsonValue::Float(number)
        }
        "string" => JsonValue::String(text(&parts[1]).to_owned()),
        "array" => JsonValue::Array(parts[1].as_array().unwrap().iter().map(typed).collect()),
        "object" => {
            let mut fields: Vec<_> = object(&parts[1])
                .iter()
                .map(|(key, v)| (key.clone(), typed(v)))
                .collect();
            fields.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            JsonValue::Object(fields)
        }
        _ => panic!("unknown explicit fixture tag"),
    }
}

#[test]
fn independent_tool_call_corpus_checks_all_received_raw_frames() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/application-profiles/tool-call-artifact");
    let raw_index = read_bounded(&folder.join("index.json"), 65_536);
    assert_eq!(sha(&raw_index), INDEX_SHA);
    let index: Value = serde_json::from_slice(&raw_index).expect("hash-pinned index");
    closed(
        &index,
        &[
            "case_count",
            "files",
            "format",
            "profile",
            "revision",
            "source_schema_sha256",
            "valid_count",
        ],
    );
    assert_eq!(text(&index["format"]), "bap-tool-call-artifact/1");
    assert_eq!(text(&index["profile"]), FORMAT);
    assert_eq!(text(&index["revision"]), "2026-07-28");
    assert_eq!(text(&index["source_schema_sha256"]), SCHEMA_SHA);
    assert_eq!(size(&index["case_count"]), 745);
    assert_eq!(size(&index["valid_count"]), 111);

    let roster = index["files"].as_array().expect("closed indexed file list");
    assert_eq!(roster.len(), 2);
    let mut files = BTreeMap::new();
    for row in roster {
        closed(row, &["bytes", "path", "sha256"]);
        let name = text(&row["path"]);
        assert!(
            matches!(name, "cases.json" | "raw-frames.bin"),
            "closed data roster"
        );
        let raw = read_bounded(&folder.join(name), METADATA_BYTES);
        assert_eq!(raw.len(), size(&row["bytes"]));
        assert_eq!(sha(&raw), text(&row["sha256"]));
        assert!(files.insert(name.to_owned(), raw).is_none());
    }
    assert_eq!(
        files.keys().map(String::as_str).collect::<Vec<_>>(),
        ["cases.json", "raw-frames.bin"]
    );
    let metadata: Value =
        serde_json::from_slice(&files["cases.json"]).expect("hash-pinned case metadata");
    closed(&metadata, &["cases"]);
    let cases = metadata["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 745);
    let raw_frames = &files["raw-frames.bin"];
    let mut ids = BTreeSet::new();
    let (mut cursor, mut valid, mut invalid, mut calls) = (0, 0, 0, 0);
    for case in cases {
        closed(
            case,
            &[
                "bounds",
                "context",
                "expected",
                "id",
                "raw_bytes",
                "raw_offset",
            ],
        );
        let id = text(&case["id"]);
        assert!(ids.insert(id), "unique case ID");
        let start = size(&case["raw_offset"]);
        assert_eq!(start, cursor, "exact contiguous raw-frame offsets");
        let length = size(&case["raw_bytes"]);
        let end = start.checked_add(length).expect("finite raw span");
        let raw = raw_frames.get(start..end).expect("in-bound raw frame");
        cursor = end;
        let configuration = bounds_value(&case["bounds"]);
        let bounds = Bounds::new(Some(&configuration)).expect("representable fixture bounds");
        let context = context(&case["context"]);
        let expected = &case["expected"];

        // No serde_json/json_decode/JCS step is applied to these received bytes.
        let result = prepare(raw, &context, &bounds);
        calls += 1;
        match text(&expected["verdict"]) {
            "invalid" => {
                closed(expected, &["verdict"]);
                assert_eq!(result, Err(Invalid), "{id}: exact public refusal");
                invalid += 1;
            }
            "valid" => {
                closed(
                    expected,
                    &[
                        "verdict",
                        "artifact_base64url",
                        "artifact_digest_base64url",
                        "cast_arguments_typed",
                        "dispatch_parameters_typed",
                        "grant",
                        "proof",
                        "request_digest_base64url",
                    ],
                );
                let prepared = result.unwrap_or_else(|_| panic!("{id}: public prepare refused"));
                assert_eq!(
                    prepared.artifact,
                    un64(&expected["artifact_base64url"]),
                    "{id}: artifact bytes"
                );
                let digest: [u8; 32] = un64(&expected["artifact_digest_base64url"])
                    .try_into()
                    .unwrap();
                assert_eq!(prepared.artifact_digest, digest, "{id}: artifact digest");
                assert_eq!(
                    prepared.cast_arguments,
                    typed(&expected["cast_arguments_typed"]),
                    "{id}: argument tags"
                );
                assert_eq!(
                    prepared.dispatch_parameters,
                    typed(&expected["dispatch_parameters_typed"]),
                    "{id}: dispatch tags"
                );
                // Canonical readback uses this case's same caller bounds.
                assert_eq!(
                    bap::json_decode(&prepared.artifact, &bounds).unwrap(),
                    prepared.dispatch_parameters,
                    "{id}: bounded canonical readback"
                );
                assert_eq!(prepared.artifact_format, context.artifact_format);
                assert_eq!(prepared.operation, context.operation);
                assert_eq!(
                    prepared.credentials.grant.as_slice(),
                    text(&expected["grant"]).as_bytes()
                );
                assert_eq!(
                    prepared.credentials.proof.as_slice(),
                    text(&expected["proof"]).as_bytes()
                );
                assert_eq!(prepared.verification, NotEvaluated);
                assert_eq!(format!("{prepared:?}"), "PreparedToolCall([REDACTED])");
                assert_eq!(
                    bap::v2::request_digest(&prepared.operation, &prepared.cast_arguments, &bounds)
                        .unwrap(),
                    text(&expected["request_digest_base64url"]).as_bytes(),
                    "{id}: existing request owner"
                );
                valid += 1;
            }
            _ => panic!("unknown reference verdict"),
        }
    }
    assert_eq!(
        cursor,
        raw_frames.len(),
        "all raw bytes consumed without edits or gaps"
    );
    assert_eq!((calls, valid, invalid, ids.len()), (745, 111, 634, 745));
    println!("BAP_TOOL_CALL_CORPUS calls={calls} valid={valid} invalid={invalid}");
    // Constructed compact-shaped carriers remain unverified raw credentials;
    // neither metadata declarations nor preparation output conveys authority.
}
