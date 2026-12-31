use bounded_authority_protocol::permission_answer::*;
use bounded_authority_protocol::types::{SigningInput, SigningKind, TrustedIssuer};
use bounded_authority_protocol::{
    base64url_decode, base64url_encode, json_decode, Bounds, JsonValue,
};
use serde_json::Value;
#[path = "../../conformance/support.rs"]
mod corpus_execution;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::path::Path;

const CERTIFIED_INDEX_SHA256: &str =
    "f4200c7c1ac6e679185a4e4a6a0d04e13f5737cdec0fb793edae74ad5c890095";
fn text(value: &Value) -> String {
    value.as_str().expect("corpus string").into()
}
fn bytes(value: &Value) -> Vec<u8> {
    text(value).into_bytes()
}
fn raw(value: &Value) -> Vec<u8> {
    base64url_decode(&bytes(value)).expect("corpus base64url")
}
fn typed(value: &Value) -> JsonValue {
    json_decode(&serde_json::to_vec(value).unwrap(), &Bounds::maximum()).unwrap()
}
fn hex(data: &[u8]) -> String {
    let mut out = String::new();
    for byte in Sha256::digest(data) {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}
fn request(value: &Value) -> Request {
    Request {
        operation: text(&value["operation"]),
        cast_arguments: typed(&value["cast_arguments"]),
        session_id: text(&value["session_id"]),
    }
}
fn optional_string(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}
fn fingerprint(key: &Value) -> String {
    String::from_utf8(base64url_encode(&Sha256::digest(
        serde_json::to_vec(key).unwrap(),
    )))
    .unwrap()
}

// Independently project native input tags; the digest still comes from the SDK.
fn projected(value: &JsonValue) -> Value {
    use serde_json::json;
    match value {
        JsonValue::Null => json!(["null"]),
        JsonValue::Bool(v) => json!(["boolean", v]),
        JsonValue::Int(v) => json!(["integer", v]),
        JsonValue::Float(v) => json!(["float", v]),
        JsonValue::String(v) => json!(["string", v]),
        JsonValue::Array(v) => json!(["array", v.iter().map(projected).collect::<Vec<_>>()]),
        JsonValue::Object(v) => json!([
            "object",
            v.iter()
                .map(|(k, v)| (k.clone(), projected(v)))
                .collect::<serde_json::Map<_, _>>()
        ]),
    }
}

pub fn run() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/application-profiles/permission-answer");
    let mut execution = corpus_execution::Run::new(&root, CERTIFIED_INDEX_SHA256);
    let index_bytes = fs::read(root.join("index.json")).unwrap();
    assert_eq!(hex(&index_bytes), CERTIFIED_INDEX_SHA256, "certified index");
    let index: Value = serde_json::from_slice(&index_bytes).unwrap();
    let mut documents = BTreeMap::new();
    for entry in index["files"].as_array().unwrap() {
        let name = text(&entry["path"]);
        let data = fs::read(root.join(&name)).unwrap();
        assert!(data.len() <= 65536, "corpus file bound");
        assert_eq!(hex(&data), text(&entry["sha256"]), "indexed file integrity");
        let value: Value = serde_json::from_slice(&data).unwrap();
        assert!(documents.insert(name, value).is_none());
    }
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|p| p.unwrap().file_name().into_string().unwrap())
        .collect();
    let mut wanted: BTreeSet<_> = documents.keys().cloned().collect();
    wanted.insert("index.json".into());
    assert_eq!(actual, wanted, "exact corpus inventory");
    let profile = documents.remove("profile.json").unwrap();
    let digest_rows = documents.remove("digest-cases.json").unwrap();
    let digests = digest_rows.as_array().unwrap();
    assert_eq!(
        digests.len() as u64,
        index["digest_cases"].as_u64().unwrap()
    );
    let mut ids = BTreeSet::new();
    let mut fingerprints = BTreeSet::new();
    for key in [
        &profile["issuer"]["public_key"],
        &profile["holder_public_key"],
    ] {
        fingerprints.insert(fingerprint(
            &serde_json::json!({"crv": "Ed25519", "kty": "OKP", "x": key}),
        ));
    }
    for row in digests {
        let id = text(&row["id"]);
        assert!(ids.insert(id.clone()));
        let r = request(&row["request"]);
        let digest = request_digest(&r, &Bounds::maximum()).unwrap();
        let canonical = corpus_execution::canonical(&serde_json::json!([
            r.operation,
            projected(&r.cast_arguments)
        ]));
        let mut preimage = b"BAP-PERMISSION-ANSWER\0REQUEST\0".to_vec();
        for piece in [r.session_id.as_bytes(), &canonical] {
            preimage.extend((piece.len() as u64).to_be_bytes());
            preimage.extend(piece);
        }
        execution.record(&id, "digest-cases.json", serde_json::json!({"digest": corpus_execution::encode(&digest), "canonical_request": corpus_execution::encode(&canonical), "preimage": corpus_execution::encode(&preimage)}));
        assert_eq!(digest.as_slice(), raw(&row["digest"]), "{id}: digest");
        if let Some(limit) = row["projection_limit"].as_i64() {
            let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
                "jcs_bytes".into(),
                JsonValue::Int(limit),
            )])))
            .unwrap();
            assert_eq!(
                request_digest(&r, &bounds).unwrap(),
                digest,
                "{id}: digest boundary"
            );
            let proof = Proof {
                holder_public_key: raw(&profile["holder_public_key"]).try_into().unwrap(),
                grant_compact: bytes(&profile["grant_compact"]),
                proof_id: "urn:example:projection-boundary".into(),
                invocation_id: text(&profile["expected"]["invocation_id"]),
                issued_at: profile["expected"]["evaluation_time"].as_i64().unwrap(),
                nonce: None,
                request: r,
                selected_option: "allow".into(),
            };
            assert!(
                proof_signing_input(&proof, &Bounds::maximum()).is_ok(),
                "{id}: producer control"
            );
            assert!(
                proof_signing_input(&proof, &bounds).is_err(),
                "{id}: projected argument bound"
            );
        }
    }
    let mut families: BTreeMap<String, u64> = BTreeMap::new();
    let mut proof_count = 0;
    for (file, document) in &documents {
        for case in document.as_array().unwrap() {
            proof_count += 1;
            let id = text(&case["id"]);
            assert!(ids.insert(id.clone()));
            *families.entry(text(&case["family"])).or_default() += 1;
            let token = bytes(&case["compact"]);
            let segments: Vec<_> = token.split(|b| *b == b'.').collect();
            let header: Value =
                serde_json::from_slice(&base64url_decode(segments[0]).unwrap()).unwrap();
            if header.get("jwk").is_some() {
                fingerprints.insert(fingerprint(&header["jwk"]));
            }
            let mut e = profile["expected"].clone();
            if let Some(overrides) = case["expected_overrides"].as_object() {
                for (name, value) in overrides {
                    e[name] = value.clone();
                }
            }
            let expected = ExpectedAnswer {
                trusted_issuer: TrustedIssuer {
                    key_id: text(&profile["issuer"]["key_id"]),
                    public_key: raw(&profile["issuer"]["public_key"]).try_into().unwrap(),
                },
                issuer: text(&e["issuer"]),
                audience: text(&e["audience"]),
                invocation_id: text(&e["invocation_id"]),
                request: request(&e["request"]),
                allowed_options: e["allowed_options"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(text)
                    .collect(),
                evaluation_time: e["evaluation_time"].as_i64().unwrap(),
                clock_skew: e["clock_skew"].as_u64().unwrap(),
                proof_max_age: e["proof_max_age"].as_u64().unwrap(),
                nonce: optional_string(&e["nonce"]),
                bounds: Bounds::maximum(),
            };
            let envelope = Envelope {
                grant: bytes(
                    case.get("grant_compact")
                        .unwrap_or(&profile["grant_compact"]),
                ),
                proof: token,
                selected_option: case["selected_option"].as_str().unwrap_or("allow").into(),
            };
            let decoded = decode_proof(&envelope.proof, &expected.bounds);
            let checked = check_envelope(&envelope, &expected);
            execution.record(&id, file, serde_json::json!({"decode": corpus_execution::verdict(decoded.is_ok()), "verify": corpus_execution::verdict(checked.is_ok())}));
            assert_eq!(
                decoded.is_ok(),
                case["expected"]["decode"] == "valid",
                "{id}: decode"
            );
            assert_eq!(
                checked.is_ok(),
                case["expected"]["verify"] == "valid",
                "{id}: verify"
            );
            if case["producer"] == true {
                let decoded = decoded.unwrap();
                let proof = Proof {
                    holder_public_key: raw(&profile["holder_public_key"]).try_into().unwrap(),
                    grant_compact: envelope.grant,
                    proof_id: decoded.proof_id,
                    invocation_id: decoded.invocation_id,
                    issued_at: decoded.issued_at,
                    nonce: decoded.nonce,
                    request: expected.request,
                    selected_option: envelope.selected_option,
                };
                let produced = proof_signing_input(&proof, &expected.bounds).unwrap();
                let parts: Vec<_> = envelope.proof.split(|b| *b == b'.').collect();
                assert_eq!(
                    produced.protected_segment, parts[0],
                    "{id}: protected bytes"
                );
                assert_eq!(produced.payload_segment, parts[1], "{id}: payload bytes");
                let input = SigningInput {
                    kind: SigningKind::PermissionAnswerProof,
                    protected_segment: produced.protected_segment,
                    payload_segment: produced.payload_segment,
                };
                let signature: [u8; 64] = base64url_decode(parts[2]).unwrap().try_into().unwrap();
                assert_eq!(
                    assemble_compact(&input, &signature, Some(&expected.bounds)).unwrap(),
                    envelope.proof,
                    "{id}: assembly"
                );
            }
        }
    }
    execution.finish();
    assert_eq!(proof_count, index["proof_cases"].as_u64().unwrap());
    assert_eq!(ids.len(), 115);
    assert_eq!(
        serde_json::to_value(families).unwrap(),
        index["family_counts"]
    );
    assert_eq!(
        serde_json::to_value(fingerprints).unwrap(),
        index["public_key_fingerprints"]
    );
}
