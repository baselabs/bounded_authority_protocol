use bounded_authority_protocol::session_bounds::*;
use bounded_authority_protocol::types::{
    Credentials, HistoricalPublicKey, SigningInput, SigningKind, TrustedIssuer, ValidityUpperBound,
};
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
    "5edc479f0c7a59d121228857b416409b2aad9a18de9050616250e7e0f8617382";
fn text(value: &Value) -> String {
    value.as_str().expect("corpus string").into()
}
fn bytes(value: &Value) -> Vec<u8> {
    text(value).into_bytes()
}
fn raw(value: &Value) -> Vec<u8> {
    base64url_decode(&bytes(value)).expect("corpus base64url")
}
fn digest(value: &Value) -> [u8; 32] {
    if value.is_null() {
        [0; 32]
    } else {
        raw(value).try_into().expect("corpus digest")
    }
}
fn typed(value: &Value) -> JsonValue {
    json_decode(&serde_json::to_vec(value).unwrap(), &Bounds::maximum()).unwrap()
}
fn values(value: &Value) -> Vec<JsonValue> {
    value.as_array().unwrap().iter().map(typed).collect()
}
fn strings(value: &Value) -> Vec<String> {
    value.as_array().unwrap().iter().map(text).collect()
}
fn limits(value: &Value) -> Bounds {
    Bounds::new(Some(&typed(value))).expect("corpus bounds")
}
fn hex(data: &[u8]) -> String {
    let mut out = String::new();
    for byte in Sha256::digest(data) {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}
fn policy(value: &Value) -> SandboxBounds {
    SandboxBounds {
        file_system_roots: values(&value["file_system_roots"]),
        command_patterns: values(&value["command_patterns"]),
        network_destinations: strings(&value["network_destinations"]),
        publication: value.get("publication").map(typed),
    }
}
fn historical(value: &Value) -> HistoricalPublicKey {
    HistoricalPublicKey {
        key_id: text(&value["key_id"]),
        public_key: raw(&value["public_key"]).try_into().unwrap(),
        valid_from: value["valid_from"].as_i64().unwrap(),
        valid_before: if value["valid_before"].is_null() {
            ValidityUpperBound::Unbounded
        } else {
            ValidityUpperBound::Bounded(value["valid_before"].as_i64().unwrap())
        },
    }
}
fn statement_expected(value: &Value) -> ExpectedBoundsStatement {
    ExpectedBoundsStatement {
        trusted_issuer: historical(&value["trusted_issuer"]),
        issuer: text(&value["issuer"]),
        audience: text(&value["audience"]),
        build_identity: text(&value["build_identity"]),
        nonce: text(&value["nonce"]),
        decision_id: text(&value["decision_id"]),
        evaluation_time: value["evaluation_time"].as_i64().unwrap(),
        clock_skew: value["clock_skew"].as_u64().unwrap(),
        seen_nonces: strings(&value["seen_nonces"]),
        bounds: limits(&value["bounds"]),
    }
}
fn context(value: &Value, bounds: Bounds) -> SessionContext {
    SessionContext {
        working_directory: text(&value["working_directory"]),
        roots: values(&value["roots"]),
        tool_servers: values(&value["tool_servers"]),
        bounds,
    }
}
fn intent(value: &Value) -> SessionIntent {
    SessionIntent {
        working_directory: text(&value["working_directory"]),
        roots: values(&value["roots"]),
        tool_servers: values(&value["tool_servers"]),
        bounds_digest: digest(&value["bounds_digest"]),
        statement_digest: digest(&value["statement_digest"]),
    }
}
fn session_expected(value: &Value) -> ExpectedSession {
    ExpectedSession {
        trusted_issuer: TrustedIssuer {
            key_id: text(&value["trusted_issuer"]["key_id"]),
            public_key: raw(&value["trusted_issuer"]["public_key"])
                .try_into()
                .unwrap(),
        },
        issuer: text(&value["issuer"]),
        audience: text(&value["audience"]),
        target_uri: text(&value["target_uri"]),
        invocation_id: text(&value["invocation_id"]),
        proof_max_age: value["proof_max_age"].as_u64().unwrap(),
        intent: intent(&value["intent"]),
        bounds_statement: bytes(&value["bounds_statement"]),
        statement_context: statement_expected(&value["statement_context"]),
    }
}
fn ack_expected(value: &Value) -> ExpectedAcknowledgment {
    let sx = statement_expected(&value["statement_context"]);
    ExpectedAcknowledgment {
        trusted_host: historical(&value["trusted_host"]),
        invocation_id: text(&value["invocation_id"]),
        session_id: text(&value["session_id"]),
        bounds_statement: bytes(&value["bounds_statement"]),
        session_context: context(&value["session_context"], sx.bounds),
        statement_context: sx,
    }
}
fn producer(case: &Value, profile: &Value, bounds: &Bounds) {
    let token = bytes(&case["compact"]);
    let parts: Vec<_> = token.split(|b| *b == b'.').collect();
    let header: Value = serde_json::from_slice(&base64url_decode(parts[0]).unwrap()).unwrap();
    let p: Value = serde_json::from_slice(&base64url_decode(parts[1]).unwrap()).unwrap();
    let signature: [u8; 64] = base64url_decode(parts[2]).unwrap().try_into().unwrap();
    let (produced, kind) = match case["kind"].as_str().unwrap() {
        "statement" => (
            bounds_statement_signing_input(
                &BoundsStatement {
                    issuer_key_id: text(&header["kid"]),
                    issuer: text(&p["iss"]),
                    audience: text(&p["aud"]),
                    build_identity: text(&p["build_identity"]),
                    nonce: text(&p["nonce"]),
                    issued_at: p["iat"].as_i64().unwrap(),
                    not_before: p["nbf"].as_i64().unwrap(),
                    expires_at: p["exp"].as_i64().unwrap(),
                    decision_id: text(&p["decision_id"]),
                    sandbox_bounds: policy(&p["bounds"]),
                },
                bounds,
            )
            .unwrap(),
            SigningKind::SessionBounds,
        ),
        "acknowledgment" => (
            enforcement_acknowledgment_signing_input(
                &EnforcementAcknowledgment {
                    host_key_id: text(&header["kid"]),
                    bounds_digest: digest(&p["bounds_digest"]),
                    statement_digest: digest(&p["statement_digest"]),
                    invocation_id: text(&p["ba_inv"]),
                    session_id: text(&p["session_id"]),
                    issued_at: p["iat"].as_i64().unwrap(),
                    mechanisms: values(&p["mechanisms"]),
                },
                bounds,
            )
            .unwrap(),
            SigningKind::EnforcementAcknowledgment,
        ),
        "session" => (
            session_proof_signing_input(
                &SessionProof {
                    holder_public_key: raw(&profile["holder_public_key"]).try_into().unwrap(),
                    grant_compact: bytes(&case["grant_compact"]),
                    proof_id: text(&p["jti"]),
                    invocation_id: text(&p["ba_inv"]),
                    issued_at: p["iat"].as_i64().unwrap(),
                    nonce: text(&p["nonce"]),
                    target_uri: text(&p["htu"]),
                    intent: intent(&case["context"]["intent"]),
                },
                bounds,
            )
            .unwrap(),
            SigningKind::Proof,
        ),
        _ => panic!("unknown corpus producer"),
    };
    assert_eq!(
        produced.protected_segment,
        parts[0],
        "{}: protected bytes",
        text(&case["id"])
    );
    assert_eq!(
        produced.payload_segment,
        parts[1],
        "{}: payload bytes",
        text(&case["id"])
    );
    let input = SigningInput {
        kind,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    let assembled = match kind {
        SigningKind::SessionBounds => assemble_bounds_statement(&input, &signature, Some(bounds)),
        SigningKind::EnforcementAcknowledgment => {
            assemble_enforcement_acknowledgment(&input, &signature, Some(bounds))
        }
        SigningKind::Proof => {
            bounded_authority_protocol::v2::assemble_compact(&input, &signature, Some(bounds))
        }
        _ => panic!("wrong corpus signing kind"),
    }
    .unwrap();
    assert_eq!(assembled, token, "{}: exact assembly", text(&case["id"]));
}

pub fn run() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/attestation-profiles/session-bounds");
    let mut execution = corpus_execution::Run::new(&root, CERTIFIED_INDEX_SHA256);
    let index_bytes = fs::read(root.join("index.json")).unwrap();
    assert_eq!(hex(&index_bytes), CERTIFIED_INDEX_SHA256, "certified index");
    let index: Value = serde_json::from_slice(&index_bytes).unwrap();
    let mut documents = BTreeMap::new();
    for entry in index["files"].as_array().unwrap() {
        let name = text(&entry["path"]);
        let data = fs::read(root.join(&name)).unwrap();
        assert!(data.len() <= 65536, "corpus byte bound");
        assert_eq!(hex(&data), text(&entry["sha256"]), "indexed file hash");
        let value: Value = serde_json::from_slice(&data).unwrap();
        assert!(documents.insert(name, value).is_none());
    }
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let mut wanted: BTreeSet<_> = documents.keys().cloned().collect();
    wanted.insert("index.json".into());
    assert_eq!(actual, wanted, "exact corpus inventory");
    let profile = documents.remove("profile.json").unwrap();
    let fingerprints: BTreeSet<_> = profile["verification_keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| {
            String::from_utf8(base64url_encode(&Sha256::digest(
                serde_json::to_vec(key).unwrap(),
            )))
            .unwrap()
        })
        .collect();
    assert_eq!(
        serde_json::to_value(fingerprints).unwrap(),
        index["public_key_fingerprints"],
        "public key census"
    );
    let mut ids = BTreeSet::new();
    let mut families: BTreeMap<String, u64> = BTreeMap::new();
    for (file, document) in &documents {
        for case in document.as_array().unwrap() {
            let id = text(&case["id"]);
            assert!(ids.insert(id.clone()));
            *families.entry(text(&case["family"])).or_default() += 1;
            let kind = case["kind"].as_str().unwrap();
            if matches!(kind, "canonical" | "containment") {
                let b = limits(&case["bounds"]);
                let p = if let Some(recipe) = case.get("recipe") {
                    assert_eq!(recipe["name"], "roots-count");
                    let roots = (0..recipe["count"].as_u64().unwrap())
                        .map(|i| serde_json::json!({"path":format!("/root/{i}"),"mode":"read"}))
                        .collect::<Vec<_>>();
                    policy(
                        &serde_json::json!({"file_system_roots":roots,"command_patterns":[],"network_destinations":[]}),
                    )
                } else {
                    policy(&case["policy"])
                };
                if kind == "canonical" {
                    let result = canonical_bounds(&p, &b);
                    let digest_result = bounds_digest(&p, &b);
                    let mut actual =
                        serde_json::json!({"verdict": corpus_execution::verdict(result.is_ok())});
                    if let Ok(bytes) = &result {
                        actual["canonical"] = serde_json::json!(corpus_execution::encode(bytes));
                        actual["digest"] = serde_json::json!(corpus_execution::encode(
                            digest_result.as_ref().unwrap()
                        ));
                    }
                    execution.record(&id, file, actual);
                    let valid = case["expected"] == "valid";
                    assert_eq!(result.is_ok(), valid, "{id}: canonical verdict");
                    assert_eq!(digest_result.is_ok(), valid, "{id}: digest verdict");
                    if valid {
                        assert_eq!(
                            result.unwrap(),
                            raw(&case["canonical"]),
                            "{id}: canonical bytes"
                        );
                        assert_eq!(
                            digest_result.unwrap(),
                            digest(&case["digest"]),
                            "{id}: policy digest"
                        );
                    }
                } else {
                    let within = within_bounds(&p, &context(&case["context"], b));
                    execution.record(
                        &id,
                        file,
                        serde_json::json!({"verdict": corpus_execution::verdict(within)}),
                    );
                    assert_eq!(within, case["expected"] == "valid", "{id}: containment");
                }
                continue;
            }
            let token = bytes(&case["compact"]);
            let e = &case["context"];
            let valid = case["expected"]["verify"] == "valid";
            let b = match kind {
                "statement" => {
                    let x = statement_expected(e);
                    let decoded = decode_bounds_statement(&token, &x.bounds);
                    let verified = check_bounds_statement(&token, &x);
                    execution.record(&id, file, serde_json::json!({"decode": corpus_execution::verdict(decoded.is_ok()), "verify": corpus_execution::verdict(verified.is_ok())}));
                    assert_eq!(
                        decoded.is_ok(),
                        case["expected"]["decode"] == "valid",
                        "{id}: decode"
                    );
                    assert_eq!(verified.is_ok(), valid, "{id}: verify");
                    if let Ok(facts) = verified {
                        assert_eq!(facts.version, 1);
                        assert!(format!("{facts:?}").contains("redacted"));
                        assert_eq!(format!("{:?}", facts.verification), "SignatureAndBinding");
                        assert_eq!(format!("{:?}", facts.trust), "NotEvaluated");
                        let d = decoded.unwrap();
                        assert_eq!(d.nonce, facts.nonce);
                        assert_eq!(d.bounds_digest, facts.bounds_digest);
                        assert_eq!(facts.statement_digest, Sha256::digest(&token).as_slice());
                    }
                    x.bounds
                }
                "acknowledgment" => {
                    let x = ack_expected(e);
                    let decoded =
                        decode_enforcement_acknowledgment(&token, &x.statement_context.bounds);
                    let verified = check_enforcement_acknowledgment(&token, &x);
                    execution.record(&id, file, serde_json::json!({"decode": corpus_execution::verdict(decoded.is_ok()), "verify": corpus_execution::verdict(verified.is_ok())}));
                    assert_eq!(
                        decoded.is_ok(),
                        case["expected"]["decode"] == "valid",
                        "{id}: decode"
                    );
                    assert_eq!(verified.is_ok(), valid, "{id}: verify");
                    if let Ok(facts) = verified {
                        assert_eq!(facts.version, 1);
                        assert!(format!("{facts:?}").contains("redacted"));
                        assert_eq!(format!("{:?}", facts.verification), "SignatureAndBinding");
                        assert_eq!(format!("{:?}", facts.trust), "NotEvaluated");
                        let d = decoded.unwrap();
                        assert_eq!(d.mechanisms, facts.mechanisms);
                        assert_eq!(d.statement_digest, facts.statement_digest);
                        assert_eq!(d.session_id, facts.session_id);
                    }
                    x.statement_context.bounds
                }
                "session" => {
                    let x = session_expected(e);
                    let credentials = Credentials {
                        grant: bytes(&case["grant_compact"]),
                        proof: token.clone(),
                    };
                    let verified = check_session_proof(&credentials, &x);
                    execution.record(
                        &id,
                        file,
                        serde_json::json!({"verify": corpus_execution::verdict(verified.is_ok())}),
                    );
                    assert_eq!(verified.is_ok(), valid, "{id}: verify");
                    if let Ok(facts) = verified {
                        assert_eq!(format!("{:?}", facts.authorization), "NotEvaluated");
                    }
                    x.statement_context.bounds
                }
                _ => panic!("unknown corpus case kind"),
            };
            if case["producer"] == true {
                producer(case, &profile, &b);
            }
        }
    }
    execution.finish();
    assert_eq!(ids.len() as u64, index["case_count"].as_u64().unwrap());
    assert_eq!(
        serde_json::to_value(families).unwrap(),
        index["family_counts"]
    );
}
