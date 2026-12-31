//! Generated bounded workload fixtures contain public inputs and actual signatures only.
use super::*;
use ed25519_dalek::{Signer, SigningKey as EdKey};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature as EcSignature, SigningKey as EcKey};
use serde_json::{json, Value};
fn seed(label: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(label.as_bytes());
    hash.update(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_be_bytes(),
    );
    hash.update(std::process::id().to_be_bytes());
    hash.finalize().into()
}
fn b64s(bytes: &[u8]) -> String {
    String::from_utf8(bap::base64url_encode(bytes)).unwrap()
}
fn compact(produced: bap::types::ProducedSigningInput, signature: &[u8]) -> String {
    let mut message = produced.message;
    message.push(b'.');
    message.extend_from_slice(&bap::base64url_encode(signature));
    String::from_utf8(message).unwrap()
}
fn value(v: &JsonValue) -> Value {
    match v {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(v) => json!(v),
        JsonValue::Int(v) => json!(v),
        JsonValue::Float(v) => json!(v),
        JsonValue::String(v) => json!(v),
        JsonValue::Array(v) => Value::Array(v.iter().map(value).collect()),
        JsonValue::Object(v) => {
            Value::Object(v.iter().map(|(k, v)| (k.clone(), value(v))).collect())
        }
    }
}
fn arguments() -> JsonValue {
    let mut root: Vec<JsonValue> = (0..256)
        .map(|i| JsonValue::Array(vec![JsonValue::Null; if i < 120 { 7 } else { 6 }]))
        .collect();
    if let JsonValue::Array(first) = &mut root[0] {
        for (i, item) in first.iter_mut().enumerate() {
            *item = JsonValue::String(if i < 5 {
                "s".repeat(8192)
            } else {
                String::new()
            });
        }
    }
    if let JsonValue::Array(second) = &mut root[1] {
        second[0] = JsonValue::Float(-0.0);
        second[1] = JsonValue::Float(1.0);
        second[2] = JsonValue::Int(1);
        second[3] = JsonValue::Bool(true);
    }
    let mut value = JsonValue::Array(root);
    let operation = "read".to_string() + &"x".repeat(124);
    assert!(
        bap::request_digest(&operation, &value, &Bounds::maximum()).is_ok(),
        "valid maximum projected-node workload"
    );
    for position in [5, 6] {
        let mut low = 0usize;
        let mut high = 8192usize;
        while low < high {
            let middle = (low + high).div_ceil(2);
            if let JsonValue::Array(root) = &mut value {
                if let JsonValue::Array(first) = &mut root[0] {
                    first[position] = JsonValue::String("s".repeat(middle));
                }
            }
            if bap::request_digest(&operation, &value, &Bounds::maximum()).is_ok() {
                low = middle
            } else {
                high = middle - 1;
            }
        }
        if let JsonValue::Array(root) = &mut value {
            if let JsonValue::Array(first) = &mut root[0] {
                first[position] = JsonValue::String("s".repeat(low.saturating_sub(1)));
            }
        }
    }
    assert!(bap::request_digest(&operation, &value, &Bounds::maximum()).is_ok());
    value
}
fn operations() -> Vec<bap::types::GrantOperation> {
    let all = JsonValue::Object(vec![("kind".into(), JsonValue::String("all".into()))]);
    (0..64)
        .map(|i| bap::types::GrantOperation {
            name: if i == 0 {
                "read".to_string() + &"x".repeat(124)
            } else {
                format!("other{i}")
            },
            selectors: vec![all.clone(); if i == 0 { 64 } else { 1 }],
        })
        .collect()
}
fn request(grant: &bap::types::GrantInput, key: &[u8]) -> Value {
    json!({"trusted_issuer":{"key_id":grant.key_id,"public_key":b64s(key)},"issuer":grant.issuer,"audience":grant.audiences[0],"evaluation_time":1500,"clock_skew":60,"proof_max_age":300,"method":"POST","target_uri":"https://receiver.example/".to_string()+&"a".repeat(8192-"https://receiver.example/".len()),"invocation_id":"123e4567-e89b-42d3-a456-426614174000","operation":grant.operations[0].name,"cast_arguments":value(&arguments())})
}
fn base(holder: [u8; 32]) -> bap::types::GrantInput {
    bap::types::GrantInput {
        issuer: "i".repeat(512),
        grant_id: "g".repeat(512),
        key_id: "issuer".to_string() + &"a".repeat(122),
        holder_thumbprint: holder,
        issued_at: 1000,
        not_before: 1100,
        expires_at: 2000,
        audiences: (0..64)
            .map(|i| {
                if i == 0 {
                    "a".repeat(512)
                } else {
                    format!("aud{i}")
                }
            })
            .collect(),
        operations: operations(),
    }
}
fn stretch(grant: &mut bap::types::GrantInput, major: u32) {
    let produced = if major == 1 {
        bap::grant_signing_input(grant, &Bounds::maximum())
    } else {
        bap::v2::grant_signing_input(grant, &Bounds::maximum())
    }
    .unwrap();
    let current = bap::base64url_decode(&produced.payload_segment)
        .unwrap()
        .len();
    let extra = (24_500 - current) / 63;
    for audience in &mut grant.audiences[1..] {
        let n = extra.min(512 - audience.len());
        audience.push_str(&"z".repeat(n));
    }
}
fn add_nonce(produced: &mut bap::types::ProducedSigningInput, nonce: &str) {
    let raw = bap::base64url_decode(&produced.payload_segment).unwrap();
    let mut claims = bap::json_decode(&raw, &Bounds::maximum()).unwrap();
    let JsonValue::Object(members) = &mut claims else {
        panic!("actual proof claims");
    };
    assert!(!members.iter().any(|(name, _)| name == "nonce"));
    members.push(("nonce".into(), JsonValue::String(nonce.into())));
    produced.payload_segment =
        bap::base64url_encode(&bap::jcs_encode(&claims, &Bounds::maximum()).unwrap());
    produced.message = produced.protected_segment.clone();
    produced.message.push(b'.');
    produced
        .message
        .extend_from_slice(&produced.payload_segment);
}
fn generated() -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/maximum-workloads.json");
    let saved = json(path);
    let mut cases: Vec<Value> = saved
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["id"] != "maximum-compact-depth-nodes")
        .cloned()
        .collect();
    assert_eq!(
        cases.len(),
        8,
        "retain the original eight public signed workloads"
    );
    cases.push(compact_depth_and_node_workload());
    cases
}
pub(super) fn generated_with_nonce(with_nonce: bool) -> Vec<Value> {
    let mut cases = Vec::new();
    let b = Bounds::maximum();
    for major in [1, 2] {
        let suite = if major == 1 {
            "ed25519"
        } else {
            "ed25519-ranges"
        };
        let issuer = EdKey::from_bytes(&seed("maximum issuer"));
        let holder = EdKey::from_bytes(&seed("maximum holder"));
        let holder_public = holder.verifying_key().to_bytes();
        let mut grant = base(bap::thumbprint_raw(&holder_public).unwrap());
        stretch(&mut grant, major);
        let produced = if major == 1 {
            bap::grant_signing_input(&grant, &b)
        } else {
            bap::v2::grant_signing_input(&grant, &b)
        }
        .unwrap();
        let signature = issuer.sign(&produced.message).to_bytes();
        let grant_compact = compact(produced, &signature);
        let mut e = request(&grant, &issuer.verifying_key().to_bytes());
        cases.push(json!({"id":format!("maximum-grant-{suite}"),"route":"grant","major":major,"input":{"compact":grant_compact,"issuer":grant.issuer,"audience":grant.audiences[0],"evaluation_time":1500,"clock_skew":60,"key_id":grant.key_id,"public_key":b64s(&issuer.verifying_key().to_bytes())}}));
        let proof = bap::types::ProofInput {
            proof_id: "p".repeat(512),
            method: "POST".into(),
            target_uri: e["target_uri"].as_str().unwrap().into(),
            invocation_id: e["invocation_id"].as_str().unwrap().into(),
            operation: grant.operations[0].name.clone(),
            cast_arguments: arguments(),
            grant_compact: grant_compact.as_bytes().to_vec(),
            holder_public_key: holder_public,
            issued_at: 1400,
        };
        let produced = if major == 1 {
            bap::proof_signing_input(&proof, &b)
        } else {
            bap::v2::proof_signing_input(&proof, &b)
        }
        .unwrap();
        let mut produced = produced;
        if with_nonce {
            add_nonce(&mut produced, &"n".repeat(512));
            e["nonce"] = json!({"required":"n".repeat(512)});
        }
        let signature = holder.sign(&produced.message).to_bytes();
        let proof_compact = compact(produced, &signature);
        cases.push(json!({"id":format!("maximum-http-{suite}"),"route":"http","major":major,"input":{"grant":grant_compact,"proof":proof_compact,"expected":e}}));
        if major == 1 {
            let target =
                "http://127.0.0.1/".to_string() + &"a".repeat(8192 - "http://127.0.0.1/".len());
            let nonce = "n".repeat(512);
            let input = bap::types::LocalLoopbackHttpProofInput {
                proof_id: proof.proof_id,
                method: proof.method,
                target_uri: target.clone(),
                invocation_id: proof.invocation_id,
                operation: proof.operation,
                cast_arguments: proof.cast_arguments,
                grant_compact: proof.grant_compact,
                holder_public_key: holder_public,
                issued_at: 1400,
                nonce: nonce.clone(),
            };
            let produced = bap::local_loopback_http_proof_signing_input(&input, &b).unwrap();
            let signature = holder.sign(&produced.message).to_bytes();
            e["target_uri"] = json!(target);
            e["nonce"] = json!({"required":nonce});
            cases.push(json!({"id":"maximum-loopback","route":"loopback","major":1,"input":{"grant":grant_compact,"proof":compact(produced,&signature),"expected":e}}));
        } else {
            let digest =
                bap::detached_artifact::artifact_digest(b"bounded generated artifact", &b).unwrap();
            let format = "projection".to_string() + &"x".repeat(118);
            let nonce = "n".repeat(512);
            let input = bap::detached_artifact::DetachedArtifactProofInput {
                holder_public_key: holder_public,
                proof_id: proof.proof_id,
                issued_at: 1400,
                nonce: Some(nonce.clone()),
                invocation_id: proof.invocation_id,
                operation: proof.operation,
                grant_compact: proof.grant_compact,
                cast_arguments: proof.cast_arguments,
                artifact_digest: digest,
                artifact_format: format.clone(),
            };
            let produced =
                bap::detached_artifact::detached_artifact_proof_signing_input(&input, &b).unwrap();
            let signature = holder.sign(&produced.message).to_bytes();
            e.as_object_mut().unwrap().remove("method");
            e.as_object_mut().unwrap().remove("target_uri");
            e["artifact_digest"] = json!(b64s(&digest));
            e["artifact_format"] = json!(format);
            e["nonce"] = json!(nonce);
            cases.push(json!({"id":"maximum-artifact","route":"artifact","major":2,"input":{"grant":grant_compact,"proof":compact(produced,&signature),"expected":e}}));
        }
    }
    let issuer = EcKey::from_slice(&seed("maximum EC issuer")).unwrap();
    let holder = EcKey::from_slice(&seed("maximum EC holder")).unwrap();
    let issuer_public: [u8; 65] = issuer
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let holder_public: [u8; 65] = holder
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let grant = base(bap::v3::thumbprint_raw(&holder_public).unwrap());
    let mut e = request(&grant, &issuer_public);
    let mut input = grant;
    let produced = bap::v3::grant_signing_input(&input, &b).unwrap();
    let current = bap::base64url_decode(&produced.payload_segment)
        .unwrap()
        .len();
    let extra = (24_500 - current) / 63;
    for audience in &mut input.audiences[1..] {
        let n = extra.min(512 - audience.len());
        audience.push_str(&"z".repeat(n));
    }
    let produced = bap::v3::grant_signing_input(&input, &b).unwrap();
    let signature: EcSignature = issuer.sign(&produced.message);
    let signature = signature.normalize_s();
    let grant_compact = compact(produced, &signature.to_bytes());
    cases.push(json!({"id":"maximum-grant-es256","route":"grant","major":3,"input":{"compact":grant_compact,"issuer":input.issuer,"audience":input.audiences[0],"evaluation_time":1500,"clock_skew":60,"key_id":input.key_id,"public_key":b64s(&issuer_public)}}));
    let proof = bap::v3::ProofInput {
        proof_id: "p".repeat(512),
        method: "POST".into(),
        target_uri: e["target_uri"].as_str().unwrap().into(),
        invocation_id: e["invocation_id"].as_str().unwrap().into(),
        operation: input.operations[0].name.clone(),
        cast_arguments: arguments(),
        grant_compact: grant_compact.as_bytes().to_vec(),
        holder_public_key: holder_public,
        issued_at: 1400,
    };
    let mut produced = bap::v3::proof_signing_input(&proof, &b).unwrap();
    if with_nonce {
        add_nonce(&mut produced, &"n".repeat(512));
        e["nonce"] = json!({"required":"n".repeat(512)});
    }
    let signature: EcSignature = holder.sign(&produced.message);
    let signature = signature.normalize_s();
    e["trusted_issuer"]["public_key"] = json!(b64s(&issuer_public));
    cases.push(json!({"id":"maximum-http-es256","route":"http","major":3,"input":{"grant":grant_compact,"proof":compact(produced,&signature.to_bytes()),"expected":e}}));
    cases
}
#[test]
fn maximum_workload_fixture_contains_only_public_signed_inputs() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/maximum-workloads.json");
    if std::env::var_os("BAP_WASM_GENERATE").is_some() {
        let cases = generated();
        assert_eq!(cases.len(), 9);
        std::fs::write(&path, serde_json::to_vec(&cases).unwrap()).unwrap();
    }
    let cases = json(path);
    assert_eq!(cases.as_array().unwrap().len(), 9);
    for case in cases.as_array().unwrap() {
        assert!(case["input"].is_object());
        assert!(case["input"].get("private_key").is_none());
    }
}

#[test]
fn tagged_binary_arguments_keep_json_byte_limits_for_json() {
    let b = Bounds::maximum();
    let mut reviewer_shape: Vec<JsonValue> = (0..16)
        .map(|_| JsonValue::Array(vec![JsonValue::Int(1); 250]))
        .collect();
    reviewer_shape.extend((0..7).map(|_| JsonValue::String("s".repeat(8192))));
    let reviewer_shape = JsonValue::Array(reviewer_shape);
    println!(
        "review proposed shape: raw_jcs_bytes={} native_request_valid={}",
        bap::jcs_encode(&reviewer_shape, &b).unwrap().len(),
        bap::v2::request_digest("read", &reviewer_shape, &b).is_ok()
    );
    assert!(bap::v2::request_digest("read", &reviewer_shape, &b).is_err());

    let issuer = EdKey::from_bytes(&seed("binary argument issuer"));
    let holder = EdKey::from_bytes(&seed("binary argument holder"));
    let public = holder.verifying_key().to_bytes();
    let grant = bap::types::GrantInput {
        issuer: "issuer".into(),
        grant_id: "grant".into(),
        key_id: "key".into(),
        holder_thumbprint: bap::thumbprint_raw(&public).unwrap(),
        issued_at: 1000,
        not_before: 1100,
        expires_at: 2000,
        audiences: vec!["audience".into()],
        operations: vec![bap::types::GrantOperation {
            name: "read".into(),
            selectors: vec![JsonValue::Object(vec![(
                "kind".into(),
                JsonValue::String("all".into()),
            )])],
        }],
    };
    let produced = bap::v2::grant_signing_input(&grant, &b).unwrap();
    let grant_bytes = bap::base64url_decode(&produced.payload_segment)
        .unwrap()
        .len();
    let signature = issuer.sign(&produced.message).to_bytes();
    let grant_compact = compact(produced, &signature);
    let arguments = JsonValue::Array(vec![JsonValue::Int(1); 200]);
    let digest = bap::detached_artifact::artifact_digest(b"actual bounded artifact", &b).unwrap();
    let proof = bap::detached_artifact::DetachedArtifactProofInput {
        holder_public_key: public,
        proof_id: "proof".into(),
        issued_at: 1400,
        nonce: None,
        invocation_id: "123e4567-e89b-42d3-a456-426614174000".into(),
        operation: "read".into(),
        grant_compact: grant_compact.as_bytes().to_vec(),
        cast_arguments: arguments.clone(),
        artifact_digest: digest,
        artifact_format: "projection".into(),
    };
    let produced =
        bap::detached_artifact::detached_artifact_proof_signing_input(&proof, &b).unwrap();
    let proof_bytes = bap::base64url_decode(&produced.payload_segment)
        .unwrap()
        .len();
    let signature = holder.sign(&produced.message).to_bytes();
    let credentials = Credentials {
        grant: grant_compact.into_bytes(),
        proof: compact(produced, &signature).into_bytes(),
    };
    let mut expected = ExpectedArtifact {
        trusted_issuer: bap::types::TrustedIssuer {
            key_id: "key".into(),
            public_key: issuer.verifying_key().to_bytes(),
        },
        issuer: "issuer".into(),
        audience: "audience".into(),
        invocation_id: proof.invocation_id,
        operation: "read".into(),
        cast_arguments: arguments.clone(),
        artifact_digest: digest,
        artifact_format: "projection".into(),
        evaluation_time: 1500,
        clock_skew: 60,
        proof_max_age: 300,
        nonce: None,
        bounds: b,
    };
    let sandbox = sandbox(HostLimits::measured(2_000_000_000));
    let baseline =
        bap::detached_artifact::check_detached_artifact_envelope(&credentials, &expected);
    assert!(baseline.is_ok());
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Ok(baseline)
    );
    let mut frame = vec![0; REQUEST_SLOT];
    let length = encode_artifact(&mut frame, &credentials, &expected).unwrap();
    frame.truncate(length);
    let original_frame = frame.clone();
    let encoded = abi::preflight(abi::Route::Artifact, &frame)
        .unwrap()
        .arguments
        .len();
    expected.bounds = Bounds::new(Some(&JsonValue::Object(vec![(
        "json_bytes".into(),
        JsonValue::Int(1000),
    )])))
    .unwrap();
    let native = bap::detached_artifact::check_detached_artifact_envelope(&credentials, &expected);
    assert!(
        native.is_ok(),
        "real signed native positive under tightened JSON bound"
    );
    assert!(grant_bytes < 1000 && proof_bytes < 1000 && encoded > 1000);
    let host = sandbox.check_artifact_envelope(&credentials, &expected);
    frame.truncate(frame.len() - 4);
    let mut tail = [0u8; 128];
    let mut w = abi::Writer::new(&mut tail);
    w.bounds(&expected.bounds).unwrap();
    let tail_length = w.at;
    frame.extend_from_slice(&tail[..tail_length]);
    let bytes = module_bytes();
    let (mut store, instance) = raw_instance(&bytes, MEMORY_MAXIMUM, 2_000_000_000);
    let raw = raw_call(
        &mut store,
        &instance,
        abi::Route::Artifact,
        &frame,
        frame.len() as u32,
    );
    println!("signed JSON bound counterexample: grant_json={grant_bytes} proof_json={proof_bytes} binary_arguments={encoded} json_bound=1000 native_valid={} host_valid={} raw_status={}", native.is_ok(), matches!(host, Ok(Ok(_))), raw.0);
    assert_eq!(
        host,
        Ok(native.clone()),
        "binary encoding is not credential JSON"
    );
    assert_eq!(raw.0, 1, "raw guest must retain native JSON semantics");
    for overrides in [
        vec![(
            "json_bytes".into(),
            JsonValue::Int((proof_bytes - 1) as i64),
        )],
        vec![
            ("json_bytes".into(), JsonValue::Int(1000)),
            ("jcs_bytes".into(), JsonValue::Int(1000)),
        ],
    ] {
        expected.bounds = Bounds::new(Some(&JsonValue::Object(overrides))).unwrap();
        let native =
            bap::detached_artifact::check_detached_artifact_envelope(&credentials, &expected);
        assert_eq!(
            native,
            Err(Invalid),
            "actual compact JSON/JCS remains bounded"
        );
        assert_eq!(
            sandbox.check_artifact_envelope(&credentials, &expected),
            Ok(native)
        );
        let mut frame = original_frame[..original_frame.len() - 4].to_vec();
        let mut tail = [0u8; 128];
        let mut writer = abi::Writer::new(&mut tail);
        writer.bounds(&expected.bounds).unwrap();
        let length = writer.at;
        frame.extend_from_slice(&tail[..length]);
        assert_eq!(
            raw_call(
                &mut store,
                &instance,
                abi::Route::Artifact,
                &frame,
                frame.len() as u32
            )
            .0,
            0
        );
    }
}

fn tree_metrics(value: &JsonValue, depth: usize) -> (usize, usize) {
    let children: Vec<&JsonValue> = match value {
        JsonValue::Array(items) => items.iter().collect(),
        JsonValue::Object(members) => members.iter().map(|(_, value)| value).collect(),
        _ => return (1, 0),
    };
    children
        .into_iter()
        .fold((1, depth), |(nodes, maximum), value| {
            let (count, nested) = tree_metrics(value, depth + 1);
            (nodes + count, maximum.max(nested))
        })
}
pub(super) fn compact_depth_and_node_workload() -> Value {
    let b = Bounds::maximum();
    let issuer = EdKey::from_bytes(&seed("depth issuer"));
    let holder = EdKey::from_bytes(&seed("depth holder"));
    let mut deep = JsonValue::Null;
    for _ in 0..26 {
        deep = JsonValue::Object(vec![("v".into(), deep)]);
    }
    let bulk = JsonValue::Array(
        (0..15)
            .map(|_| JsonValue::Array(vec![JsonValue::Null; 256]))
            .collect(),
    );
    let selector = JsonValue::Object(vec![
        ("kind".into(), JsonValue::String("all".into())),
        (
            "path".into(),
            JsonValue::Array(vec![JsonValue::String("x".into())]),
        ),
        (
            "value".into(),
            JsonValue::Object(vec![("deep".into(), deep), ("nodes".into(), bulk)]),
        ),
    ]);
    let mut grant = bap::types::GrantInput {
        issuer: "issuer".into(),
        grant_id: "grant".into(),
        key_id: "key".into(),
        holder_thumbprint: bap::thumbprint_raw(&holder.verifying_key().to_bytes()).unwrap(),
        issued_at: 1000,
        not_before: 1100,
        expires_at: 2000,
        audiences: vec!["audience".into()],
        operations: vec![bap::types::GrantOperation {
            name: "read".into(),
            selectors: vec![selector],
        }],
    };
    let produced =
        bap::v2::grant_signing_input(&grant, &b).expect("native compact depth candidate");
    let payload = bap::base64url_decode(&produced.payload_segment).unwrap();
    let parsed = bap::json_decode(&payload, &b).unwrap();
    let (nodes, depth) = tree_metrics(&parsed, 1);
    assert_eq!(depth, 32);
    assert!(nodes < 4096);
    let remaining = 4096 - nodes - 1;
    assert!(remaining <= 256);
    let JsonValue::Object(selector) = &mut grant.operations[0].selectors[0] else {
        unreachable!()
    };
    let JsonValue::Object(value) = &mut selector
        .iter_mut()
        .find(|(name, _)| name == "value")
        .unwrap()
        .1
    else {
        unreachable!()
    };
    let JsonValue::Array(nodes) = &mut value
        .iter_mut()
        .find(|(name, _)| name == "nodes")
        .unwrap()
        .1
    else {
        unreachable!()
    };
    nodes.push(JsonValue::Array(vec![JsonValue::Null; remaining]));
    let produced =
        bap::v2::grant_signing_input(&grant, &b).expect("native maximum compact producer");
    let payload = bap::base64url_decode(&produced.payload_segment).unwrap();
    assert_eq!(
        tree_metrics(&bap::json_decode(&payload, &b).unwrap(), 1),
        (4096, 32)
    );
    let signature = issuer.sign(&produced.message).to_bytes();
    json!({"id":"maximum-compact-depth-nodes","route":"grant","major":2,"input":{"compact":compact(produced,&signature),"issuer":grant.issuer,"audience":grant.audiences[0],"evaluation_time":1500,"clock_skew":60,"key_id":grant.key_id,"public_key":b64s(&issuer.verifying_key().to_bytes())}})
}
#[test]
fn native_valid_compact_depth32_and_nodes4096_execute_inside_guest() {
    let case = compact_depth_and_node_workload();
    let input = &case["input"];
    let expected = ExpectedGrant {
        issuer: input["issuer"].as_str().unwrap().into(),
        audience: input["audience"].as_str().unwrap().into(),
        evaluation_time: 1500,
        skew: 60,
        bounds: Bounds::maximum(),
    };
    let trusted = PublicIssuer {
        key_id: input["key_id"].as_str().unwrap().into(),
        public_key: b64(&input["public_key"]),
    };
    let grant = input["compact"].as_str().unwrap().as_bytes();
    let native = bap::v2::verify_grant(
        grant,
        &bap::types::TrustedIssuer {
            key_id: trusted.key_id.clone(),
            public_key: trusted.public_key.clone().try_into().unwrap(),
        },
        &expected,
    );
    assert!(native.is_ok(), "actual native maximum depth/node grant");
    let sandbox = sandbox(HostLimits::measured(2_000_000_000));
    assert_eq!(
        sandbox.verify_grant(2, grant, &trusted, &expected),
        Ok(native.clone())
    );
    let mut frame = vec![0; REQUEST_SLOT];
    let len = encode_grant(&mut frame, grant, &trusted, &expected).unwrap();
    frame.truncate(len);
    let bytes = module_bytes();
    let (mut store, instance) = raw_instance(&bytes, MEMORY_MAXIMUM, 2_000_000_000);
    let (status, response, fuel) = raw_call(
        &mut store,
        &instance,
        abi::Route::Grant(2),
        &frame,
        frame.len() as u32,
    );
    assert_eq!(status, 1);
    let mut reader = abi::Reader::new(&response);
    assert_eq!(abi::read_grant(&mut reader, 2).unwrap(), native.unwrap());
    reader.end().unwrap();
    println!("NATIVE_VALID_COMPACT depth=32 nodes=4096 raw_status={status} fuel={fuel}");
}
