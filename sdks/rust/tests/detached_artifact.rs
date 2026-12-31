#[path = "../conformance/support.rs"]
mod corpus_execution;
const CERTIFIED_INDEX_SHA256: &str =
    "537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3";
use bounded_authority_protocol::detached_artifact::*;
use bounded_authority_protocol::facts::NotEvaluated;
use bounded_authority_protocol::types::{
    Credentials, GrantInput, GrantOperation, SigningInput, SigningKind, TrustedIssuer,
};
use bounded_authority_protocol::{
    base64url_decode, base64url_encode, jcs_encode, json_decode, Bounds, Invalid, JsonValue,
};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

fn key(label: &[u8]) -> SigningKey {
    let mut hash = Sha256::new();
    hash.update(label);
    hash.update(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .to_le_bytes(),
    );
    hash.update(std::process::id().to_le_bytes());
    SigningKey::from_bytes(&hash.finalize().into())
}
fn bounds(n: i64) -> bounded_authority_protocol::Result<Bounds> {
    Bounds::new(Some(&JsonValue::Object(vec![(
        "artifact_bytes".into(),
        JsonValue::Int(n),
    )])))
}
fn compact(
    produced: bounded_authority_protocol::types::ProducedSigningInput,
    signer: &SigningKey,
    kind: SigningKind,
) -> Vec<u8> {
    let signature = signer.sign(&produced.message).to_bytes();
    let input = SigningInput {
        kind,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    if kind == SigningKind::DetachedArtifactProof {
        assemble_detached_artifact_compact(&input, &signature, None).unwrap()
    } else {
        bounded_authority_protocol::v2::assemble_compact(&input, &signature, None).unwrap()
    }
}
fn fixture() -> (
    Credentials,
    ExpectedArtifact,
    DetachedArtifactProofInput,
    GrantInput,
    SigningKey,
    SigningKey,
) {
    let issuer = key(b"artifact issuer");
    let holder = key(b"artifact holder");
    let grant_input = GrantInput {
        issuer: "https://issuer.example.test".into(),
        grant_id: "artifact-grant".into(),
        key_id: "issuer".into(),
        holder_thumbprint: bounded_authority_protocol::thumbprint_raw(
            &holder.verifying_key().to_bytes(),
        )
        .unwrap(),
        issued_at: 1000,
        not_before: 1000,
        expires_at: 2000,
        audiences: vec!["receiver".into()],
        operations: vec![GrantOperation {
            name: "ingest".into(),
            selectors: vec![JsonValue::Object(vec![(
                "kind".into(),
                JsonValue::String("all".into()),
            )])],
        }],
    };
    let grant = compact(
        bounded_authority_protocol::v2::grant_signing_input(&grant_input, &Bounds::maximum())
            .unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let proof_input = DetachedArtifactProofInput {
        holder_public_key: holder.verifying_key().to_bytes(),
        proof_id: "artifact-proof".into(),
        issued_at: 1500,
        nonce: None,
        invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
        operation: "ingest".into(),
        grant_compact: grant.clone(),
        cast_arguments: JsonValue::Object(vec![("count".into(), JsonValue::Int(2))]),
        artifact_digest: artifact_digest(b"received exact artifact", &Bounds::maximum()).unwrap(),
        artifact_format: "tool-call-json".into(),
    };
    let expected = ExpectedArtifact {
        trusted_issuer: TrustedIssuer {
            key_id: "issuer".into(),
            public_key: issuer.verifying_key().to_bytes(),
        },
        issuer: grant_input.issuer.clone(),
        audience: "receiver".into(),
        invocation_id: proof_input.invocation_id.clone(),
        operation: proof_input.operation.clone(),
        cast_arguments: proof_input.cast_arguments.clone(),
        artifact_digest: proof_input.artifact_digest,
        artifact_format: proof_input.artifact_format.clone(),
        evaluation_time: 1500,
        clock_skew: 0,
        proof_max_age: 300,
        nonce: None,
        bounds: Bounds::maximum(),
    };
    let proof = compact(
        detached_artifact_proof_signing_input(&proof_input, &expected.bounds).unwrap(),
        &holder,
        SigningKind::DetachedArtifactProof,
    );
    (
        Credentials { grant, proof },
        expected,
        proof_input,
        grant_input,
        issuer,
        holder,
    )
}
fn resign(
    compact: &[u8],
    key: &SigningKey,
    header: bool,
    f: impl FnOnce(&mut Vec<(String, JsonValue)>),
) -> Vec<u8> {
    let mut segments: Vec<Vec<u8>> = compact.split(|b| *b == b'.').map(|s| s.to_vec()).collect();
    let at = if header { 0 } else { 1 };
    let mut value = json_decode(
        &base64url_decode(&segments[at]).unwrap(),
        &Bounds::maximum(),
    )
    .unwrap();
    let JsonValue::Object(ref mut members) = value else {
        panic!("object")
    };
    f(members);
    segments[at] = base64url_encode(&jcs_encode(&value, &Bounds::maximum()).unwrap());
    let mut message = segments[0].clone();
    message.push(b'.');
    message.extend_from_slice(&segments[1]);
    let signature = key.sign(&message).to_bytes();
    message.push(b'.');
    message.extend_from_slice(&base64url_encode(&signature));
    message
}
fn set(m: &mut [(String, JsonValue)], name: &str, v: JsonValue) {
    m.iter_mut().find(|(k, _)| k == name).unwrap().1 = v;
}
#[test]
fn artifact_bounds_and_chunked_digest_are_exact() {
    assert_eq!(Bounds::maximum().artifact_bytes(), 1_073_741_824);
    assert!(bounds(1).is_ok());
    assert!(bounds(1_073_741_824).is_ok());
    assert_eq!(bounds(0), Err(Invalid));
    assert_eq!(bounds(1_073_741_825), Err(Invalid));
    let bytes: Vec<u8> = (0..113).map(|n| (n % 251) as u8).collect();
    let limit = bounds(bytes.len() as i64).unwrap();
    let mut expected = Sha256::new();
    expected.update(b"BAP-ARTIFACT-PROOF\0ARTIFACT\0");
    expected.update(&bytes);
    let want: [u8; 32] = expected.finalize().into();
    assert_eq!(artifact_digest(&bytes, &limit), Ok(want));
    for split in [1, 7, 113] {
        let mut d = ArtifactDigester::new(&limit).unwrap();
        d.update(b"").unwrap();
        for chunk in bytes.chunks(split) {
            d.update(chunk).unwrap();
        }
        assert_eq!(d.finalize(), Ok(want));
    }
    assert_eq!(artifact_digest(b"", &limit), Err(Invalid));
    assert_eq!(
        ArtifactDigester::new(&limit).unwrap().finalize(),
        Err(Invalid)
    );
    assert_eq!(artifact_digest(&[0; 114], &limit), Err(Invalid));
    let mut d = ArtifactDigester::new(&limit).unwrap();
    d.update(&bytes[..112]).unwrap();
    assert_eq!(d.update(&[1, 2]), Err(Invalid));
    assert_eq!(d.finalize(), Err(Invalid));
}
#[test]
fn genuine_envelope_binds_received_digest_format_arguments_and_holder() {
    let (creds, expected, p, _, _, _) = fixture();
    let facts = check_detached_artifact_envelope(&creds, &expected).unwrap();
    assert_eq!(facts.version, 2);
    assert_eq!(facts.authorization, NotEvaluated);
    assert_eq!(facts.artifact_digest, p.artifact_digest);
    assert_eq!(facts.artifact_format, p.artifact_format);
    let inspected = format!("{facts:?}");
    assert!(!inspected.contains("count"));
    assert!(!inspected.contains("received exact artifact"));
    let decoded = decode_detached_artifact_proof(&creds.proof, &expected.bounds).unwrap();
    assert_eq!(decoded.verification, NotEvaluated);
    let mut changed = expected.clone();
    changed.artifact_digest =
        artifact_digest(b"received exact artifacu", &expected.bounds).unwrap();
    assert_eq!(
        check_detached_artifact_envelope(&creds, &changed),
        Err(Invalid)
    );
    changed = expected.clone();
    changed.artifact_format = "other-projection".into();
    assert_eq!(
        check_detached_artifact_envelope(&creds, &changed),
        Err(Invalid)
    );
    changed = expected.clone();
    changed.cast_arguments = JsonValue::Null;
    assert_eq!(
        check_detached_artifact_envelope(&creds, &changed),
        Err(Invalid)
    );
    let mut tampered = creds.clone();
    let last = tampered.proof.len() - 5;
    tampered.proof[last] = if tampered.proof[last] == b'A' {
        b'B'
    } else {
        b'A'
    };
    assert_eq!(
        check_detached_artifact_envelope(&tampered, &expected),
        Err(Invalid)
    );
    let mut wrong_holder = p;
    let other_holder = key(b"other holder");
    wrong_holder.holder_public_key = other_holder.verifying_key().to_bytes();
    let bad = compact(
        detached_artifact_proof_signing_input(&wrong_holder, &expected.bounds).unwrap(),
        &other_holder,
        SigningKind::DetachedArtifactProof,
    );
    assert_eq!(
        check_detached_artifact_envelope(
            &Credentials {
                grant: creds.grant,
                proof: bad
            },
            &expected
        ),
        Err(Invalid)
    );
}
#[test]
fn each_zero_digest_boundary_refuses_before_binding() {
    let (creds, expected, mut p, _, _, holder) = fixture();
    p.artifact_digest = [0; 32];
    assert_eq!(
        detached_artifact_proof_signing_input(&p, &expected.bounds),
        Err(Invalid)
    );
    let mut zero_expected = expected.clone();
    zero_expected.artifact_digest = [0; 32];
    assert_eq!(
        check_detached_artifact_envelope(&creds, &zero_expected),
        Err(Invalid)
    );
    let zero_proof = resign(&creds.proof, &holder, false, |m| {
        set(
            m,
            "ba_art",
            JsonValue::String(String::from_utf8(base64url_encode(&[0; 32])).unwrap()),
        )
    });
    assert_eq!(
        decode_detached_artifact_proof(&zero_proof, &expected.bounds),
        Err(Invalid)
    );
    let zero_creds = Credentials {
        grant: creds.grant,
        proof: zero_proof,
    };
    assert_eq!(
        check_detached_artifact_envelope(&zero_creds, &expected),
        Err(Invalid)
    );
    assert_eq!(
        check_detached_artifact_envelope(&zero_creds, &zero_expected),
        Err(Invalid)
    );
}
#[test]
fn closed_claims_types_encodings_and_assembly() {
    let (creds, expected, p, _, _, holder) = fixture();
    for wrong in [
        "dpop+jwt",
        "ba+loopback-proof",
        "ba+cap",
        "ba+signed-response",
        "ba+budget-window",
        "ba+role-attestation",
        "ba+content-assertion",
        "ba+chain-anchor",
        "ba+key-transition",
        "ba+artifact-proof-es256",
    ] {
        let proof = resign(&creds.proof, &holder, true, |m| {
            set(m, "typ", JsonValue::String(wrong.into()))
        });
        assert_eq!(
            decode_detached_artifact_proof(&proof, &expected.bounds),
            Err(Invalid),
            "{wrong}"
        );
        assert_eq!(
            check_detached_artifact_envelope(
                &Credentials {
                    grant: creds.grant.clone(),
                    proof
                },
                &expected
            ),
            Err(Invalid)
        );
    }
    for width in [31, 33] {
        let proof = resign(&creds.proof, &holder, false, |m| {
            set(
                m,
                "ba_art",
                JsonValue::String(String::from_utf8(base64url_encode(&vec![3; width])).unwrap()),
            )
        });
        assert_eq!(
            decode_detached_artifact_proof(&proof, &expected.bounds),
            Err(Invalid)
        );
    }
    for extra in ["htm", "htu", "unexpected"] {
        let proof = resign(&creds.proof, &holder, false, |m| {
            m.push((extra.into(), JsonValue::String("value".into())))
        });
        assert_eq!(
            decode_detached_artifact_proof(&proof, &expected.bounds),
            Err(Invalid)
        );
    }
    for format in ["".to_string(), "é".into(), "x".repeat(129)] {
        let mut p = p.clone();
        p.artifact_format = format;
        assert_eq!(
            detached_artifact_proof_signing_input(&p, &expected.bounds),
            Err(Invalid)
        );
    }
    for decoder in [
        bounded_authority_protocol::decode_proof,
        bounded_authority_protocol::v2::decode_proof,
        bounded_authority_protocol::decode_local_loopback_http_proof,
    ] {
        assert_eq!(decoder(&creds.proof, &expected.bounds), Err(Invalid));
    }
    assert!(bounded_authority_protocol::v3::decode_proof(&creds.proof, &expected.bounds).is_err());
    for decoder in [
        bounded_authority_protocol::decode_grant,
        bounded_authority_protocol::v2::decode_grant,
    ] {
        assert!(decoder(&creds.proof, &expected.bounds).is_err());
    }
    assert!(bounded_authority_protocol::v3::decode_grant(&creds.proof, &expected.bounds).is_err());
    assert!(
        bounded_authority_protocol::decode_attestation(&creds.proof, &expected.bounds).is_err()
    );
    assert!(
        bounded_authority_protocol::decode_content_assertion(&creds.proof, &expected.bounds)
            .is_err()
    );
    assert!(
        bounded_authority_protocol::decode_signed_response(&creds.proof, &expected.bounds).is_err()
    );
    assert!(
        bounded_authority_protocol::decode_budget_window(&creds.proof, &expected.bounds).is_err()
    );
    let produced = detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap();
    let sig = holder.sign(&produced.message).to_bytes();
    let mut si = SigningInput {
        kind: SigningKind::DetachedArtifactProof,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    assert_eq!(
        assemble_detached_artifact_compact(&si, &sig, None),
        Ok(creds.proof)
    );
    let mut bad_sig = sig;
    bad_sig[32..].fill(255);
    assert_eq!(
        assemble_detached_artifact_compact(&si, &bad_sig, None),
        Err(Invalid)
    );
    si.kind = SigningKind::Proof;
    assert_eq!(
        assemble_detached_artifact_compact(&si, &sig, None),
        Err(Invalid)
    );
}
#[test]
fn grant_and_proof_time_edges_and_nonce_modes() {
    let (_, mut expected, mut p, mut g, issuer, holder) = fixture();
    for skew in [0, 60] {
        for age in [1, 300] {
            expected.clock_skew = skew;
            expected.proof_max_age = age;
            g.issued_at = 1000;
            g.not_before = 1000;
            g.expires_at = 2000;
            p.grant_compact = compact(
                bounded_authority_protocol::v2::grant_signing_input(&g, &expected.bounds).unwrap(),
                &issuer,
                SigningKind::Grant,
            );
            for (iat, ok) in [
                (1500 - age as i64 - skew as i64, true),
                (1500 - age as i64 - skew as i64 - 1, false),
                (1500 + skew as i64, true),
                (1501 + skew as i64, false),
            ] {
                p.issued_at = iat;
                let creds = Credentials {
                    grant: p.grant_compact.clone(),
                    proof: compact(
                        detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap(),
                        &holder,
                        SigningKind::DetachedArtifactProof,
                    ),
                };
                assert_eq!(
                    check_detached_artifact_envelope(&creds, &expected).is_ok(),
                    ok,
                    "proof {skew} {age} {iat}"
                );
            }
            p.issued_at = 1500;
            for field in ["iat", "nbf", "exp"] {
                for delta in [0, 1] {
                    g.issued_at = 1000;
                    g.not_before = 1000;
                    g.expires_at = 2000;
                    let t = if field == "exp" {
                        1500 - skew as i64 + 1 - delta
                    } else {
                        1500 + skew as i64 + delta
                    };
                    match field {
                        "iat" => g.issued_at = t,
                        "nbf" => g.not_before = t,
                        _ => g.expires_at = t,
                    }
                    p.grant_compact = compact(
                        bounded_authority_protocol::v2::grant_signing_input(&g, &expected.bounds)
                            .unwrap(),
                        &issuer,
                        SigningKind::Grant,
                    );
                    let creds = Credentials {
                        grant: p.grant_compact.clone(),
                        proof: compact(
                            detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap(),
                            &holder,
                            SigningKind::DetachedArtifactProof,
                        ),
                    };
                    assert_eq!(
                        check_detached_artifact_envelope(&creds, &expected).is_ok(),
                        delta == 0,
                        "grant {field} {skew} {age} {t}"
                    );
                }
            }
        }
    }
    let (mut creds, mut e, mut p, _, _, holder) = fixture();
    p.nonce = Some("challenge".into());
    creds.proof = compact(
        detached_artifact_proof_signing_input(&p, &e.bounds).unwrap(),
        &holder,
        SigningKind::DetachedArtifactProof,
    );
    assert_eq!(check_detached_artifact_envelope(&creds, &e), Err(Invalid));
    e.nonce = Some("challenge".into());
    assert!(check_detached_artifact_envelope(&creds, &e).is_ok());
    e.nonce = Some("wrong".into());
    assert_eq!(check_detached_artifact_envelope(&creds, &e), Err(Invalid));
}

fn corpus_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/application-profiles/detached-artifact")
}
fn corpus_file(name: &str) -> Vec<u8> {
    std::fs::read(corpus_root().join(name)).expect("independent corpus file")
}
fn corpus_json(name: &str) -> serde_json::Value {
    serde_json::from_slice(&corpus_file(name)).unwrap()
}
fn raw_digest(v: &serde_json::Value) -> Option<[u8; 32]> {
    base64url_decode(v.as_str()?.as_bytes())
        .ok()?
        .try_into()
        .ok()
}
fn tagged(value: &serde_json::Value) -> JsonValue {
    json_decode(&serde_json::to_vec(value).unwrap(), &Bounds::maximum()).unwrap()
}
#[test]
fn independent_corpus_pins_every_file_and_all_profile_verdicts() {
    let mut execution = corpus_execution::Run::new(&corpus_root(), CERTIFIED_INDEX_SHA256);
    let declaring = execution
        .cases
        .iter()
        .map(|(file, case)| (case["id"].as_str().unwrap().to_owned(), file.clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let index_raw = corpus_file("index.json");
    let sha = hex(&Sha256::digest(&index_raw));
    assert_eq!(sha, CERTIFIED_INDEX_SHA256);
    let index: serde_json::Value = serde_json::from_slice(&index_raw).unwrap();
    for entry in index["files"].as_array().unwrap() {
        let raw = corpus_file(entry["path"].as_str().unwrap());
        let sha = hex(&Sha256::digest(&raw));
        assert_eq!(sha, entry["sha256"].as_str().unwrap());
    }
    let profile = corpus_json("profile.json");
    let mut cases = corpus_json("proof-cases.json").as_array().unwrap().clone();
    cases.extend(
        corpus_json("proof-edge-cases.json")
            .as_array()
            .unwrap()
            .clone(),
    );
    assert_eq!(cases.len(), 112);
    assert_eq!(cases.len() as u64, index["proof_cases"].as_u64().unwrap());
    let mut producers = 0;
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let compact = case["compact"].as_str().unwrap().as_bytes();
        let override_value = case.get("bounds").cloned().unwrap_or(serde_json::json!({}));
        let Ok(b) = Bounds::new(Some(&tagged(&override_value))) else {
            execution.record(
                id,
                &declaring[id],
                serde_json::json!({"decode": "invalid", "verify": "invalid"}),
            );
            assert_eq!(case["expected"]["decode"], "invalid", "{id}");
            continue;
        };
        let mut e = profile["expected"].as_object().unwrap().clone();
        if let Some(overrides) = case
            .get("expected_overrides")
            .and_then(serde_json::Value::as_object)
        {
            e.extend(overrides.clone());
        }
        let expected = raw_digest(&e["artifact_digest"]).map(|digest| ExpectedArtifact {
            trusted_issuer: TrustedIssuer {
                key_id: profile["issuer"]["key_id"].as_str().unwrap().into(),
                public_key: raw_digest(&profile["issuer"]["public_key"]).unwrap(),
            },
            issuer: e["issuer"].as_str().unwrap().into(),
            audience: e["audience"].as_str().unwrap().into(),
            invocation_id: e["invocation_id"].as_str().unwrap().into(),
            operation: e["operation"].as_str().unwrap().into(),
            cast_arguments: tagged(&e["cast_arguments"]),
            artifact_digest: digest,
            artifact_format: e["artifact_format"].as_str().unwrap().into(),
            evaluation_time: e["evaluation_time"].as_i64().unwrap(),
            clock_skew: e["clock_skew"].as_u64().unwrap(),
            proof_max_age: e["proof_max_age"].as_u64().unwrap(),
            nonce: e["nonce"].as_str().map(str::to_string),
            bounds: b,
        });
        let grant = case
            .get("grant_compact")
            .unwrap_or(&profile["grant_compact"])
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec();
        let creds = Credentials {
            grant: grant.clone(),
            proof: compact.to_vec(),
        };
        let decoded = decode_detached_artifact_proof(compact, &b);
        let verified = expected.as_ref().map_or(Err(Invalid), |e| {
            check_detached_artifact_envelope(&creds, e)
        });
        execution.record(id, &declaring[id], serde_json::json!({"decode": corpus_execution::verdict(decoded.is_ok()), "verify": corpus_execution::verdict(verified.is_ok())}));
        assert_eq!(
            decoded.is_ok(),
            case["expected"]["decode"] == "valid",
            "{id} decode"
        );
        assert_eq!(
            verified.is_ok(),
            case["expected"]["verify"] == "valid",
            "{id} verify"
        );
        if let Ok(facts) = verified {
            assert_eq!(facts.version, 2);
            assert_eq!(facts.authorization, NotEvaluated);
        }
        if id == "valid" {
            let decoded = decoded.unwrap();
            let produced = detached_artifact_proof_signing_input(
                &DetachedArtifactProofInput {
                    holder_public_key: raw_digest(&profile["holder_public_key"]).unwrap(),
                    proof_id: decoded.proof_id,
                    issued_at: decoded.issued_at,
                    nonce: decoded.nonce,
                    invocation_id: decoded.invocation_id,
                    operation: decoded.operation,
                    grant_compact: grant,
                    cast_arguments: tagged(&e["cast_arguments"]),
                    artifact_digest: decoded.artifact_digest,
                    artifact_format: decoded.artifact_format,
                },
                &b,
            )
            .unwrap();
            let segments: Vec<&[u8]> = compact.split(|b| *b == b'.').collect();
            assert_eq!(produced.protected_segment, segments[0]);
            assert_eq!(produced.payload_segment, segments[1]);
            let signature = base64url_decode(segments[2]).unwrap().try_into().unwrap();
            assert_eq!(
                assemble_detached_artifact_compact(
                    &SigningInput {
                        kind: SigningKind::DetachedArtifactProof,
                        protected_segment: produced.protected_segment,
                        payload_segment: produced.payload_segment
                    },
                    &signature,
                    Some(&b)
                ),
                Ok(compact.to_vec())
            );
            producers += 1;
        }
    }
    assert_eq!(producers, 1);
    let cases = corpus_json("digest-cases.json");
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for case in cases {
        let input = &case["input"];
        let b = Bounds::new(Some(&tagged(&input["bounds"]))).unwrap();
        let bytes =
            base64url_decode(input["artifact_base64"].as_str().unwrap().as_bytes()).unwrap();
        let got = artifact_digest(&bytes, &b);
        let mut actual = serde_json::json!({"verdict": corpus_execution::verdict(got.is_ok())});
        if let Ok(digest) = &got {
            actual["digest"] = serde_json::json!(corpus_execution::encode(digest));
        }
        execution.record(case["id"].as_str().unwrap(), "digest-cases.json", actual);
        assert_eq!(
            got.is_ok(),
            case["expected"]["verdict"] == "valid",
            "{}",
            case["id"]
        );
        if let Ok(got) = got {
            assert_eq!(Some(got), raw_digest(&case["expected"]["digest"]));
            for split in [1, 7, bytes.len()] {
                let mut d = ArtifactDigester::new(&b).unwrap();
                for chunk in bytes.chunks(split) {
                    d.update(chunk).unwrap();
                }
                assert_eq!(d.finalize(), Ok(got));
            }
        }
    }
    execution.finish();
}

#[test]
fn matching_request_digest_does_not_bypass_grant_selectors() {
    let (_, expected, mut p, mut g, issuer, holder) = fixture();
    g.operations[0].selectors = vec![JsonValue::Object(vec![
        ("kind".into(), JsonValue::String("equals".into())),
        (
            "path".into(),
            JsonValue::Array(vec![JsonValue::String("count".into())]),
        ),
        ("value".into(), JsonValue::Int(1)),
    ])];
    p.grant_compact = compact(
        bounded_authority_protocol::v2::grant_signing_input(&g, &expected.bounds).unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let proof = compact(
        detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap(),
        &holder,
        SigningKind::DetachedArtifactProof,
    );
    assert_eq!(
        check_detached_artifact_envelope(
            &Credentials {
                grant: p.grant_compact,
                proof
            },
            &expected
        ),
        Err(Invalid)
    );
}

#[test]
fn compiled_artifact_ceiling_accepts_generated_bytes_in_both_forms() {
    let bounds = Bounds::maximum();
    let bytes = vec![0x61; bounds.artifact_bytes() as usize];
    let whole = artifact_digest(&bytes, &bounds).unwrap();
    let mut stream = ArtifactDigester::new(&bounds).unwrap();
    for chunk in bytes.chunks(1_048_576) {
        stream.update(chunk).unwrap();
    }
    assert_eq!(stream.finalize(), Ok(whole));
}

#[test]
fn grant_signature_and_major_are_checked_on_received_bytes() {
    let (_, expected, mut p, g, issuer, holder) = fixture();
    let mut raw = p.grant_compact.clone();
    let at = raw.len() - 5;
    raw[at] = if raw[at] == b'A' { b'B' } else { b'A' };
    p.grant_compact = raw;
    let proof = compact(
        detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap(),
        &holder,
        SigningKind::DetachedArtifactProof,
    );
    assert_eq!(
        check_detached_artifact_envelope(
            &Credentials {
                grant: p.grant_compact.clone(),
                proof
            },
            &expected
        ),
        Err(Invalid)
    );
    let produced = bounded_authority_protocol::grant_signing_input(&g, &expected.bounds).unwrap();
    let signature = issuer.sign(&produced.message).to_bytes();
    p.grant_compact = bounded_authority_protocol::assemble_compact(
        &SigningInput {
            kind: SigningKind::Grant,
            protected_segment: produced.protected_segment,
            payload_segment: produced.payload_segment,
        },
        &signature,
        None,
    )
    .unwrap();
    let proof = compact(
        detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap(),
        &holder,
        SigningKind::DetachedArtifactProof,
    );
    assert_eq!(
        check_detached_artifact_envelope(
            &Credentials {
                grant: p.grant_compact,
                proof
            },
            &expected
        ),
        Err(Invalid)
    );
}
#[test]
fn assembly_revalidates_forged_input_and_canonical_point_bytes() {
    let (_, expected, p, _, _, holder) = fixture();
    let produced = detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap();
    let signature = holder.sign(&produced.message).to_bytes();
    let input = SigningInput {
        kind: SigningKind::DetachedArtifactProof,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    let mut small_r = signature;
    small_r[..32].fill(0);
    small_r[0] = 1;
    assert_eq!(
        assemble_detached_artifact_compact(&input, &small_r, None),
        Err(Invalid)
    );
    let mut noncanonical_r = signature;
    noncanonical_r[..32].fill(255);
    noncanonical_r[0] = 237;
    noncanonical_r[31] = 127;
    assert_eq!(
        assemble_detached_artifact_compact(&input, &noncanonical_r, None),
        Err(Invalid)
    );
    let mut noncanonical_s = signature;
    noncanonical_s[32..].fill(255);
    assert_eq!(
        assemble_detached_artifact_compact(&input, &noncanonical_s, None),
        Err(Invalid)
    );
    let mut forged = input;
    let mut payload = json_decode(
        &base64url_decode(&forged.payload_segment).unwrap(),
        &expected.bounds,
    )
    .unwrap();
    let JsonValue::Object(ref mut members) = payload else {
        panic!("object")
    };
    members.push(("htm".into(), JsonValue::String("POST".into())));
    forged.payload_segment = base64url_encode(&jcs_encode(&payload, &expected.bounds).unwrap());
    assert_eq!(
        assemble_detached_artifact_compact(&forged, &signature, None),
        Err(Invalid)
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut output, byte| {
        write!(output, "{byte:02x}").unwrap();
        output
    })
}

#[test]
fn producer_revalidates_serialized_json_and_decoded_segment_bounds() {
    let (_, _, proof, _, _, _) = fixture();
    for name in [
        "json_bytes",
        "decoded_segment_bytes",
        "encoded_segment_bytes",
        "compact_bytes",
    ] {
        let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
            name.into(),
            JsonValue::Int(1),
        )])))
        .unwrap();
        assert_eq!(
            detached_artifact_proof_signing_input(&proof, &bounds).map(|_| ()),
            Err(Invalid),
            "{name}"
        );
    }
}

fn externally_signed(
    input: bounded_authority_protocol::types::ProducedSigningInput,
    key: &SigningKey,
) -> Vec<u8> {
    let signature = key.sign(&input.message).to_bytes();
    let mut bytes = input.message;
    bytes.push(b'.');
    bytes.extend_from_slice(&base64url_encode(&signature));
    bytes
}
#[test]
fn every_existing_verifier_refuses_artifact_bytes_with_real_positive_controls() {
    use bap::types::{
        AttestationInput, ExpectedAttestation, ExpectedGrant, ExpectedRequest, HistoricalPublicKey,
        LocalLoopbackHttpProofInput, NonceMode, Role, ValidityUpperBound,
    };
    use bounded_authority_protocol as bap;
    let (artifact, context, proof_input, grant_input, issuer, holder) = fixture();
    let b = Bounds::maximum();
    for (profile, verify_grant, check) in [
        (
            "priv/conformance/v1/corpus",
            bap::verify_grant
                as fn(&[u8], &TrustedIssuer, &ExpectedGrant) -> bap::Result<bap::facts::GrantFacts>,
            bap::check_envelope
                as fn(&Credentials, &ExpectedRequest) -> bap::Result<bap::facts::EnvelopeFacts>,
        ),
        (
            "priv/conformance/v2/corpus",
            bap::v2::verify_grant
                as fn(&[u8], &TrustedIssuer, &ExpectedGrant) -> bap::Result<bap::facts::GrantFacts>,
            bap::v2::check_envelope
                as fn(&Credentials, &ExpectedRequest) -> bap::Result<bap::facts::EnvelopeFacts>,
        ),
    ] {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("conformance")
            .join(profile)
            .join("cases/envelope/check.json");
        let cases: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let case = cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["expected"]["verdict"] == "valid")
            .unwrap();
        let i = &case["input"];
        let e = &i["expected"];
        let trusted = TrustedIssuer {
            key_id: e["trusted_issuer"]["key_id"].as_str().unwrap().into(),
            public_key: raw_digest(&e["trusted_issuer"]["public_key"]).unwrap(),
        };
        let grant_expected = ExpectedGrant {
            issuer: e["issuer"].as_str().unwrap().into(),
            audience: e["audience"].as_str().unwrap().into(),
            evaluation_time: e["evaluation_time"].as_i64().unwrap(),
            skew: e["clock_skew"].as_u64().unwrap(),
            bounds: b,
        };
        let expected = ExpectedRequest {
            issuer: grant_expected.issuer.clone(),
            audience: grant_expected.audience.clone(),
            evaluation_time: grant_expected.evaluation_time,
            skew: grant_expected.skew,
            bounds: b,
            method: e["method"].as_str().unwrap().into(),
            target_uri: e["target_uri"].as_str().unwrap().into(),
            invocation_id: e["invocation_id"].as_str().unwrap().into(),
            operation: e["operation"].as_str().unwrap().into(),
            cast_arguments: tagged(&e["cast_arguments"]),
            proof_max_age: e["proof_max_age"].as_u64().unwrap(),
            nonce_mode: NonceMode::NotRequired,
            trusted_issuer: trusted.clone(),
        };
        let mut creds = Credentials {
            grant: i["grant"].as_str().unwrap().as_bytes().to_vec(),
            proof: i["proof"].as_str().unwrap().as_bytes().to_vec(),
        };
        assert!(
            verify_grant(&creds.grant, &trusted, &grant_expected).is_ok(),
            "{profile} grant control"
        );
        assert!(check(&creds, &expected).is_ok(), "{profile} proof control");
        assert_eq!(
            verify_grant(&artifact.proof, &trusted, &grant_expected),
            Err(Invalid),
            "{profile} artifact as grant"
        );
        refuses_other_profile(&creds.proof, &artifact, &context);
        refuses_other_profile(&creds.grant, &artifact, &context);
        creds.proof = artifact.proof.clone();
        assert_eq!(
            check(&creds, &expected),
            Err(Invalid),
            "{profile} artifact as proof"
        );
    }
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/v3/corpus/cases/envelope/check.json");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let i = &cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "check-envelope-v3-valid")
        .unwrap()["input"];
    let e = &i["expected"];
    let trusted = bap::v3::TrustedIssuer {
        key_id: e["trusted_issuer"]["key_id"].as_str().unwrap().into(),
        public_key: base64url_decode(
            e["trusted_issuer"]["public_key"]
                .as_str()
                .unwrap()
                .as_bytes(),
        )
        .unwrap()
        .try_into()
        .unwrap(),
    };
    let expected = bap::v3::ExpectedRequest {
        issuer: e["issuer"].as_str().unwrap().into(),
        audience: e["audience"].as_str().unwrap().into(),
        evaluation_time: e["evaluation_time"].as_i64().unwrap(),
        skew: e["clock_skew"].as_u64().unwrap(),
        bounds: b,
        method: e["method"].as_str().unwrap().into(),
        target_uri: e["target_uri"].as_str().unwrap().into(),
        invocation_id: e["invocation_id"].as_str().unwrap().into(),
        operation: e["operation"].as_str().unwrap().into(),
        cast_arguments: tagged(&e["cast_arguments"]),
        proof_max_age: e["proof_max_age"].as_u64().unwrap(),
        nonce_mode: NonceMode::NotRequired,
        trusted_issuer: trusted.clone(),
    };
    let eg = ExpectedGrant {
        issuer: expected.issuer.clone(),
        audience: expected.audience.clone(),
        evaluation_time: expected.evaluation_time,
        skew: expected.skew,
        bounds: b,
    };
    let mut creds = Credentials {
        grant: i["grant"].as_str().unwrap().as_bytes().to_vec(),
        proof: i["proof"].as_str().unwrap().as_bytes().to_vec(),
    };
    assert!(bap::v3::verify_grant(&creds.grant, &trusted, &eg).is_ok());
    assert!(bap::v3::check_envelope(&creds, &expected).is_ok());
    assert_eq!(
        bap::v3::verify_grant(&artifact.proof, &trusted, &eg),
        Err(Invalid)
    );
    refuses_other_profile(&creds.proof, &artifact, &context);
    refuses_other_profile(&creds.grant, &artifact, &context);
    creds.proof = artifact.proof.clone();
    assert_eq!(bap::v3::check_envelope(&creds, &expected), Err(Invalid));
    let grant = externally_signed(bap::grant_signing_input(&grant_input, &b).unwrap(), &issuer);
    let local_input = LocalLoopbackHttpProofInput {
        proof_id: "loopback-control".into(),
        method: "POST".into(),
        target_uri: "http://127.0.0.1:8099/callback".into(),
        invocation_id: proof_input.invocation_id.clone(),
        operation: proof_input.operation.clone(),
        cast_arguments: proof_input.cast_arguments.clone(),
        grant_compact: grant.clone(),
        holder_public_key: proof_input.holder_public_key,
        issued_at: 1500,
        nonce: "challenge".into(),
    };
    let proof = externally_signed(
        bap::local_loopback_http_proof_signing_input(&local_input, &b).unwrap(),
        &holder,
    );
    let expected = ExpectedRequest {
        issuer: context.issuer.clone(),
        audience: context.audience.clone(),
        evaluation_time: 1500,
        skew: 0,
        bounds: b,
        method: local_input.method,
        target_uri: local_input.target_uri,
        invocation_id: local_input.invocation_id,
        operation: local_input.operation,
        cast_arguments: local_input.cast_arguments,
        proof_max_age: 300,
        nonce_mode: NonceMode::Required("challenge".into()),
        trusted_issuer: context.trusted_issuer.clone(),
    };
    assert!(bap::check_local_loopback_http_envelope(
        &Credentials {
            grant: grant.clone(),
            proof: proof.clone()
        },
        &expected
    )
    .is_ok());
    refuses_other_profile(&proof, &artifact, &context);
    assert_eq!(
        bap::check_local_loopback_http_envelope(
            &Credentials {
                grant,
                proof: artifact.proof.clone()
            },
            &expected
        ),
        Err(Invalid)
    );
    let historical = HistoricalPublicKey {
        key_id: "issuer".into(),
        public_key: issuer.verifying_key().to_bytes(),
        valid_from: 1000,
        valid_before: ValidityUpperBound::Bounded(2000),
    };
    let role = AttestationInput {
        attestor_key_id: "issuer".into(),
        jti: "role-control".into(),
        key_id: "holder".into(),
        public_key: holder.verifying_key().to_bytes(),
        role: Role::Holder,
        nbf: 1400,
        exp: 1600,
    };
    let expected = ExpectedAttestation {
        attestor: historical.clone(),
        subject_key_id: role.key_id.clone(),
        subject_public_key: role.public_key,
        now: 1500,
        bounds: b,
    };
    let bytes = externally_signed(bap::attestation_signing_input(&role, &b).unwrap(), &issuer);
    assert!(bap::verify_attestation(&bytes, &expected).is_ok());
    refuses_other_profile(&bytes, &artifact, &context);
    assert_eq!(
        bap::verify_attestation(&artifact.proof, &expected),
        Err(Invalid)
    );
    let assertion = bap::ContentAssertionInput {
        attestor_key_id: "issuer".into(),
        jti: "assertion-control".into(),
        iss: context.issuer.clone(),
        aud: context.audience.clone(),
        sub: "subject".into(),
        profile: "projection".into(),
        profile_digest: Sha256::digest(b"projection").into(),
        content_digest: proof_input.artifact_digest,
        generation: 1,
        previous: [0; 32],
        issued_at: 1400,
        not_before: 1400,
        expires_at: 1600,
    };
    let expected = bap::ExpectedContentAssertion {
        attestor: historical.clone(),
        issuer: assertion.iss.clone(),
        audience: assertion.aud.clone(),
        subject: assertion.sub.clone(),
        profile: assertion.profile.clone(),
        profile_digest: assertion.profile_digest,
        content_digest: assertion.content_digest,
        now: 1500,
        bounds: b,
    };
    let bytes = externally_signed(
        bap::assertion_signing_input(&assertion, &b).unwrap(),
        &issuer,
    );
    assert!(bap::verify_content_assertion(&bytes, &expected).is_ok());
    refuses_other_profile(&bytes, &artifact, &context);
    assert_eq!(
        bap::verify_content_assertion(&artifact.proof, &expected),
        Err(Invalid)
    );
    let response = bap::SignedResponseInput {
        responder_key_id: "issuer".into(),
        iss: context.issuer.clone(),
        aud: context.audience.clone(),
        issued_at: 1500,
        status: 200,
        request_digest: proof_input.artifact_digest,
        content: b"response".to_vec(),
        context_digest: proof_input.artifact_digest,
        provenance: vec![],
    };
    let expected = bap::ExpectedSignedResponse {
        responder: historical.clone(),
        issuer: response.iss.clone(),
        audience: response.aud.clone(),
        request_digest: response.request_digest,
        status: 200,
        content: response.content.clone(),
        context_digest: response.context_digest,
        bounds: b,
    };
    let bytes = externally_signed(bap::response_signing_input(&response, &b).unwrap(), &issuer);
    assert!(bap::verify_signed_response(&bytes, &expected).is_ok());
    refuses_other_profile(&bytes, &artifact, &context);
    assert_eq!(
        bap::verify_signed_response(&artifact.proof, &expected),
        Err(Invalid)
    );
    let window = bap::BudgetWindowInput {
        attestor_key_id: "issuer".into(),
        claims: bap::BudgetWindowClaims {
            jti: "budget-control".into(),
            iss: context.issuer.clone(),
            aud: context.audience.clone(),
            budget: "budget".into(),
            grant_digest: proof_input.artifact_digest,
            unit: "count".into(),
            allot: 10,
            seq: 1,
            window_start: 1000,
            window_end: 2000,
            issued_at: 1400,
            not_before: 1400,
            expires_at: 1600,
        },
    };
    let expected = bap::ExpectedBudgetWindow {
        attestor: historical,
        issuer: window.claims.iss.clone(),
        audience: window.claims.aud.clone(),
        budget: window.claims.budget.clone(),
        unit: window.claims.unit.clone(),
        grant_digest: window.claims.grant_digest,
        min_seq: 1,
        max_age: 300,
        now: 1500,
        bounds: b,
    };
    let bytes = externally_signed(
        bap::budget_window_signing_input(&window, &b).unwrap(),
        &issuer,
    );
    assert!(bap::verify_budget_window(&bytes, &expected).is_ok());
    refuses_other_profile(&bytes, &artifact, &context);
    assert_eq!(
        bap::verify_budget_window(&artifact.proof, &expected),
        Err(Invalid)
    );
}

fn refuses_other_profile(candidate: &[u8], artifact: &Credentials, expected: &ExpectedArtifact) {
    assert_eq!(
        decode_detached_artifact_proof(candidate, &expected.bounds),
        Err(Invalid)
    );
    assert_eq!(
        check_detached_artifact_envelope(
            &Credentials {
                grant: artifact.grant.clone(),
                proof: candidate.to_vec()
            },
            expected
        ),
        Err(Invalid)
    );
}

type ArtifactRequestDigest =
    fn(&str, &JsonValue, &Bounds) -> bounded_authority_protocol::Result<Vec<u8>>;

fn request_functions() -> [(&'static str, ArtifactRequestDigest); 3] {
    [
        ("ed25519-base", bounded_authority_protocol::request_digest),
        (
            "ed25519-range-selectors",
            bounded_authority_protocol::v2::request_digest,
        ),
        ("es256", bounded_authority_protocol::v3::request_digest),
    ]
}

#[test]
fn request_operation_ascii_domain() {
    let bounds = Bounds::maximum();
    let mut mismatches = Vec::new();
    for (name, request) in request_functions() {
        assert!(request("read", &JsonValue::Null, &bounds).is_ok());
        assert!(request("bad op", &JsonValue::Null, &bounds).is_ok());
        for value in 0..=255_u32 {
            let operation = char::from_u32(value).unwrap().to_string();
            let want = (0x20..=0x7e).contains(&value);
            if request(&operation, &JsonValue::Null, &bounds).is_ok() != want {
                mismatches.push((name, value));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "operation domain mismatches: {mismatches:?}"
    );
}

#[test]
fn request_operation_empty_and_tightened_length() {
    let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
        "operation_bytes".into(),
        JsonValue::Int(2),
    )])))
    .unwrap();
    let mut empty_accepted = Vec::new();
    for (name, request) in request_functions() {
        assert!(request("  ", &JsonValue::Null, &bounds).is_ok());
        assert!(request("   ", &JsonValue::Null, &bounds).is_err());
        if request("", &JsonValue::Null, &bounds).is_ok() {
            empty_accepted.push(name);
        }
    }
    assert!(
        empty_accepted.is_empty(),
        "empty operation accepted: {empty_accepted:?}"
    );
}

#[test]
fn artifact_digest_claim_refuses_noncanonical_unused_base64url_bits() {
    let (credentials, expected, input, _, _, holder) = fixture();
    check_detached_artifact_envelope(&credentials, &expected).unwrap();
    let canonical = base64url_encode(&input.artifact_digest);
    assert_eq!(canonical.len(), 43);
    assert_eq!(base64url_decode(&canonical).unwrap(), input.artifact_digest);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = alphabet
        .iter()
        .position(|byte| *byte == canonical[42])
        .unwrap();
    assert_eq!(
        last & 3,
        0,
        "canonical 32-byte tail has two unused zero bits"
    );
    let mut spelling = canonical.clone();
    spelling[42] = alphabet[last | 1];
    assert_ne!(spelling, canonical);
    assert_eq!(spelling.len(), canonical.len());
    assert_eq!(base64url_decode(&spelling), Err(Invalid));
    let proof = resign(&credentials.proof, &holder, false, |members| {
        set(
            members,
            "ba_art",
            JsonValue::String(String::from_utf8(spelling).unwrap()),
        );
    });
    assert_eq!(
        decode_detached_artifact_proof(&proof, &expected.bounds),
        Err(Invalid)
    );
    assert_eq!(
        check_detached_artifact_envelope(
            &Credentials {
                grant: credentials.grant,
                proof
            },
            &expected
        ),
        Err(Invalid)
    );
}
#[test]
fn assembly_preserves_real_signed_non_jcs_segments() {
    let (credentials, expected, p, _, _, holder) = fixture();
    let produced = detached_artifact_proof_signing_input(&p, &expected.bounds).unwrap();
    let non_jcs = |segment: &[u8]| {
        let canonical = base64url_decode(segment).unwrap();
        let value = json_decode(&canonical, &expected.bounds).unwrap();
        let JsonValue::Object(members) = &value else {
            panic!("object")
        };
        let entries: Vec<String> = members
            .iter()
            .rev()
            .map(|(key, value)| {
                format!(
                    " {} : {} ",
                    serde_json::to_string(key).unwrap(),
                    String::from_utf8(jcs_encode(value, &expected.bounds).unwrap()).unwrap()
                )
            })
            .collect();
        let raw = format!("{{\n{}\n}}", entries.join(",\n")).into_bytes();
        assert_eq!(
            jcs_encode(
                &json_decode(&raw, &expected.bounds).unwrap(),
                &expected.bounds
            )
            .unwrap(),
            canonical,
            "reordered object retains the same semantic members"
        );
        assert_ne!(jcs_encode(&value, &expected.bounds).unwrap(), raw);
        base64url_encode(&raw)
    };
    let input = SigningInput {
        kind: SigningKind::DetachedArtifactProof,
        protected_segment: non_jcs(&produced.protected_segment),
        payload_segment: non_jcs(&produced.payload_segment),
    };
    let mut message = input.protected_segment.clone();
    message.push(b'.');
    message.extend_from_slice(&input.payload_segment);
    let signature = holder.sign(&message).to_bytes();
    let proof = assemble_detached_artifact_compact(&input, &signature, None).unwrap();
    let mut exact = message;
    exact.push(b'.');
    exact.extend_from_slice(&base64url_encode(&signature));
    assert_eq!(proof, exact, "accepted signing bytes are never rewritten");
    decode_detached_artifact_proof(&proof, &expected.bounds).unwrap();
    check_detached_artifact_envelope(
        &Credentials {
            grant: credentials.grant,
            proof,
        },
        &expected,
    )
    .unwrap();
    let malformed = SigningInput {
        payload_segment: base64url_encode(b"{"),
        ..input
    };
    assert_eq!(
        assemble_detached_artifact_compact(&malformed, &signature, None),
        Err(Invalid)
    );
}

#[test]
fn independent_native_boundary_vectors_all_three_majors() {
    use bounded_authority_protocol as bap;
    let path = corpus_root().with_file_name("detached-artifact-boundaries.json");
    let metadata = std::fs::metadata(&path).unwrap();
    assert!(metadata.is_file() && metadata.len() <= 65_536);
    let raw = std::fs::read(path).unwrap();
    assert_eq!(raw.len() as u64, metadata.len());
    assert_eq!(
        hex(&Sha256::digest(&raw)),
        "d1a3773c53cd3e4d4ab235c7d2ac77df4f92f37566f3778c9aad88d7daf65577"
    );
    let data: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let closed = |v: &serde_json::Value, names: &[&str]| {
        let m = v.as_object().unwrap();
        assert_eq!(m.len(), names.len());
        assert!(names.iter().all(|name| m.contains_key(*name)));
    };
    closed(
        &data,
        &[
            "purpose",
            "revision",
            "private_material_tracked",
            "profiles",
            "cases",
        ],
    );
    assert_eq!(data["purpose"], "signed-native-boundary-regressions");
    assert_eq!(data["revision"], 1);
    assert_eq!(data["private_material_tracked"], false);
    let profiles = data["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 3);
    let cases = data["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 33);
    let mut valid = 0;
    let mut invalid = 0;
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let major = case["major"].as_u64().unwrap();
        let profile = profiles
            .iter()
            .find(|p| p["major"].as_u64() == Some(major))
            .unwrap();
        closed(profile, &["major", "issuer", "expected", "credentials"]);
        let e = &profile["expected"];
        let b = Bounds::maximum();
        closed(
            e,
            &[
                "issuer",
                "audience",
                "evaluation_time",
                "clock_skew",
                "method",
                "target_uri",
                "invocation_id",
                "operation",
                "cast_arguments",
                "proof_max_age",
                "nonce",
            ],
        );
        let mut credentials = Credentials {
            grant: profile["credentials"]["grant"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
            proof: profile["credentials"]["proof"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
        };
        let compact = case["compact"].as_str().unwrap().as_bytes();
        let grant_case = match case["surface"].as_str().unwrap() {
            "grant" => {
                credentials.grant = compact.to_vec();
                if let Some(p) = case.get("proof_compact") {
                    credentials.proof = p.as_str().unwrap().as_bytes().to_vec();
                }
                true
            }
            "proof" => {
                credentials.proof = compact.to_vec();
                false
            }
            _ => panic!("closed surface"),
        };
        let key =
            base64url_decode(profile["issuer"]["public_key"].as_str().unwrap().as_bytes()).unwrap();
        let nonce = if e["nonce"].is_null() {
            bap::types::NonceMode::NotRequired
        } else {
            bap::types::NonceMode::Required(e["nonce"].as_str().unwrap().into())
        };
        let grant_expected = bap::types::ExpectedGrant {
            issuer: e["issuer"].as_str().unwrap().into(),
            audience: e["audience"].as_str().unwrap().into(),
            evaluation_time: e["evaluation_time"].as_i64().unwrap(),
            skew: e["clock_skew"].as_u64().unwrap(),
            bounds: b,
        };
        let (decoded, verified) = if major == 3 {
            let trusted = bap::v3::TrustedIssuer {
                key_id: profile["issuer"]["key_id"].as_str().unwrap().into(),
                public_key: key.try_into().unwrap(),
            };
            let expected = bap::v3::ExpectedRequest {
                trusted_issuer: trusted.clone(),
                issuer: grant_expected.issuer.clone(),
                audience: grant_expected.audience.clone(),
                evaluation_time: grant_expected.evaluation_time,
                skew: grant_expected.skew,
                bounds: b,
                method: e["method"].as_str().unwrap().into(),
                target_uri: e["target_uri"].as_str().unwrap().into(),
                invocation_id: e["invocation_id"].as_str().unwrap().into(),
                operation: e["operation"].as_str().unwrap().into(),
                cast_arguments: tagged(&e["cast_arguments"]),
                proof_max_age: e["proof_max_age"].as_u64().unwrap(),
                nonce_mode: nonce,
            };
            let decoded = if grant_case {
                bap::v3::decode_grant(compact, &b).is_ok()
            } else {
                bap::v3::decode_proof(compact, &b).is_ok()
            };
            if grant_case {
                assert_eq!(
                    bap::v3::verify_grant(compact, &trusted, &grant_expected).is_ok(),
                    case["expected"]["verify"] == "valid",
                    "{id} grant verification"
                );
            }
            (
                decoded,
                bap::v3::check_envelope(&credentials, &expected).is_ok(),
            )
        } else {
            let trusted = TrustedIssuer {
                key_id: profile["issuer"]["key_id"].as_str().unwrap().into(),
                public_key: key.try_into().unwrap(),
            };
            let expected = bap::types::ExpectedRequest {
                trusted_issuer: trusted.clone(),
                issuer: grant_expected.issuer.clone(),
                audience: grant_expected.audience.clone(),
                evaluation_time: grant_expected.evaluation_time,
                skew: grant_expected.skew,
                bounds: b,
                method: e["method"].as_str().unwrap().into(),
                target_uri: e["target_uri"].as_str().unwrap().into(),
                invocation_id: e["invocation_id"].as_str().unwrap().into(),
                operation: e["operation"].as_str().unwrap().into(),
                cast_arguments: tagged(&e["cast_arguments"]),
                proof_max_age: e["proof_max_age"].as_u64().unwrap(),
                nonce_mode: nonce,
            };
            let decoded = match (major, grant_case) {
                (1, true) => bap::v1::decode_grant(compact, &b).is_ok(),
                (1, false) => bap::v1::decode_proof(compact, &b).is_ok(),
                (2, true) => bap::v2::decode_grant(compact, &b).is_ok(),
                (2, false) => bap::v2::decode_proof(compact, &b).is_ok(),
                _ => panic!("closed major"),
            };
            if grant_case {
                let grant = if major == 1 {
                    bap::v1::verify_grant(compact, &trusted, &grant_expected)
                } else {
                    bap::v2::verify_grant(compact, &trusted, &grant_expected)
                };
                assert_eq!(
                    grant.is_ok(),
                    case["expected"]["verify"] == "valid",
                    "{id} grant verification"
                );
            }
            (
                decoded,
                if major == 1 {
                    bap::v1::check_envelope(&credentials, &expected).is_ok()
                } else {
                    bap::v2::check_envelope(&credentials, &expected).is_ok()
                },
            )
        };
        assert_eq!(
            decoded,
            case["expected"]["decode"] == "valid",
            "{id} decode"
        );
        assert_eq!(
            verified,
            case["expected"]["verify"] == "valid",
            "{id} envelope"
        );
        if verified {
            valid += 1;
        } else {
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (6, 27));
    println!("BAP_NATIVE_BOUNDARIES cases=33 valid=6 invalid=27 majors=3 actual_decode_and_envelope=true");
}

#[test]
fn decoded_artifact_fields_retain_the_holder_and_optional_challenge() {
    for challenged in [false, true] {
        let (_, expected, mut input, _, _, holder) = fixture();
        input.nonce = if challenged {
            Some("challenge".into())
        } else {
            None
        };
        let bytes = compact(
            detached_artifact_proof_signing_input(&input, &expected.bounds).unwrap(),
            &holder,
            SigningKind::DetachedArtifactProof,
        );
        let decoded = decode_detached_artifact_proof(&bytes, &expected.bounds).unwrap();
        assert!(decoded.holder_public_key == input.holder_public_key);
        assert!(
            decoded.holder_thumbprint
                == bounded_authority_protocol::thumbprint_raw(&input.holder_public_key).unwrap()
        );
        assert_eq!(decoded.nonce, input.nonce);
        assert_eq!(decoded.issued_at, input.issued_at);
        assert_eq!(decoded.verification, NotEvaluated);
    }
}
