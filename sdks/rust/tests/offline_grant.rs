use bounded_authority_protocol::{offline_grant, Bounds};
#[test]
fn independent_offline_corpus() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/conformance/priv/conformance/application-profiles/offline-grant/index.json"
        )))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>(),
        "112ad16803caed765fb6fc23b357c4af62bc75b35057e84090fce82cc315a057"
    );
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/offline-grant/cases.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        assert_eq!(
            offline_grant::decode_grant(
                c["compact"].as_str().unwrap().as_bytes(),
                &Bounds::maximum()
            )
            .is_ok(),
            c["decode"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
}
#[test]
fn independent_signature_corpus() {
    use bounded_authority_protocol::{
        base64url::base64url_decode,
        types::{ExpectedGrant, TrustedIssuer},
    };
    let p: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/offline-grant/profile.json"
    )))
    .unwrap();
    let public: [u8; 32] = base64url_decode(p["root_public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let trusted = TrustedIssuer {
        key_id: "root".into(),
        public_key: public,
    };
    let expected = ExpectedGrant {
        issuer: "issuer".into(),
        audience: "endpoint".into(),
        evaluation_time: 150,
        skew: 0,
        bounds: Bounds::maximum(),
    };
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/offline-grant/cases.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        assert_eq!(
            offline_grant::verify_grant(
                c["compact"].as_str().unwrap().as_bytes(),
                &trusted,
                &expected
            )
            .is_ok(),
            c["verify"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
}
#[test]
fn producer_matches_independent_signed_bytes() {
    use bounded_authority_protocol::{
        base64url::{base64url_decode, base64url_encode},
        json::JsonValue,
        types::{GrantInput, GrantOperation},
    };
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/offline-grant/cases.json"
    )))
    .unwrap();
    let wire = cases[0]["compact"].as_str().unwrap().as_bytes();
    let b = Bounds::maximum();
    let decoded = offline_grant::decode_grant(wire, &b).unwrap();
    let g = decoded.grant;
    let grant = offline_grant::Grant {
        grant: GrantInput {
            key_id: g.key_id,
            issuer: g.issuer,
            grant_id: g.grant_id,
            audiences: g.audiences,
            issued_at: g.issued_at,
            not_before: g.not_before,
            expires_at: g.expires_at,
            holder_thumbprint: g.holder_thumbprint,
            operations: vec![GrantOperation {
                name: "accept".into(),
                selectors: vec![JsonValue::Object(vec![(
                    "kind".into(),
                    JsonValue::String("all".into()),
                )])],
            }],
        },
        limits: decoded.limits,
    };
    let input = offline_grant::grant_signing_input(&grant, &b).unwrap();
    let parts: Vec<_> = wire.split(|c| *c == b'.').collect();
    assert_eq!(input.protected_segment, parts[0]);
    assert_eq!(input.payload_segment, parts[1]);
    let sig: [u8; 64] = base64url_decode(parts[2]).unwrap().try_into().unwrap();
    assert_eq!(
        offline_grant::assemble_compact(&input, &sig, &b).unwrap(),
        wire
    );
    assert_eq!(base64url_encode(&sig), parts[2]);
    for (name, limit) in [
        ("compact_bytes", input.message.len() + 86),
        ("encoded_segment_bytes", input.payload_segment.len() - 1),
        (
            "decoded_segment_bytes",
            base64url_decode(&input.payload_segment).unwrap().len() - 1,
        ),
    ] {
        let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
            name.into(),
            JsonValue::Int(limit as i64),
        )])))
        .unwrap();
        assert!(
            bounded_authority_protocol::v2::grant_signing_input(&grant.grant, &bounds).is_ok(),
            "ordinary control {name}"
        );
        assert!(
            offline_grant::grant_signing_input(&grant, &bounds).is_err(),
            "{name}"
        );
    }
}
#[test]
fn exact_offline_envelope() {
    use bounded_authority_protocol::{
        base64url::base64url_decode,
        json::JsonValue,
        types::{Credentials, ExpectedRequest, NonceMode, TrustedIssuer},
    };
    let p: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/offline-grant/profile.json"
    )))
    .unwrap();
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/offline-grant/cases.json"
    )))
    .unwrap();
    let trusted = TrustedIssuer {
        key_id: "root".into(),
        public_key: base64url_decode(p["root_public_key"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let credentials = Credentials {
        grant: cases[0]["compact"].as_str().unwrap().as_bytes().to_vec(),
        proof: p["proof"].as_str().unwrap().as_bytes().to_vec(),
    };
    let context = ExpectedRequest {
        trusted_issuer: trusted,
        issuer: "issuer".into(),
        audience: "endpoint".into(),
        evaluation_time: 150,
        skew: 0,
        bounds: Bounds::maximum(),
        method: "POST".into(),
        target_uri: "https://endpoint.example/accept".into(),
        invocation_id: "00112233-4455-4677-8899-aabbccddeeff".into(),
        operation: "accept".into(),
        cast_arguments: JsonValue::Object(vec![]),
        proof_max_age: 60,
        nonce_mode: NonceMode::NotRequired,
    };
    use sha2::{Digest, Sha256};
    let facts = offline_grant::check_envelope(&credentials, &context).unwrap();
    assert_eq!(facts.offline_path.len(), 1);
    let digest: [u8; 32] = Sha256::digest(&credentials.grant).into();
    assert_eq!(facts.offline_path[0].digest, digest);
    assert_eq!(
        (facts.offline_path[0].count, facts.offline_path[0].value),
        (3, 5000)
    );
    assert!(bounded_authority_protocol::v2::check_envelope(&credentials, &context).is_err());
}
