use bounded_authority_protocol::{
    base64url::base64url_decode,
    delegation as d,
    types::{HistoricalPublicKey, NonceMode, ValidityUpperBound},
    Bounds, JsonValue,
};
#[test]
fn independent_delegation_corpus() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/conformance/priv/conformance/application-profiles/delegated-grant/index.json"
        )))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>(),
        "6c2d53a00840f362aea7b574ddeb3030b0c52aa8d3b735b7c5e4eb1a719dd7cf"
    );
    let p: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/delegated-grant/profile.json"
    )))
    .unwrap();
    let key: [u8; 32] = base64url_decode(p["root_public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/delegated-grant/decode.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        assert_eq!(
            d::decode_grant(
                c["compact"].as_str().unwrap().as_bytes(),
                &Bounds::maximum()
            )
            .is_ok(),
            c["decode"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/delegated-grant/cases.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        let expected = d::Expected {
            root_keys: vec![HistoricalPublicKey {
                key_id: "root".into(),
                public_key: key,
                valid_from: 0,
                valid_before: ValidityUpperBound::Unbounded,
            }],
            issuer: "issuer".into(),
            audience: "A".into(),
            max_depth: c["expected_overrides"]["max_depth"].as_u64().unwrap_or(2) as usize,
            max_withdrawal_age: 120,
            evaluation_time: 200,
            clock_skew: 0,
            bounds: Bounds::maximum(),
        };
        let chain = d::Chain {
            grants: c["grants"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g.as_str().unwrap().as_bytes().to_vec())
                .collect(),
            withdrawal_assertion: c["withdrawal_assertion"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
            withdrawal_content: base64url_decode(
                c["withdrawal_content"].as_str().unwrap().as_bytes(),
            )
            .unwrap(),
        };
        assert_eq!(
            d::check_chain(&chain, &expected).is_ok(),
            c["verify"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
        if c["verify"].as_bool().unwrap() {
            let facts = d::check_chain(&chain, &expected).unwrap();
            let root_digest: [u8; 32] = Sha256::digest(&chain.grants[0]).into();
            assert_eq!(facts.root_digest, root_digest);
            if c["id"] == "offline-depth-one" || c["id"] == "depth-two" {
                let path = facts.offline_path.as_ref().unwrap();
                assert_eq!(path.len(), chain.grants.len());
                for (entry, wire) in path.iter().zip(&chain.grants) {
                    let digest: [u8; 32] = Sha256::digest(wire).into();
                    assert_eq!(entry.digest, digest);
                    assert_eq!((entry.count, entry.value), (3, 5000));
                }
            }
            if c["id"] == "online-depth-one" {
                assert!(facts.offline_path.is_none());
            }
            let leaf = d::ExpectedLeaf {
                method: "POST".into(),
                target_uri: "https://endpoint.example/accept".into(),
                invocation_id: "123e4567-e89b-42d3-a456-426614174000".into(),
                operation: "accept".into(),
                cast_arguments: JsonValue::Object(vec![("amount".into(), JsonValue::Int(10))]),
                proof_max_age: 60,
                nonce_mode: NonceMode::NotRequired,
            };
            assert!(
                d::check_envelope(
                    &chain,
                    c["proof"].as_str().unwrap().as_bytes(),
                    &expected,
                    &leaf
                )
                .is_ok(),
                "{}",
                c["id"]
            );
        }
    }
}

#[test]
fn independent_budget_links() {
    use bounded_authority_protocol::budget_assertion as b;
    let p: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/delegated-grant/profile.json"
    )))
    .unwrap();
    let key: [u8; 32] = base64url_decode(p["root_public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/delegated-grant/budget-links.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        let expected = b::ExpectedLink {
            root_keys: vec![HistoricalPublicKey {
                key_id: "root".into(),
                public_key: key,
                valid_from: 0,
                valid_before: ValidityUpperBound::Unbounded,
            }],
            issuer: "issuer".into(),
            audience: "A".into(),
            parent_min_seq: 3,
            child_min_seq: c["expected_overrides"]["child_min_seq"]
                .as_i64()
                .unwrap_or(3),
            now: 200,
            bounds: Bounds::maximum(),
        };
        let wire = |name: &str| c[name].as_str().unwrap().as_bytes().to_vec();
        let link = b::Link {
            parent_assertion: wire("parent_assertion"),
            parent_grant: wire("parent_grant"),
            child_assertion: wire("child_assertion"),
            child_grant: wire("child_grant"),
        };
        assert_eq!(
            b::verify_link(&link, &expected).is_ok(),
            c["verify"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
}

#[test]
fn delegated_producer_matches_independent_bytes() {
    use bounded_authority_protocol::{
        base64url::base64url_encode,
        json::json_decode,
        types::{GrantInput, GrantOperation},
    };
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/delegated-grant/cases.json"
    )))
    .unwrap();
    let c = &cases[0];
    let wire = c["grants"][1].as_str().unwrap().as_bytes();
    let b = Bounds::maximum();
    let decoded = d::decode_grant(wire, &b).unwrap();
    let g = decoded.grant;
    let parts = wire.split(|b| *b == b'.').collect::<Vec<_>>();
    let payload = json_decode(&base64url_decode(parts[1]).unwrap(), &b).unwrap();
    let o = if let JsonValue::Object(o) = payload {
        o
    } else {
        panic!("payload")
    };
    let ops = if let JsonValue::Array(ops) = &o.iter().find(|(k, _)| k == "operations").unwrap().1 {
        ops.clone()
    } else {
        panic!("operations")
    };
    let operations = ops
        .iter()
        .map(|op| {
            let members = if let JsonValue::Object(o) = op {
                o
            } else {
                panic!("operation")
            };
            let name = if let JsonValue::String(n) =
                &members.iter().find(|(k, _)| k == "name").unwrap().1
            {
                n.clone()
            } else {
                panic!("name")
            };
            let selectors = if let JsonValue::Array(s) =
                &members.iter().find(|(k, _)| k == "selectors").unwrap().1
            {
                s.clone()
            } else {
                panic!("selectors")
            };
            GrantOperation { name, selectors }
        })
        .collect();
    let grant = d::Grant {
        parent_compact: c["grants"][0].as_str().unwrap().as_bytes().to_vec(),
        signer_public_key: decoded.signer_public_key,
        grant: GrantInput {
            issuer: g.issuer,
            grant_id: g.grant_id,
            key_id: g.key_id,
            holder_thumbprint: g.holder_thumbprint,
            issued_at: g.issued_at,
            not_before: g.not_before,
            expires_at: g.expires_at,
            audiences: g.audiences,
            operations,
        },
        depth: decoded.depth,
        offline: decoded.limits,
    };
    let input = d::grant_signing_input(&grant, &b).unwrap();
    assert_eq!(&input.protected_segment, parts[0]);
    assert_eq!(&input.payload_segment, parts[1]);
    let sig: [u8; 64] = base64url_decode(parts[2]).unwrap().try_into().unwrap();
    assert_eq!(d::assemble_compact(&input, &sig, &b).unwrap(), wire);
    assert!(d::assemble_compact(&input, &[0; 64], &b).is_err());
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
        assert!(d::grant_signing_input(&grant, &bounds).is_err(), "{name}");
    }

    assert_eq!(base64url_encode(&sig), parts[2]);
}

#[test]
fn selector_numeric_tags() {
    let rows: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/test_support/delegation_guard_cases.json"
    )))
    .unwrap();
    for c in rows.as_array().unwrap() {
        let key = base64url_decode(c["root_public_key"].as_str().unwrap().as_bytes())
            .unwrap()
            .try_into()
            .unwrap();
        let expected = d::Expected {
            root_keys: vec![HistoricalPublicKey {
                key_id: "root".into(),
                public_key: key,
                valid_from: 0,
                valid_before: ValidityUpperBound::Unbounded,
            }],
            issuer: "issuer".into(),
            audience: "A".into(),
            max_depth: 2,
            max_withdrawal_age: 120,
            evaluation_time: 200,
            clock_skew: 0,
            bounds: Bounds::maximum(),
        };
        let chain = d::Chain {
            grants: c["grants"]
                .as_array()
                .unwrap()
                .iter()
                .map(|g| g.as_str().unwrap().as_bytes().to_vec())
                .collect(),
            withdrawal_assertion: c["withdrawal_assertion"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
            withdrawal_content: base64url_decode(
                c["withdrawal_content"].as_str().unwrap().as_bytes(),
            )
            .unwrap(),
        };
        assert_eq!(
            d::check_chain(&chain, &expected).is_ok(),
            c["verify"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
}
