use bounded_authority_protocol::{budget_assertion, Bounds};
#[test]
fn delegated_budget_cannot_restore_parent_spent() {
    use bounded_authority_protocol::{
        base64url::base64url_decode,
        types::{HistoricalPublicKey, ValidityUpperBound},
    };
    let corpus: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/test_support/budget_link_edges.json"
    )))
    .unwrap();
    let key = base64url_decode(corpus["root_public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let expected = budget_assertion::ExpectedLink {
        root_keys: vec![HistoricalPublicKey {
            key_id: "root".into(),
            public_key: key,
            valid_from: 0,
            valid_before: ValidityUpperBound::Unbounded,
        }],
        issuer: "issuer".into(),
        audience: "A".into(),
        parent_min_seq: 3,
        child_min_seq: 3,
        now: 200,
        bounds: Bounds::maximum(),
    };
    for row in corpus["cases"].as_array().unwrap() {
        let bytes = |name: &str| row[name].as_str().unwrap().as_bytes().to_vec();
        let link = budget_assertion::Link {
            parent_assertion: bytes("parent_assertion"),
            parent_grant: bytes("parent_grant"),
            child_assertion: bytes("child_assertion"),
            child_grant: bytes("child_grant"),
        };
        assert_eq!(
            budget_assertion::verify_link(&link, &expected).is_ok(),
            row["verify"].as_bool().unwrap(),
            "{}",
            row["id"]
        );
    }
}
#[test]
fn budget_assertion_surface() {
    assert!(budget_assertion::decode(b"bad", &Bounds::maximum()).is_err());
}
#[test]
fn independent_budget_assertion_corpus() {
    use bounded_authority_protocol::{
        base64url::base64url_decode,
        types::{HistoricalPublicKey, ValidityUpperBound},
    };
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/conformance/priv/conformance/attestation-profiles/budget-assertion/index.json"
        )))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>(),
        "e8d1e8edacfee2ec98b21d842a41392ffa32dee7fa81eac29f45a92c35bd6640"
    );
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/attestation-profiles/budget-assertion/cases.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        let root_keys = c["root_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| HistoricalPublicKey {
                key_id: k["key_id"].as_str().unwrap().into(),
                public_key: base64url_decode(k["public_key"].as_str().unwrap().as_bytes())
                    .unwrap()
                    .try_into()
                    .unwrap(),
                valid_from: k["valid_from"].as_i64().unwrap(),
                valid_before: if k["valid_before"] == "unbounded" {
                    ValidityUpperBound::Unbounded
                } else {
                    ValidityUpperBound::Bounded(k["valid_before"].as_i64().unwrap())
                },
            })
            .collect();
        let o = &c["expected_overrides"];
        let expected = budget_assertion::Expected {
            root_keys,
            issuer: o["issuer"].as_str().unwrap_or("issuer").into(),
            audience: o["audience"].as_str().unwrap_or("A").into(),
            min_seq: o["min_seq"].as_i64().unwrap_or(3),
            now: o["now"].as_i64().unwrap_or(150),
            bounds: Bounds::maximum(),
        };
        let wire = c["compact"].as_str().unwrap().as_bytes();
        assert!(
            bounded_authority_protocol::budget_window::decode_budget_window(wire, &expected.bounds)
                .is_err()
        );
        assert!(bounded_authority_protocol::v1::decode_grant(wire, &expected.bounds).is_err());
        assert!(bounded_authority_protocol::v2::decode_grant(wire, &expected.bounds).is_err());
        assert!(bounded_authority_protocol::v3::decode_grant(wire, &expected.bounds).is_err());
        let decoded = budget_assertion::decode(wire, &expected.bounds);
        assert_eq!(
            decoded.is_ok(),
            c["decode"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
        let result =
            budget_assertion::verify(wire, c["grant"].as_str().unwrap().as_bytes(), &expected);
        assert_eq!(
            result.is_ok(),
            c["verify"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
        if let Ok(facts) = result {
            let d = decoded.as_ref().unwrap();
            let available = d.assertion.cap - d.assertion.spent;
            assert_eq!(budget_assertion::headroom(wire, &facts, available), Ok(0));
            assert!(budget_assertion::headroom(wire, &facts, available + 1).is_err());
        }
        if c["id"] == "valid" {
            let d = decoded.unwrap();
            let si = budget_assertion::signing_input(&d.assertion, &expected.bounds).unwrap();
            let sig: [u8; 64] = base64url_decode(wire.split(|v| *v == b'.').nth(2).unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(
                budget_assertion::assemble_compact(&si, &sig, &expected.bounds).unwrap(),
                wire
            );
        }
    }
}
