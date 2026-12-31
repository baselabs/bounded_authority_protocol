use bounded_authority_protocol::{
    base64url::base64url_decode,
    consumption_record as cr,
    types::{Credentials, TrustedIssuer},
    Bounds, JsonValue,
};
#[test]
fn independent_consumption_record_corpus() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/conformance/priv/conformance/application-profiles/consumption-record/index.json"
        )))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>(),
        "cbf55444d0ece83365a2f4547c25a81d5d29d00005ac8c74ded23edaf7b54e34"
    );
    let p: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/consumption-record/profile.json"
    )))
    .unwrap();
    let key: [u8; 32] = base64url_decode(p["public_key"].as_str().unwrap().as_bytes())
        .unwrap()
        .try_into()
        .unwrap();
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/consumption-record/cases.json"
    )))
    .unwrap();
    for c in cases.as_array().unwrap() {
        let r = &c["record"];
        let record = cr::ConsumptionRecord {
            amount: r["amount"].as_i64().unwrap(),
            unit: r["unit"].as_str().unwrap().into(),
            endpoint: r["endpoint"].as_str().unwrap().into(),
            event_time: r["event_time"].as_i64().unwrap(),
            grant_id: r["grant_id"].as_str().unwrap().into(),
            invocation_id: r["invocation_id"].as_str().unwrap().into(),
            operation: r["operation"].as_str().unwrap().into(),
            sequence: r["sequence"].as_i64().unwrap(),
        };
        let expected = cr::Expected {
            record,
            trusted_issuer: TrustedIssuer {
                key_id: "root".into(),
                public_key: key,
            },
            issuer: "issuer".into(),
            audience: "A".into(),
            cast_arguments: JsonValue::Object(vec![]),
            evaluation_time: 150,
            clock_skew: 0,
            proof_max_age: 60,
            nonce: None,
            bounds: Bounds::maximum(),
        };
        let raw = c["artifact"].as_str().unwrap().as_bytes();
        assert_eq!(
            cr::decode(raw, &expected.bounds).is_ok(),
            c["decode"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
        let credentials = Credentials {
            grant: c["grant"].as_str().unwrap().as_bytes().to_vec(),
            proof: c["proof"].as_str().unwrap().as_bytes().to_vec(),
        };
        assert_eq!(
            cr::check(&credentials, raw, &expected).is_ok(),
            c["check"].as_bool().unwrap(),
            "{}",
            c["id"]
        );
    }
}
