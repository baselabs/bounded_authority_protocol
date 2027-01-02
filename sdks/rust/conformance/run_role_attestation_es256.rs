mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use bap::action_approval::{self, ApprovalContext, Suite, TrustEntry, TrustKey, TrustSnapshot};
use bap::approval_record::RecordBounds;
use bap::error::{Invalid, Result};
use bap::facts::{NotEvaluated, SignatureAndWindow};
use bap::role_attestation_es256 as es256;
use bap::types::{
    ExpectedAnchor, ExpectedKeyTransition, HistoricalPublicKey, Role, SigningKind,
    ValidityUpperBound,
};
use bap::{v1, v2, v3, Bounds};
use bounded_authority_protocol as bap;
use serde_json::{json, Value};

const CERTIFIED_INDEX_SHA256: &str =
    "b958b362149668869c8431cadde11cb8d64a3385bf316bdfb00b34c38c99cb2b";
const PROFILE: &str = "bap-role-attestation-es256/1";

fn corpus_tree() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("conformance/priv/conformance")
}

fn read(path: &str) -> Value {
    serde_json::from_slice(&fs::read(corpus_tree().join(path)).unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn raw(value: &Value) -> Vec<u8> {
    bap::base64url_decode(text(value).as_bytes()).unwrap()
}

fn fixed<const N: usize>(value: &Value) -> Result<[u8; N]> {
    raw(value).try_into().map_err(|_| Invalid)
}

fn integer(value: &Value) -> Result<i64> {
    value.as_i64().ok_or(Invalid)
}

fn upper(value: &Value) -> Result<ValidityUpperBound> {
    if value == "unbounded" {
        Ok(ValidityUpperBound::Unbounded)
    } else {
        integer(value).map(ValidityUpperBound::Bounded)
    }
}

fn bounds(value: Option<&Value>) -> Result<Bounds> {
    if let Some(value) = value {
        let bytes = serde_json::to_vec(value).unwrap();
        Bounds::new(Some(&bap::json_decode(&bytes, &Bounds::maximum())?))
    } else {
        Ok(Bounds::maximum())
    }
}

fn expected(case: &Value, profile: &Value, bounds: Bounds) -> Result<es256::ExpectedAttestation> {
    let override_fields = &case["expected_overrides"];
    if let Some(overrides) = override_fields.as_object() {
        for key in overrides.keys() {
            assert!(
                matches!(
                    key.as_str(),
                    "attestor_key_id"
                        | "attestor_sec1"
                        | "attestor_valid_from"
                        | "attestor_valid_before"
                        | "subject_key_id"
                        | "subject_sec1"
                        | "now"
                ),
                "unknown context override {key}"
            );
        }
    }
    let choose = |key: &str, base: &str, field: &str| {
        override_fields.get(key).unwrap_or(&profile[base][field])
    };
    Ok(es256::ExpectedAttestation {
        attestor: es256::TrustedAttestor {
            key_id: text(choose("attestor_key_id", "attestor", "key_id")).into(),
            public_key: fixed(choose("attestor_sec1", "attestor", "public_key"))?,
            valid_from: integer(choose("attestor_valid_from", "attestor", "valid_from"))?,
            valid_before: upper(choose("attestor_valid_before", "attestor", "valid_before"))?,
        },
        subject_key_id: text(choose("subject_key_id", "subject", "key_id")).into(),
        subject_public_key: fixed(choose("subject_sec1", "subject", "public_key"))?,
        now: integer(override_fields.get("now").unwrap_or(&profile["now"]))?,
        bounds,
    })
}

fn attestation(case: &Value, profile: &Value, limits: Result<Bounds>) -> Value {
    let compact = text(&case["compact"]).as_bytes();
    let decode = limits.and_then(|b| es256::decode_attestation(compact, &b));
    let verify = limits
        .and_then(|b| expected(case, profile, b))
        .and_then(|ctx| es256::verify_attestation(compact, &ctx));
    let decoded = match decode {
        Ok(d) => {
            assert_eq!(d.verification, NotEvaluated);
            assert_eq!(
                format!("{d:?}"),
                "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>"
            );
            json!({
                "version": d.version, "attestor_key_id": d.attestor_key_id, "jti": d.jti,
                "key_id": d.key_id, "public_key": support::encode(&d.public_key),
                "role": d.role.as_str(), "nbf": d.nbf, "exp": d.exp, "verification": "not_evaluated",
            })
        }
        Err(Invalid) => json!("invalid"),
    };
    let facts = match verify {
        Ok(f) => {
            assert_eq!(f.verification, SignatureAndWindow);
            assert_eq!(f.trust, NotEvaluated);
            assert_eq!(
                format!("{f:#?}"),
                "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>"
            );
            json!({
                "version": f.version(), "attestor_key_id": f.attestor_key_id,
                "attestor_key_fingerprint": support::encode(&f.attestor_key_fingerprint),
                "subject_key_id": f.subject_key_id,
                "subject_key_fingerprint": support::encode(&f.subject_key_fingerprint),
                "role": f.role.as_str(), "jti": f.jti, "nbf": f.nbf, "exp": f.exp,
                "verification": "signature_and_window", "trust": "not_evaluated",
            })
        }
        Err(Invalid) => json!("invalid"),
    };
    json!({ "decode": decoded, "verify": facts })
}

fn assembly(case: &Value, limits: Result<Bounds>) -> Value {
    let wire = &case["signing_input"];
    let kind = match text(&wire["kind"]) {
        "role_attestation_es256" => SigningKind::RoleAttestationEs256,
        "role_attestation" => SigningKind::RoleAttestation,
        "content_assertion_es256" => SigningKind::ContentAssertionEs256,
        "grant" => SigningKind::Grant,
        other => panic!("unknown fixture signing kind {other}"),
    };
    let signing = es256::SigningInput {
        kind,
        protected_segment: text(&wire["protected_segment"]).as_bytes().to_vec(),
        payload_segment: text(&wire["payload_segment"]).as_bytes().to_vec(),
        message: text(&wire["message"]).as_bytes().to_vec(),
    };
    let result = limits.and_then(|b| {
        if let Some(value) = case.get("producer") {
            let input = es256::AttestationInput {
                attestor_key_id: text(&value["attestor_key_id"]).into(),
                jti: text(&value["jti"]).into(),
                key_id: text(&value["key_id"]).into(),
                public_key: fixed(&value["public_key"]).unwrap(),
                role: match text(&value["role"]) {
                    "issuer" => Role::Issuer,
                    "holder" => Role::Holder,
                    role => panic!("unknown fixture role {role}"),
                },
                nbf: integer(&value["nbf"]).unwrap(),
                exp: integer(&value["exp"]).unwrap(),
            };
            assert_eq!(
                es256::attestation_signing_input(&input, &b),
                Ok(signing.clone())
            );
        }
        es256::assemble_compact(&signing, &raw(&case["signature"]), Some(&b))
    });
    match result {
        Ok(compact) => json!(String::from_utf8(compact).unwrap()),
        Err(Invalid) => json!("invalid"),
    }
}

fn ed_key(value: &Value) -> HistoricalPublicKey {
    HistoricalPublicKey {
        key_id: text(&value["key_id"]).into(),
        public_key: fixed(&value["public_key"]).unwrap(),
        valid_from: integer(&value["valid_from"]).unwrap(),
        valid_before: upper(&value["valid_before"]).unwrap(),
    }
}

fn ec_key(value: &Value) -> v3::HistoricalPublicKey {
    v3::HistoricalPublicKey {
        key_id: text(&value["key_id"]).into(),
        public_key: fixed(&value["public_key"]).unwrap(),
        valid_from: integer(&value["valid_from"]).unwrap(),
        valid_before: upper(&value["valid_before"]).unwrap(),
    }
}

fn archive_separation(id: &str, foreign: &str, candidate: &[u8], b: Bounds) {
    let (major, kind) = id.split_once('-').unwrap();
    let dir = match kind {
        "anchor" => "boundary-anchor",
        "transition" => "key-transition",
        _ => unreachable!(),
    };
    let doc = read(&format!("{major}/corpus/cases/{dir}/verify.json"));
    let fixture = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| &item["input"])
        .find(|input| input["compact"] == foreign)
        .expect("archive control context");
    let value = &fixture["expected"];
    if kind == "anchor" {
        let ctx = ExpectedAnchor {
            anchor_id: text(&value["anchor_id"]).into(),
            chain_id: text(&value["chain_id"]).into(),
            key_id: text(&value["key_id"]).into(),
            anchored_at: integer(&value["anchored_at"]).unwrap(),
            sequence: integer(&value["sequence"]).unwrap(),
            chain_hash: fixed(&value["chain_hash"]).unwrap(),
            key_fingerprint: fixed(&value["key_fingerprint"]).unwrap(),
            bounds: Some(b),
        };
        let verify = |compact: &[u8]| match major {
            "v1" => v1::verify_historical_anchor(compact, &ed_key(&fixture["key"]), &ctx),
            "v2" => v2::verify_historical_anchor(compact, &ed_key(&fixture["key"]), &ctx),
            "v3" => v3::verify_historical_anchor(compact, &ec_key(&fixture["key"]), &ctx),
            _ => panic!("unknown anchor major {major}"),
        };
        assert!(verify(foreign.as_bytes()).is_ok(), "anchor control refused");
        assert!(matches!(verify(candidate), Err(Invalid)));
    } else {
        let ctx = ExpectedKeyTransition {
            transition_id: text(&value["transition_id"]).into(),
            chain_id: text(&value["chain_id"]).into(),
            effective_at: integer(&value["effective_at"]).unwrap(),
            current_key_id: text(&value["current_key_id"]).into(),
            current_key_fingerprint: fixed(&value["current_key_fingerprint"]).unwrap(),
            next_key_id: text(&value["next_key_id"]).into(),
            next_key_fingerprint: fixed(&value["next_key_fingerprint"]).unwrap(),
            bounds: Some(b),
        };
        let current = &fixture["current_key"];
        let next = &fixture["next_key"];
        let verify = |compact: &[u8]| match major {
            "v1" => v1::verify_key_transition(compact, &ed_key(current), &ed_key(next), &ctx),
            "v2" => v2::verify_key_transition(compact, &ed_key(current), &ed_key(next), &ctx),
            "v3" => v3::verify_key_transition(compact, &ec_key(current), &ec_key(next), &ctx),
            _ => panic!("unknown transition major {major}"),
        };
        assert!(
            verify(foreign.as_bytes()).is_ok(),
            "transition control refused"
        );
        assert!(matches!(verify(candidate), Err(Invalid)));
    }
}

fn string_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| text(v).into())
        .collect()
}

fn approval_separation(case: &Value, foreign: &[u8], candidate: &[u8]) {
    let v = &case["context"];
    let snapshot = &v["snapshot"];
    let suite = match text(&snapshot["suite"]) {
        "eddsa" => Suite::EdDsa,
        "es256" => Suite::Es256,
        other => panic!("unknown trust suite {other}"),
    };
    let entries = snapshot["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let key = &entry["key"];
            TrustEntry {
                issuer: text(&entry["issuer"]).into(),
                roles: string_list(&entry["roles"]),
                key: TrustKey {
                    key_id: text(&key["key_id"]).into(),
                    public_key: raw(&key["public_key"]),
                    valid_from: integer(&key["valid_from"]).unwrap(),
                    valid_before: upper(&key["valid_before"]).unwrap(),
                },
            }
        })
        .collect();
    assert_eq!(v["record_bounds"], json!({}));
    let ctx = ApprovalContext {
        trust_domain: text(&v["trust_domain"]).into(),
        audience: text(&v["audience"]).into(),
        request_id: text(&v["request_id"]).into(),
        revision_digest: fixed(&v["revision_digest"]).unwrap(),
        subject: text(&v["subject"]).into(),
        action: text(&v["action"]).into(),
        resources: string_list(&v["resources"]),
        roles: string_list(&v["roles"]),
        now: integer(&v["now"]).unwrap(),
        max_staleness: integer(&v["max_staleness"]).unwrap(),
        max_lifetime: integer(&v["max_lifetime"]).unwrap(),
        max_active: Some(integer(&v["max_active"]).unwrap()),
        bounds: bounds(v.get("bounds")).unwrap(),
        record_bounds: RecordBounds::default(),
        snapshot: Some(TrustSnapshot {
            suite,
            trust_domain: text(&snapshot["trust_domain"]).into(),
            provenance: text(&snapshot["provenance"]).into(),
            as_of: integer(&snapshot["as_of"]).unwrap(),
            entries,
        }),
    };
    let verify = match text(&case["id"]) {
        "action-approval-eddsa" => action_approval::verify_approval_eddsa,
        "action-approval-es256" => action_approval::verify_approval_es256,
        other => panic!("unknown approval binding {other}"),
    };
    let record = raw(&case["record"]);
    assert!(
        verify(&record, foreign, &ctx).is_ok(),
        "approval control refused"
    );
    assert!(verify(&record, candidate, &ctx).is_err());
}

fn foreign_decoder(id: &str, compact: &[u8], b: &Bounds) -> Option<Result<()>> {
    Some(match id {
        "v1-grant" => v1::decode_grant(compact, b).map(drop),
        "v1-proof" => v1::decode_proof(compact, b).map(drop),
        "v2-grant" => v2::decode_grant(compact, b).map(drop),
        "v2-proof" => v2::decode_proof(compact, b).map(drop),
        "v3-grant" => v3::decode_grant(compact, b).map(drop),
        "v3-proof" => v3::decode_proof(compact, b).map(drop),
        "loopback" => v1::decode_local_loopback_http_proof(compact, b).map(drop),
        "detached-artifact" => {
            bap::detached_artifact::decode_detached_artifact_proof(compact, b).map(drop)
        }
        "permission-answer" => bap::permission_answer::decode_proof(compact, b).map(drop),
        "offline-grant" => bap::offline_grant::decode_grant(compact, b).map(drop),
        "delegated-grant" => bap::delegation::decode_grant(compact, b).map(drop),
        "role-attestation" => bap::role_attestation::decode_attestation(compact, b).map(drop),
        "ca1" => bap::content_assertion::decode_content_assertion(compact, b).map(drop),
        "signed-response" => bap::signed_response::decode_signed_response(compact, b).map(drop),
        "budget-window" => bap::budget_window::decode_budget_window(compact, b).map(drop),
        "ca-es256" => bap::content_assertion_es256::decode_assertion(compact, b).map(drop),
        "budget-assertion" => bap::budget_assertion::decode(compact, b).map(drop),
        "session-bounds" => bap::session_bounds::decode_bounds_statement(compact, b).map(drop),
        "enforcement-acknowledgment" => {
            bap::session_bounds::decode_enforcement_acknowledgment(compact, b).map(drop)
        }
        _ => return None,
    })
}

fn separation(case: &Value, profile: &Value, b: Bounds) -> Option<&'static str> {
    let id = text(&case["id"]);
    let foreign = text(&case["foreign"]);
    let candidate = text(&case["candidate"]).as_bytes();
    let ctx = expected(case, profile, b).unwrap();
    assert!(
        matches!(
            es256::decode_attestation(foreign.as_bytes(), &b),
            Err(Invalid)
        ),
        "{id}"
    );
    assert!(
        matches!(
            es256::verify_attestation(foreign.as_bytes(), &ctx),
            Err(Invalid)
        ),
        "{id}"
    );
    assert!(es256::decode_attestation(candidate, &b).is_ok(), "{id}");
    assert!(es256::verify_attestation(candidate, &ctx).is_ok(), "{id}");
    if let Some(control) = foreign_decoder(id, foreign.as_bytes(), &b) {
        assert!(control.is_ok(), "foreign decoder refused its {id} control");
        assert_eq!(
            foreign_decoder(id, candidate, &b),
            Some(Err(Invalid)),
            "{id}"
        );
    } else if id.ends_with("-anchor") || id.ends_with("-transition") {
        archive_separation(id, foreign, candidate, b);
    } else {
        match id {
            "action-approval-eddsa" | "action-approval-es256" => {
                approval_separation(case, foreign.as_bytes(), candidate)
            }
            "holder-custody" => return Some("holder-custody attestation"),
            _ => panic!("unknown separation surface {id}"),
        }
    }
    if id == "role-attestation" {
        let ed = read("attestation-profiles/role-attestation/v1/profile.json");
        let ctx = bap::types::ExpectedAttestation {
            attestor: ed_key(&ed["attestor"]),
            subject_key_id: text(&ed["subject"]["key_id"]).into(),
            subject_public_key: fixed(&ed["subject"]["public_key"]).unwrap(),
            now: integer(&ed["now"]).unwrap(),
            bounds: b,
        };
        assert!(bap::role_attestation::verify_attestation(foreign.as_bytes(), &ctx).is_ok());
        assert!(matches!(
            bap::role_attestation::verify_attestation(candidate, &ctx),
            Err(Invalid)
        ));
    }
    None
}

#[test]
fn role_attestation_es256_corpus() {
    let relative = "attestation-profiles/role-attestation-es256/v1";
    let (index, cases) = support::load_index(&corpus_tree().join(relative), CERTIFIED_INDEX_SHA256);
    let profile = read(&format!("{relative}/profile.json"));
    assert_eq!(index["profile"], PROFILE);
    assert_eq!(profile["profile"], PROFILE);
    assert_eq!(index["revision"], 1);
    assert_eq!(profile["revision"], 1);
    let mut counts = BTreeMap::new();
    let mut missing = Vec::new();
    let total = cases.len();
    for (_, case) in &cases {
        let kind = text(&case["kind"]);
        *counts.entry(kind).or_insert(0) += 1;
        let limits = bounds(case.get("bounds"));
        let actual = match kind {
            "attestation" => attestation(case, &profile, limits),
            "assembly" => assembly(case, limits),
            "separation" => {
                if let Some(name) = separation(case, &profile, limits.unwrap()) {
                    missing.push(name);
                    continue;
                }
                json!("both_reject")
            }
            other => panic!("unknown case kind {other}"),
        };
        assert_eq!(actual, case["expected"], "{}", case["id"]);
    }
    assert_eq!(
        counts,
        BTreeMap::from([("attestation", 182), ("assembly", 46), ("separation", 28)])
    );
    assert_eq!(json!(counts), profile["case_counts"]);
    assert_eq!(missing, ["holder-custody attestation"]);
    println!(
        "{PROFILE}: {total} cases. One-way separation: {}",
        missing.join(", ")
    );
}
