//! Certified-corpus tests for the `bap-budget-window/1` surface.

mod support;

use bounded_authority_protocol::facts::{NotEvaluated, SignatureAndWindow};
use bounded_authority_protocol::types::{SigningInput, SigningKind};
use bounded_authority_protocol::{
    allotment_headroom, assemble_budget_window_compact, budget_window_digest,
    budget_window_equivocation, budget_window_grant_digest, budget_window_signing_input,
    decode_budget_window, decode_signed_response, verify_budget_window,
    verify_budget_window_successor, Bounds, BudgetWindowFacts, BudgetWindowInput, Exceeded,
    ExpectedBudgetWindow,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::*;

const PROFILE: &str = "budget-window";
const INDEX_SHA256: &str = "f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143";
const CASE_FILES: [&str; 3] = [
    "attestation-structure-cases.json",
    "attestation-claim-cases.json",
    "attestation-verification-cases.json",
];

/// A typed context, or `None` when the corpus supplies a value the typed Rust call cannot
/// express (a boolean, a negative, or a wrong-width digest): a refusal by construction.
fn expected(profile: &Value, case: &Value, bounds: Bounds) -> Option<ExpectedBudgetWindow> {
    let values = merged(profile, case);
    Some(ExpectedBudgetWindow {
        attestor: key(&profile["attestors"], case, "attestor", "attestor_"),
        issuer: values["issuer"].as_str()?.to_string(),
        audience: values["audience"].as_str()?.to_string(),
        budget: values["budget"].as_str()?.to_string(),
        unit: values["unit"].as_str()?.to_string(),
        grant_digest: typed_digest(values["grant_digest"].as_str()?)?,
        min_seq: values["min_seq"].as_u64()?,
        max_age: values["max_age"].as_u64()?,
        now: values["now"].as_u64()?,
        bounds,
    })
}

fn facts(profile: &Value, record: &Value) -> Option<BudgetWindowFacts> {
    if record.get("use_decoded") == Some(&Value::Bool(true)) {
        return None;
    }
    let compact = record
        .get("compact")
        .or_else(|| record.get("attestation"))?
        .as_str()?
        .as_bytes();
    let mut facts =
        verify_budget_window(compact, &expected(profile, record, Bounds::maximum())?).ok()?;
    if let Some(overrides) = record.get("facts_overrides").and_then(Value::as_object) {
        for (k, v) in overrides {
            match k.as_str() {
                // Forged markers cannot be expressed in the singleton marker types; a facts value
                // whose marker is forged is represented by an invalid version instead.
                "verification" | "trust" => facts.version = 0,
                "digest" => match typed_digest(v.as_str().unwrap()) {
                    Some(d) => facts.digest = d,
                    None => facts.version = 0,
                },
                "allot" => match v.as_u64() {
                    Some(a) => facts.claims.allot = a,
                    None => facts.version = 0,
                },
                other => panic!("unhandled facts override {other}"),
            }
        }
    }
    Some(facts)
}

#[test]
fn certified_corpus_drives_verdicts_producer_bytes_and_cross_rejection() {
    let index = assert_index(PROFILE, INDEX_SHA256);
    let profile = json(PROFILE, "profile.json");
    let cases = cases(PROFILE, &CASE_FILES);
    assert_eq!(
        cases.len() as u64,
        index["attestation_cases"].as_u64().unwrap()
    );
    assert_eq!(cases.len(), 150);
    let mut produced = 0;
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let compact = case["compact"].as_str().unwrap().as_bytes();
        let want = &case["expected"];
        let Some(b) = bounds(case) else {
            assert_eq!(want["decode"], "invalid", "{id}");
            assert_eq!(want["verify"], "invalid", "{id}");
            continue;
        };
        let decoded = decode_budget_window(compact, &b);
        let verified = match expected(&profile, case, b) {
            Some(e) => verify_budget_window(compact, &e),
            None => Err(bounded_authority_protocol::Invalid),
        };
        assert_eq!(decoded.is_ok(), want["decode"] == "valid", "{id} decode");
        assert_eq!(verified.is_ok(), want["verify"] == "valid", "{id} verify");
        assert_eq!(
            budget_window_digest(compact, &b).is_ok(),
            decoded.is_ok(),
            "{id} digest"
        );
        if let Ok(f) = &verified {
            assert_eq!(f.digest, <[u8; 32]>::from(Sha256::digest(compact)));
            assert_eq!(f.verification, SignatureAndWindow);
            assert_eq!(f.trust, NotEvaluated);
        }
        for (name, ok) in legacy_verdicts(compact) {
            assert_eq!(ok, accepts(case, name), "{id} cross-profile {name}");
        }
        assert_eq!(
            decode_signed_response(compact, &Bounds::maximum()).is_ok(),
            accepts(case, "signed_response"),
            "{id} signed_response"
        );
        let Ok(decoded) = decoded else { continue };
        let produced_input = budget_window_signing_input(
            &BudgetWindowInput {
                attestor_key_id: decoded.attestor_key_id.clone(),
                claims: decoded.claims.clone(),
            },
            &b,
        )
        .unwrap_or_else(|_| panic!("{id} producer"));
        let segments: Vec<&[u8]> = compact.split(|c| *c == b'.').collect();
        assert_eq!(produced_input.protected_segment, segments[0], "{id}");
        assert_eq!(produced_input.payload_segment, segments[1], "{id}");
        let signature: [u8; 64] = b64(std::str::from_utf8(segments[2]).unwrap())
            .try_into()
            .unwrap();
        let input = SigningInput {
            kind: SigningKind::BudgetWindow,
            protected_segment: produced_input.protected_segment,
            payload_segment: produced_input.payload_segment,
        };
        assert_eq!(
            assemble_budget_window_compact(&input, &signature, Some(&b)).as_deref(),
            Ok(compact),
            "{id} assembly"
        );
        produced += 1;
    }
    assert_eq!(produced, 44);
}

#[test]
fn helper_corpora_headroom_equivocation_successor_and_grant_digest() {
    let profile = json(PROFILE, "profile.json");

    for case in json(PROFILE, "headroom-cases.json").as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let want = &case["expected"];
        // A boolean, float, string, null, or negative draw cannot be a u64: refused by type.
        let (Some(f), Some(draw)) = (
            facts(&profile, case),
            case["draw"].as_u64().filter(|_| case["draw"].is_u64()),
        ) else {
            assert_eq!(want["verdict"], "exceeded", "{id}");
            continue;
        };
        let got = allotment_headroom(&f, draw);
        if want["verdict"] == "ok" {
            assert_eq!(got, Ok(want["headroom"].as_u64().unwrap()), "{id}");
        } else {
            assert_eq!(got, Err(Exceeded), "{id}");
        }
    }

    for case in json(PROFILE, "equivocation-cases.json").as_array().unwrap() {
        let got = match (facts(&profile, &case["a"]), facts(&profile, &case["b"])) {
            (Some(a), Some(b)) => budget_window_equivocation(&a, &b),
            _ => false,
        };
        assert_eq!(
            got,
            case["expected"]["equivocation"].as_bool().unwrap(),
            "{}",
            case["id"]
        );
    }

    for case in json(PROFILE, "successor-cases.json").as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let want = &case["expected"];
        if want["relation"] == "not_run" {
            continue;
        }
        let previous = facts(&profile, &case["predecessor"]).unwrap_or_else(|| panic!("{id}"));
        let next = facts(&profile, &case["successor"]).unwrap_or_else(|| panic!("{id}"));
        assert_eq!(
            verify_budget_window_successor(&previous, &next, &Bounds::maximum()).is_ok(),
            want["relation"] == "valid",
            "{id}"
        );
    }

    for case in json(PROFILE, "grant-digest-cases.json").as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let input = &case["input"];
        let compact = match input["grant"].as_str() {
            Some(major) => profile["grants"][major]["grant"].as_str().unwrap(),
            None => input["compact"].as_str().unwrap(),
        };
        let Some(b) = bounds(input) else {
            assert_eq!(case["expected"]["verdict"], "invalid", "{id}");
            continue;
        };
        let got = budget_window_grant_digest(compact.as_bytes(), &b);
        assert_eq!(got.is_ok(), case["expected"]["verdict"] == "valid", "{id}");
        if let Ok(got) = got {
            assert_eq!(
                got,
                digest(case["expected"]["digest"].as_str().unwrap()),
                "{id}"
            );
            if let Some(major) = case["expected"]["equals_proof_ath_of"].as_str() {
                let proof = profile["grants"][major]["proof"].as_str().unwrap();
                let payload: Value =
                    serde_json::from_slice(&b64(proof.split('.').nth(1).unwrap())).unwrap();
                assert_eq!(got, digest(payload["ath"].as_str().unwrap()), "{id} ath");
            }
        }
    }
}
