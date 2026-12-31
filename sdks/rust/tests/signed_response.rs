//! Certified-corpus tests for the `bap-signed-response/http/1` surface.

mod support;

use bounded_authority_protocol::facts::NotEvaluated;
use bounded_authority_protocol::types::{SigningInput, SigningKind};
use bounded_authority_protocol::{
    assemble_signed_response_compact, body_digest, decode_budget_window, decode_signed_response,
    response_digest, response_signing_input, verify_signed_response, Bounds,
    ExpectedSignedResponse, SignatureAndBinding, SignedResponseInput,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::*;

const PROFILE: &str = "signed-response-http";
const INDEX_SHA256: &str = "5617eebddecd01ac1959f77d74b5fd7732164f599da6092d14dc46b94aac42cc";
const CASE_FILES: [&str; 4] = [
    "response-structure-cases.json",
    "response-claim-cases.json",
    "response-verification-cases.json",
    "response-bound-cases.json",
];

fn received_content(profile: &Value, case: &Value) -> Vec<u8> {
    match merged(profile, case).get("content_base64url") {
        Some(Value::String(s)) => b64(s),
        _ => read(PROFILE, profile["content"]["path"].as_str().unwrap()),
    }
}

fn expected(profile: &Value, case: &Value, bounds: Bounds) -> Option<ExpectedSignedResponse> {
    let values = merged(profile, case);
    let content = received_content(profile, case);
    Some(ExpectedSignedResponse {
        responder: key(&profile["responders"], case, "responder", "responder_"),
        issuer: values["issuer"].as_str().unwrap().to_string(),
        audience: values["audience"].as_str().unwrap().to_string(),
        request_digest: typed_digest(values["request_digest"].as_str().unwrap())?,
        status: values["status"].as_i64().unwrap(),
        content,
        context_digest: typed_digest(values["context_digest"].as_str().unwrap())?,
        bounds,
    })
}

#[test]
fn certified_corpus_drives_verdicts_producer_bytes_and_cross_rejection() {
    let index = assert_index(PROFILE, INDEX_SHA256);
    let profile = json(PROFILE, "profile.json");
    let cases = cases(PROFILE, &CASE_FILES);
    assert_eq!(
        cases.len() as u64,
        index["response_cases"].as_u64().unwrap()
    );
    assert_eq!(cases.len(), 193);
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
        let decoded = decode_signed_response(compact, &b);
        let typed = expected(&profile, case, b);
        let verified = match &typed {
            Some(e) => verify_signed_response(compact, e),
            None => Err(bounded_authority_protocol::Invalid),
        };
        assert_eq!(decoded.is_ok(), want["decode"] == "valid", "{id} decode");
        assert_eq!(verified.is_ok(), want["verify"] == "valid", "{id} verify");
        assert_eq!(
            response_digest(compact, &b).is_ok(),
            decoded.is_ok(),
            "{id} digest"
        );
        if let Ok(facts) = &verified {
            assert_eq!(facts.digest, <[u8; 32]>::from(Sha256::digest(compact)));
            assert_eq!(facts.verification, SignatureAndBinding);
            assert_eq!(facts.trust, NotEvaluated);
        }
        for (name, ok) in legacy_verdicts(compact) {
            assert_eq!(ok, accepts(case, name), "{id} cross-profile {name}");
        }
        assert_eq!(
            decode_budget_window(compact, &Bounds::maximum()).is_ok(),
            accepts(case, "budget_window"),
            "{id} budget_window"
        );
        let Ok(decoded) = decoded else { continue };
        let content = received_content(&profile, case);
        if body_digest(&content, &b) != Ok(decoded.body_digest) {
            continue;
        }
        let produced_input = response_signing_input(
            &SignedResponseInput {
                responder_key_id: decoded.responder_key_id.clone(),
                iss: decoded.iss.clone(),
                aud: decoded.aud.clone(),
                issued_at: decoded.issued_at,
                status: decoded.status,
                request_digest: decoded.request_digest,
                content,
                context_digest: decoded.context_digest,
                provenance: decoded.provenance.clone(),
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
            kind: SigningKind::SignedResponse,
            protected_segment: produced_input.protected_segment,
            payload_segment: produced_input.payload_segment,
        };
        assert_eq!(
            assemble_signed_response_compact(&input, &signature, Some(&b)).as_deref(),
            Ok(compact),
            "{id} assembly"
        );
        produced += 1;
    }
    assert_eq!(produced, 55);
}

#[test]
fn body_digest_corpus_including_the_generated_maximum() {
    let cases = json(PROFILE, "body-digest-cases.json");
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let input = &case["input"];
        let content = if let Some(file) = input["content_file"].as_str() {
            read(PROFILE, file)
        } else if let Some(g) = input.get("content_generator") {
            assert_eq!(g["rule"], "byte_i_is_i_mod_251");
            (0..g["length"].as_u64().unwrap())
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect()
        } else {
            b64(input["content_base64url"].as_str().unwrap())
        };
        let Some(b) = bounds(input) else {
            assert_eq!(case["expected"]["verdict"], "invalid", "{id}");
            continue;
        };
        let got = body_digest(&content, &b);
        assert_eq!(got.is_ok(), case["expected"]["verdict"] == "valid", "{id}");
        if let Ok(got) = got {
            assert_eq!(
                got,
                digest(case["expected"]["digest"].as_str().unwrap()),
                "{id}"
            );
        }
    }
}
