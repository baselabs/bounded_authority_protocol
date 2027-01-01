// SPDX-License-Identifier: Apache-2.0

mod support;

use bounded_authority_protocol::approval_document::{
    self as approval, Challenge, Context, Credential, ExpectedAnswer, PublicKey,
};
use bounded_authority_protocol::approval_document_v2 as terms_approval;
use bounded_authority_protocol::effect_statement::{self as effect, Expected};
use bounded_authority_protocol::types::{
    GrantInput, GrantOperation, HistoricalPublicKey, SigningInput, ValidityUpperBound,
};
use bounded_authority_protocol::{json_decode, Bounds, Invalid, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fs, path::PathBuf};
use support::{b64, hex};

fn cases(profile: &str) -> Vec<Value> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/application-profiles")
        .join(profile);
    let index: Value = serde_json::from_slice(&fs::read(root.join("index.json")).unwrap()).unwrap();
    let data = fs::read(root.join("cases.json")).unwrap();
    assert_eq!(index["files"].as_array().unwrap().len(), 1);
    assert_eq!(index["files"][0]["path"], "cases.json");
    assert_eq!(index["files"][0]["bytes"], data.len());
    assert_eq!(index["files"][0]["sha256"], hex(&Sha256::digest(&data)));
    let rows: Vec<Value> = serde_json::from_slice(&data).unwrap();
    assert_eq!(index["case_count"], rows.len());
    assert_eq!(
        rows.iter()
            .map(|row| str(&row["id"]))
            .collect::<HashSet<_>>()
            .len(),
        rows.len()
    );
    rows
}

fn str(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn raw(value: &Value) -> Vec<u8> {
    b64(str(value))
}

fn time(value: &Value) -> i64 {
    value.as_i64().unwrap()
}

fn window(value: &Value) -> ValidityUpperBound {
    match value.as_i64() {
        Some(value) => ValidityUpperBound::Bounded(value),
        None => ValidityUpperBound::Unbounded,
    }
}

fn limits(row: &Value) -> Bounds {
    let empty = serde_json::json!({});
    let overrides = serde_json::to_vec(row.get("limits").unwrap_or(&empty)).unwrap();
    Bounds::new(Some(&json_decode(&overrides, &Bounds::maximum()).unwrap())).unwrap()
}

fn verdict<T>(result: Result<T>, row: &Value) -> Option<T> {
    match result {
        Ok(value) => {
            assert_eq!(row["expected"]["verdict"], "valid", "{}", row["id"]);
            Some(value)
        }
        Err(Invalid) => {
            assert_eq!(row["expected"]["verdict"], "invalid", "{}", row["id"]);
            None
        }
    }
}

#[test]
fn replay_approval_documents_and_answers() {
    for row in cases("approval-document") {
        let expected = &row["expected"];
        let bounds = limits(&row);

        match str(&row["surface"]) {
            "document" => {
                let raw_document = raw(&row["document"]);
                if let Some(doc) = verdict(approval::decode(&raw_document, &bounds), &row) {
                    assert_eq!(doc.grant, raw(&expected["grant_payload"]));
                    assert_eq!(approval::encode(&doc, &bounds).unwrap(), raw_document);
                    assert_eq!(
                        approval::digest(&raw_document, &bounds).unwrap().as_slice(),
                        raw(&expected["digest"])
                    );
                    let terms = approval::decode_grant(&raw_document, &bounds).unwrap();
                    assert_eq!(terms.grant_id, "grant-1");
                    let id = str(&row["id"]);
                    if id.starts_with("standing-v") && id.ends_with("-aud-array") {
                        let producer = GrantInput {
                            key_id: str(&row["key_id"]).into(),
                            issuer: terms.issuer,
                            grant_id: terms.grant_id,
                            audiences: terms.audiences,
                            issued_at: terms.issued_at,
                            not_before: terms.not_before,
                            expires_at: terms.expires_at,
                            holder_thumbprint: terms.holder_thumbprint,
                            operations: vec![GrantOperation {
                                name: "read".into(),
                                selectors: vec![json_decode(br#"{"kind":"all"}"#, &bounds).unwrap()],
                            }],
                        };
                        assert_eq!(
                            approval::grant_payload(terms.version, &producer, &bounds).unwrap(),
                            doc.grant
                        );
                    }
                    let input =
                        approval::grant_signing_input(&raw_document, str(&row["key_id"]), &bounds)
                            .unwrap();
                    let mut message = input.protected_segment;
                    message.push(b'.');
                    message.extend_from_slice(&input.payload_segment);
                    assert_eq!(message, str(&expected["signing_input"]).as_bytes());
                    if let Some(invocation) = expected.get("invocation") {
                        let args =
                            json_decode(&serde_json::to_vec(&row["arguments"]).unwrap(), &bounds)
                                .unwrap();
                        let digest =
                            approval::invocation_digest(&doc.grant, "read", &args, &bounds)
                                .expect(id);
                        assert_eq!(digest.as_slice(), raw(invocation));
                    }
                }
            }
            "invocation" => {
                let args =
                    json_decode(&serde_json::to_vec(&row["arguments"]).unwrap(), &bounds).unwrap();
                let result = approval::invocation_digest(
                    &raw(&row["grant_payload"]),
                    str(&row["operation"]),
                    &args,
                    &bounds,
                );
                if let Some(digest) = verdict(result, &row) {
                    assert_eq!(digest.as_slice(), raw(&expected["invocation"]));
                }
            }
            "challenge" => {
                let values = &row["inputs"];
                if values.get("extra").is_some() {
                    assert_eq!(expected["verdict"], "invalid");
                    continue;
                }
                let result = approval::challenge(
                    &Challenge {
                        document_digest: raw(&values["digest"]),
                        case_id: str(&values["case_id"]).into(),
                        revision: time(&values["revision"]),
                        slot: str(&values["slot"]).into(),
                        role: str(&values["role"]).into(),
                        action: str(&values["action"]).into(),
                        nonce: raw(&values["nonce"]),
                    },
                    &bounds,
                );
                if let Some(challenge) = verdict(result, &row) {
                    assert_eq!(challenge.as_slice(), raw(&expected["challenge"]));
                }
            }
            "verify_answer" => answer_case(&row, bounds),
            other => panic!("unknown corpus surface {other}"),
        }
    }
}

fn expected_answer(row: &Value, bounds: Bounds) -> ExpectedAnswer {
    let fields = &row["answer_expected"];
    let context = &fields["context"];
    let credential = fields.get("credential").map(|key| {
        let public = &key["public_key"];
        Credential {
            credential_id: raw(&key["credential_id"]),
            person: str(&key["person"]).into(),
            public_key: match str(&public["algorithm"]) {
                "es256" => PublicKey::Es256(raw(&public["point"])),
                "rs256" => PublicKey::Rs256 {
                    modulus: raw(&public["modulus"]),
                    exponent: public["exponent"].as_u64().unwrap(),
                },
                _ => unreachable!("unknown corpus algorithm"),
            },
            valid_from: time(&key["valid_from"]),
            valid_before: window(&key["valid_before"]),
        }
    });
    ExpectedAnswer {
        context: Context {
            domain: str(&context["domain"]).into(),
            environment: str(&context["environment"]).into(),
            realm: str(&context["realm"]).into(),
            application: str(&context["application"]).into(),
        },
        case_id: str(&fields["case_id"]).into(),
        revision: time(&fields["revision"]),
        slot: str(&fields["slot"]).into(),
        role: str(&fields["role"]).into(),
        action: str(&fields["action"]).into(),
        person: str(&fields["person"]).into(),
        nonce: raw(&fields["nonce"]),
        rp_id: str(&fields["rp_id"]).into(),
        origin: str(&fields["origin"]).into(),
        time: time(&fields["time"]),
        separation: str(&fields["separation"]).into(),
        credential,
        bounds,
    }
}

fn answer_case(row: &Value, bounds: Bounds) {
    let expected = expected_answer(row, bounds);
    let bytes = raw(&row["answer"]);
    let result = approval::verify_answer(&raw(&row["document"]), &bytes, &expected);
    if let Some(facts) = verdict(result, row) {
        let output = &row["expected"]["facts"];
        assert_eq!(facts.document_digest.as_slice(), raw(&output["digest"]));
        assert_eq!(facts.action, str(&output["action"]));
        assert_eq!(
            u64::from(facts.sign_count),
            output["sign_count"].as_u64().unwrap()
        );
        assert_eq!(
            facts.backup_eligible,
            output["backup_eligible"].as_bool().unwrap()
        );
        assert_eq!(facts.backed_up, output["backed_up"].as_bool().unwrap());
        let answer = approval::decode_answer(&bytes, &expected.bounds).unwrap();
        assert_eq!(
            approval::encode_answer(&answer, &expected.bounds).unwrap(),
            bytes
        );
    }
}

fn expected_statement(row: &Value) -> Expected {
    let fields = &row["statement_expected"];
    let key = &fields["attestor"];
    Expected {
        document_digest: raw(&fields["document_digest"]),
        attestor: HistoricalPublicKey {
            key_id: str(&key["key_id"]).into(),
            public_key: raw(&key["public_key"]).try_into().unwrap(),
            valid_from: time(&key["valid_from"]),
            valid_before: window(&key["valid_before"]),
        },
        audience: str(&fields["audience"]).into(),
        issuer: str(&fields["issuer"]).into(),
        purpose: str(&fields["purpose"]).into(),
        time: time(&fields["time"]),
        bounds: Bounds::maximum(),
    }
}

#[test]
fn replay_effect_statements() {
    for row in cases("effect-statement") {
        let expected = expected_statement(&row);
        let bytes = raw(&row["content"]);
        let doc = raw(&row["document"]);
        let result = effect::verify(&doc, str(&row["assertion"]).as_bytes(), &bytes, &expected);
        if let Some(facts) = verdict(result, &row) {
            let output = &row["expected"];
            assert_eq!(
                facts.assertion_digest.as_slice(),
                raw(&output["assertion_digest"])
            );
            assert_eq!(
                facts.document_digest.as_slice(),
                raw(&output["document_digest"])
            );
            assert_eq!(facts.attestor_key_id, str(&output["key_id"]));
            assert_eq!(
                effect::profile_digest().as_slice(),
                raw(&output["profile_digest"])
            );
            let statement = effect::decode(&bytes, &expected.bounds).unwrap();
            assert_eq!(effect::encode(&statement, &expected.bounds).unwrap(), bytes);
            let document = approval::decode(&doc, &expected.bounds).unwrap();
            assert_eq!(
                effect::grant_digest(&document.grant, &expected.bounds)
                    .unwrap()
                    .as_slice(),
                raw(&output["grant_digest"])
            );
        }
    }
}

/// The caller's terms digest as raw bytes; an absent value becomes an empty one.
fn host_terms(value: Option<&Value>) -> Vec<u8> {
    value.and_then(Value::as_str).map(b64).unwrap_or_default()
}

fn compact(input: SigningInput) -> Vec<u8> {
    let mut message = input.protected_segment;
    message.push(b'.');
    message.extend_from_slice(&input.payload_segment);
    message
}

#[test]
fn replay_approval_documents_with_host_terms() {
    for row in cases("approval-document-v2") {
        let bounds = limits(&row);
        let document = raw(&row["document"]);
        match str(&row["surface"]) {
            "document" => terms_document_case(&row, &document, bounds),
            "signing_input" => {
                terms_approval::decode(&document, &bounds).unwrap();
                let result = terms_approval::grant_signing_input(
                    &document,
                    &host_terms(row.get("terms_digest")),
                    str(&row["key_id"]),
                    &bounds,
                );
                if let Some(input) = verdict(result, &row) {
                    assert_eq!(
                        compact(input),
                        str(&row["expected"]["signing_input"]).as_bytes()
                    );
                }
            }
            "verify_answer" => {
                let expected = terms_approval::ExpectedAnswer {
                    answer: expected_answer(&row, bounds),
                    terms_digest: host_terms(row["answer_expected"].get("terms_digest")),
                };
                assert_eq!(format!("{expected:?}"), "ExpectedAnswer<redacted>");
                let result =
                    terms_approval::verify_answer(&document, &raw(&row["answer"]), &expected);
                if let Some(facts) = verdict(result, &row) {
                    let output = &row["expected"]["facts"];
                    assert_eq!(facts.terms_digest.as_slice(), raw(&output["terms_digest"]));
                    assert_eq!(format!("{facts:?}"), "AnswerFacts<redacted>");
                    let answer = facts.answer;
                    assert_eq!(answer.version, 2);
                    assert_eq!(answer.document_digest.as_slice(), raw(&output["digest"]));
                    assert_eq!(answer.action, str(&output["action"]));
                    assert_eq!(
                        u64::from(answer.sign_count),
                        output["sign_count"].as_u64().unwrap()
                    );
                    assert_eq!(answer.backup_eligible, output["backup_eligible"]);
                    assert_eq!(answer.backed_up, output["backed_up"]);
                }
            }
            "verify_effect" => {
                let result = terms_approval::verify_effect_statement(
                    &document,
                    str(&row["assertion"]).as_bytes(),
                    &raw(&row["content"]),
                    &expected_statement(&row),
                );
                if let Some(facts) = verdict(result, &row) {
                    let output = &row["expected"];
                    assert_eq!(
                        facts.assertion_digest.as_slice(),
                        raw(&output["assertion_digest"])
                    );
                    assert_eq!(
                        facts.document_digest.as_slice(),
                        raw(&output["document_digest"])
                    );
                    assert_eq!(facts.attestor_key_id, str(&output["key_id"]));
                }
            }
            "revision_1_document" => {
                let key_id = str(&row["key_id"]);
                verdict(approval::decode(&document, &bounds), &row);
                verdict(approval::decode_grant(&document, &bounds), &row);
                verdict(approval::digest(&document, &bounds), &row);
                verdict(
                    approval::grant_signing_input(&document, key_id, &bounds),
                    &row,
                );
            }
            "revision_1_answer" => answer_case(&row, bounds),
            "revision_1_effect" => {
                let result = effect::verify(
                    &document,
                    str(&row["assertion"]).as_bytes(),
                    &raw(&row["content"]),
                    &expected_statement(&row),
                );
                verdict(result, &row);
            }
            other => panic!("unknown corpus surface {other}"),
        }
    }
}

fn terms_document_case(row: &Value, document: &[u8], bounds: Bounds) {
    let expected = &row["expected"];
    let host = raw(&row["terms_digest"]);
    let grant = verdict(terms_approval::decode_grant(document, &bounds), row);
    let digest = verdict(terms_approval::digest(document, &bounds), row);
    let input = verdict(
        terms_approval::grant_signing_input(document, &host, "issuer-1", &bounds),
        row,
    );
    let Some(decoded) = verdict(terms_approval::decode(document, &bounds), row) else {
        return;
    };
    assert_eq!(format!("{decoded:?}"), "Document<redacted>");
    assert_eq!(decoded.document.grant, raw(&expected["grant_payload"]));
    assert_eq!(
        decoded.terms_digest.as_slice(),
        raw(&expected["terms_digest"])
    );
    assert_eq!(grant.unwrap().grant_id, "grant-1");
    let digest = digest.unwrap();
    assert_eq!(digest.as_slice(), raw(&expected["digest"]));
    assert_eq!(
        compact(input.unwrap()),
        str(&expected["signing_input"]).as_bytes()
    );
    assert_eq!(terms_approval::encode(&decoded, &bounds).unwrap(), document);
    let zero = terms_approval::Document {
        terms_digest: [0; 32],
        ..decoded.clone()
    };
    assert!(terms_approval::encode(&zero, &bounds).is_err());
    let values = &row["inputs"];
    let challenge = Challenge {
        document_digest: digest.to_vec(),
        case_id: str(&values["case_id"]).into(),
        revision: time(&values["revision"]),
        slot: str(&values["slot"]).into(),
        role: str(&values["role"]).into(),
        action: str(&values["action"]).into(),
        nonce: raw(&values["nonce"]),
    };
    assert_eq!(
        approval::challenge(&challenge, &bounds).unwrap().as_slice(),
        raw(&expected["challenge"])
    );
    if let Some(invocation) = expected.get("invocation") {
        let args = serde_json::to_vec(&row["arguments"]).unwrap();
        let args = json_decode(&args, &bounds).unwrap();
        let digest =
            approval::invocation_digest(&decoded.document.grant, "read", &args, &bounds).unwrap();
        assert_eq!(digest.as_slice(), raw(invocation));
    }
}
