use bounded_authority_protocol::facts::NotEvaluated;
use bounded_authority_protocol::permission_answer::*;
use bounded_authority_protocol::types::{
    GrantInput, GrantOperation, SigningInput, SigningKind, TrustedIssuer,
};
use bounded_authority_protocol::{base64url_encode, Bounds, Invalid, JsonValue};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::io::Read;

fn ephemeral_key() -> SigningKey {
    let mut seed = [0_u8; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}
fn request() -> Request {
    Request {
        operation: "read".into(),
        cast_arguments: JsonValue::Object(vec![("n".into(), JsonValue::Int(3))]),
        session_id: "session: opaque".into(),
    }
}
fn fixture() -> (Envelope, ExpectedAnswer, Proof, SigningKey) {
    let issuer = ephemeral_key();
    let holder = ephemeral_key();
    let grant = GrantInput {
        key_id: "issuer".into(),
        issuer: "urn:issuer".into(),
        grant_id: "grant".into(),
        audiences: vec!["urn:receiver".into()],
        issued_at: 0,
        not_before: 0,
        expires_at: 2000,
        holder_thumbprint: bounded_authority_protocol::thumbprint_raw(
            &holder.verifying_key().to_bytes(),
        )
        .unwrap(),
        operations: vec![GrantOperation {
            name: "ba.acp.permission.approve".into(),
            selectors: vec![JsonValue::Object(vec![(
                "kind".into(),
                JsonValue::String("all".into()),
            )])],
        }],
    };
    let b = Bounds::maximum();
    let produced = bounded_authority_protocol::v2::grant_signing_input(&grant, &b).unwrap();
    let signature = issuer.sign(&produced.message).to_bytes();
    let input = SigningInput {
        kind: SigningKind::Grant,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    let compact =
        bounded_authority_protocol::v2::assemble_compact(&input, &signature, None).unwrap();
    let proof = Proof {
        holder_public_key: holder.verifying_key().to_bytes(),
        grant_compact: compact.clone(),
        proof_id: "proof".into(),
        invocation_id: "123e4567-e89b-42d3-a456-426614174000".into(),
        issued_at: 1000,
        nonce: None,
        request: request(),
        selected_option: "allow".into(),
    };
    let envelope = Envelope {
        grant: compact,
        proof: sign(&proof, &holder),
        selected_option: "allow".into(),
    };
    let expected = ExpectedAnswer {
        trusted_issuer: TrustedIssuer {
            key_id: "issuer".into(),
            public_key: issuer.verifying_key().to_bytes(),
        },
        issuer: "urn:issuer".into(),
        audience: "urn:receiver".into(),
        invocation_id: proof.invocation_id.clone(),
        request: request(),
        allowed_options: vec!["allow".into(), "once".into()],
        evaluation_time: 1000,
        clock_skew: 0,
        proof_max_age: 300,
        nonce: None,
        bounds: b,
    };
    (envelope, expected, proof, holder)
}
fn sign(proof: &Proof, signer: &SigningKey) -> Vec<u8> {
    let produced = proof_signing_input(proof, &Bounds::maximum()).unwrap();
    let signature = signer.sign(&produced.message).to_bytes();
    let input = SigningInput {
        kind: SigningKind::PermissionAnswerProof,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    assemble_compact(&input, &signature, None).unwrap()
}

#[test]
fn request_digest_uses_independently_framed_typed_request_bytes() {
    let r = request();
    let p = br#"["read",["object",{"n":["integer",3]}]]"#;
    let mut hash = Sha256::new();
    hash.update(b"BAP-PERMISSION-ANSWER\0REQUEST\0");
    for part in [r.session_id.as_bytes(), p.as_slice()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let expected: [u8; 32] = hash.finalize().into();
    assert_eq!(request_digest(&r, &Bounds::maximum()).unwrap(), expected);
    for session in ["", "a\0b", "a\u{7f}b", "a\u{80}b"] {
        let mut changed = r.clone();
        changed.session_id = session.into();
        assert_eq!(request_digest(&changed, &Bounds::maximum()), Err(Invalid));
    }
    for n in -30..31 {
        let mut a = r.clone();
        a.cast_arguments = JsonValue::Object(vec![
            ("n".into(), JsonValue::Int(n)),
            ("z".into(), JsonValue::Float(-0.0)),
        ]);
        let mut b = a.clone();
        b.cast_arguments = JsonValue::Object(vec![
            ("z".into(), JsonValue::Float(0.0)),
            ("n".into(), JsonValue::Int(n)),
        ]);
        assert_eq!(
            request_digest(&a, &Bounds::maximum()),
            request_digest(&b, &Bounds::maximum())
        );
        b.cast_arguments = JsonValue::Object(vec![
            ("n".into(), JsonValue::Float(n as f64)),
            ("z".into(), JsonValue::Float(0.0)),
        ]);
        assert_ne!(
            request_digest(&a, &Bounds::maximum()),
            request_digest(&b, &Bounds::maximum())
        );
    }
}

#[test]
fn real_signatures_bind_the_pending_request_and_outer_option() {
    let (e, x, p, _) = fixture();
    let facts = check_envelope(&e, &x).unwrap();
    assert_eq!(facts.version, 2);
    assert_eq!(facts.authorization, NotEvaluated);
    assert_eq!(
        facts.request_digest,
        request_digest(&p.request, &x.bounds).unwrap()
    );
    let decoded = decode_proof(&e.proof, &x.bounds).unwrap();
    assert_eq!(decoded.request_hash, facts.request_hash);
    assert_eq!(decoded.holder_public_key, p.holder_public_key);
    assert_eq!(decoded.verification, NotEvaluated);
    assert!(check_envelope(&e, &x).is_ok());
    assert!(format!("{facts:?}").contains("redacted"));
    assert!(format!("{decoded:?}").contains("redacted"));
    let mut changed = e.clone();
    changed.selected_option = "once".into();
    assert_eq!(check_envelope(&changed, &x), Err(Invalid));
    let mut changed = x.clone();
    changed.request.session_id = "other".into();
    assert_eq!(check_envelope(&e, &changed), Err(Invalid));
    changed = x.clone();
    changed.request.operation = "write".into();
    assert_eq!(check_envelope(&e, &changed), Err(Invalid));
    changed = x.clone();
    changed.allowed_options = vec!["allow".into(), "allow".into()];
    assert_eq!(check_envelope(&e, &changed), Err(Invalid));
    changed.allowed_options.clear();
    assert_eq!(check_envelope(&e, &changed), Err(Invalid));
    assert!(bounded_authority_protocol::v2::decode_proof(&e.proof, &x.bounds).is_err());
    assert!(decode_proof(&e.grant, &x.bounds).is_err());
}

#[test]
fn proof_time_edges_nonce_and_newly_signed_options_are_distinct() {
    let (e, x, p, holder) = fixture();
    for (issued_at, valid) in [(700, true), (699, false), (1000, true), (1001, false)] {
        let mut proof = p.clone();
        proof.issued_at = issued_at;
        let mut envelope = e.clone();
        envelope.proof = sign(&proof, &holder);
        assert_eq!(check_envelope(&envelope, &x).is_ok(), valid);
    }
    let mut proof = p.clone();
    proof.nonce = Some("challenge".into());
    let mut envelope = e.clone();
    envelope.proof = sign(&proof, &holder);
    assert!(check_envelope(&envelope, &x).is_err());
    let mut expected = x.clone();
    expected.nonce = Some("challenge".into());
    assert!(check_envelope(&envelope, &expected).is_ok());
    expected.nonce = Some("other".into());
    assert!(check_envelope(&envelope, &expected).is_err());
    proof = p.clone();
    proof.selected_option = "once".into();
    envelope = e.clone();
    envelope.selected_option = "once".into();
    envelope.proof = sign(&proof, &holder);
    assert!(check_envelope(&envelope, &x).is_ok());
}

#[test]
fn assembly_and_verification_refuse_strict_signature_controls() {
    let (e, x, p, holder) = fixture();
    let produced = proof_signing_input(&p, &x.bounds).unwrap();
    let mut signature = holder.sign(&produced.message).to_bytes();
    signature[0] ^= 1;
    let mut compact = produced.message.clone();
    compact.push(b'.');
    compact.extend(base64url_encode(&signature));
    let mut changed = e.clone();
    changed.proof = compact;
    assert!(check_envelope(&changed, &x).is_err());
    let input = SigningInput {
        kind: SigningKind::PermissionAnswerProof,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    assert!(assemble_compact(&input, &[0; 64], None).is_err());
    let mut wrong = input;
    wrong.kind = SigningKind::Proof;
    assert!(assemble_compact(&wrong, &holder.sign(&produced.message).to_bytes(), None).is_err());
}

#[path = "support/permission_answer_corpus.rs"]
mod permission_answer_corpus;

#[test]
fn all_independent_permission_answer_cases_and_exact_producer_bytes_agree() {
    permission_answer_corpus::run();
}

#[test]
fn strict_key_and_signature_corpus_controls_reach_each_new_surface() {
    use bounded_authority_protocol::base64url_decode;
    use serde_json::Value;
    use std::path::Path;
    let (envelope, expected, proof, holder) = fixture();
    let produced = proof_signing_input(&proof, &expected.bounds).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/strict-ed25519/cases");
    let key_data: Value = serde_json::from_slice(
        &std::fs::read(root.join("key-acceptance/acceptable-public-key.json")).unwrap(),
    )
    .unwrap();
    let mut key_count = 0;
    let mut constructor_refusals = 0;
    for case in key_data["cases"].as_array().unwrap() {
        if case["expected"]["verdict"] != "invalid" {
            continue;
        }
        key_count += 1;
        let raw =
            base64url_decode(case["input"]["public_key"].as_str().unwrap().as_bytes()).unwrap();
        let fixed: Result<[u8; 32], _> = raw.try_into();
        if let Ok(key) = fixed {
            let mut changed = proof.clone();
            changed.holder_public_key = key;
            assert!(
                proof_signing_input(&changed, &expected.bounds).is_err(),
                "strict producer key"
            );
            let mut changed = expected.clone();
            changed.trusted_issuer.public_key = key;
            assert!(
                check_envelope(&envelope, &changed).is_err(),
                "strict trusted key"
            );
        } else {
            constructor_refusals += 1;
        }
        let mut header: Value =
            serde_json::from_slice(&base64url_decode(&produced.protected_segment).unwrap())
                .unwrap();
        header["jwk"]["x"] = case["input"]["public_key"].clone();
        let mut message = base64url_encode(&serde_json::to_vec(&header).unwrap());
        message.push(b'.');
        message.extend_from_slice(&produced.payload_segment);
        let signature = holder.sign(&message).to_bytes();
        message.push(b'.');
        message.extend_from_slice(&base64url_encode(&signature));
        assert!(
            decode_proof(&message, &expected.bounds).is_err(),
            "strict decoded key"
        );
        let mut changed = envelope.clone();
        changed.proof = message;
        assert!(
            check_envelope(&changed, &expected).is_err(),
            "strict holder verification"
        );
    }
    assert_eq!(key_count, 52);
    assert_eq!(constructor_refusals, 2);
    let signature_data: Value =
        serde_json::from_slice(&std::fs::read(root.join("primitive/verify-strict.json")).unwrap())
            .unwrap();
    let mut signature_count = 0;
    let input = SigningInput {
        kind: SigningKind::PermissionAnswerProof,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    for case in signature_data["cases"].as_array().unwrap() {
        let label = case["construction"]["signature"].as_str().unwrap();
        let selected = [
            "zero",
            "key-holder-identity-r",
            "key-holder-order8-r",
            "identity-r-s-l",
            "s-2^256-1",
        ]
        .contains(&label)
            || [
                "noncanonical-r",
                "key-holder-noncanonical-r",
                "key-holder-small-r",
                "s-plus-",
            ]
            .iter()
            .any(|prefix| label.starts_with(prefix));
        if !selected {
            continue;
        }
        signature_count += 1;
        let signature: [u8; 64] =
            base64url_decode(case["input"]["signature"].as_str().unwrap().as_bytes())
                .unwrap()
                .try_into()
                .unwrap();
        assert!(
            assemble_compact(&input, &signature, Some(&expected.bounds)).is_err(),
            "strict assembler signature"
        );
        let mut changed = envelope.clone();
        changed.proof = produced.message.clone();
        changed.proof.push(b'.');
        changed
            .proof
            .extend_from_slice(&base64url_encode(&signature));
        assert!(
            check_envelope(&changed, &expected).is_err(),
            "strict verification signature"
        );
    }
    assert_eq!(signature_count, 52);
}

#[test]
fn permission_proofs_do_not_inherit_an_attestation_anchor_limit() {
    let (e, x, p, holder) = fixture();
    let b = Bounds::new(Some(&JsonValue::Object(vec![(
        "anchor_bytes".into(),
        JsonValue::Int(1),
    )])))
    .unwrap();
    let produced =
        proof_signing_input(&p, &b).expect("a proof uses compact_bytes, not anchor_bytes");
    let input = SigningInput {
        kind: SigningKind::PermissionAnswerProof,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    let compact =
        assemble_compact(&input, &holder.sign(&produced.message).to_bytes(), Some(&b)).unwrap();
    assert_eq!(compact, e.proof);
    let mut expected = x;
    expected.bounds = b;
    assert!(check_envelope(&e, &expected).is_ok());
}
