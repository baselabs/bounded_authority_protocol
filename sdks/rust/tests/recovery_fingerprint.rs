//! Recovery interface RED sources and execution receipts are retained separately.
//! Recovery contract integration tests. No corpus hashes or expected hex are guessed.
use bap::detached_artifact::{
    artifact_digest, assemble_detached_artifact_compact, check_detached_artifact_envelope,
    detached_artifact_proof_signing_input, recovery_fingerprint, recovery_fingerprint_for_facts,
    ArtifactFacts, DetachedArtifactProofInput, ExpectedArtifact, RecoveryContext, RecoveryMembers,
};
use bap::types::{
    Credentials, GrantInput, GrantOperation, ProducedSigningInput, SigningInput, SigningKind,
    TrustedIssuer,
};
use bap::{Bounds, Invalid, JsonValue};
use bounded_authority_protocol as bap;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::io::Read;

fn key() -> SigningKey {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}
fn sign(produced: ProducedSigningInput, signer: &SigningKey, kind: SigningKind) -> Vec<u8> {
    let signature = signer.sign(&produced.message).to_bytes();
    let input = SigningInput {
        kind,
        protected_segment: produced.protected_segment,
        payload_segment: produced.payload_segment,
    };
    if kind == SigningKind::DetachedArtifactProof {
        assemble_detached_artifact_compact(&input, &signature, None).unwrap()
    } else {
        bap::v2::assemble_compact(&input, &signature, None).unwrap()
    }
}
#[derive(Clone)]
struct Arrival {
    issuer: SigningKey,
    holder: SigningKey,
    grant: GrantInput,
    proof: DetachedArtifactProofInput,
    artifact: Vec<u8>,
    audience: String,
    evaluation_time: i64,
    clock_skew: u64,
}
impl Arrival {
    fn new(arguments: JsonValue) -> Self {
        let issuer = key();
        let holder = key();
        let grant = GrantInput {
            issuer: "https://issuer.example.test".into(),
            grant_id: "recovery-grant".into(),
            key_id: "issuer".into(),
            holder_thumbprint: bap::thumbprint_raw(&holder.verifying_key().to_bytes()).unwrap(),
            issued_at: 1000,
            not_before: 900,
            expires_at: 3000,
            audiences: vec!["receiver".into(), "another-receiver".into()],
            operations: ["ingest", "inspect"]
                .into_iter()
                .map(|name| GrantOperation {
                    name: name.into(),
                    selectors: vec![JsonValue::Object(vec![(
                        "kind".into(),
                        JsonValue::String("all".into()),
                    )])],
                })
                .collect(),
        };
        let artifact = b"received exact recovery artifact".to_vec();
        let proof = DetachedArtifactProofInput {
            holder_public_key: holder.verifying_key().to_bytes(),
            proof_id: "arrival-proof".into(),
            issued_at: 1500,
            nonce: None,
            invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
            operation: "ingest".into(),
            grant_compact: Vec::new(),
            cast_arguments: arguments,
            artifact_digest: artifact_digest(&artifact, &Bounds::maximum()).unwrap(),
            artifact_format: "tool-call-json".into(),
        };
        Self {
            issuer,
            holder,
            grant,
            proof,
            artifact,
            audience: "receiver".into(),
            evaluation_time: 1550,
            clock_skew: 0,
        }
    }
    fn verify(&self) -> (Credentials, ExpectedArtifact, ArtifactFacts) {
        let bounds = Bounds::maximum();
        let grant = sign(
            bap::v2::grant_signing_input(&self.grant, &bounds).unwrap(),
            &self.issuer,
            SigningKind::Grant,
        );
        let mut proof = self.proof.clone();
        proof.grant_compact = grant.clone();
        proof.artifact_digest = artifact_digest(&self.artifact, &bounds).unwrap();
        let expected = ExpectedArtifact {
            trusted_issuer: TrustedIssuer {
                key_id: self.grant.key_id.clone(),
                public_key: self.issuer.verifying_key().to_bytes(),
            },
            issuer: self.grant.issuer.clone(),
            audience: self.audience.clone(),
            invocation_id: proof.invocation_id.clone(),
            operation: proof.operation.clone(),
            cast_arguments: proof.cast_arguments.clone(),
            artifact_digest: proof.artifact_digest,
            artifact_format: proof.artifact_format.clone(),
            evaluation_time: self.evaluation_time,
            clock_skew: self.clock_skew,
            proof_max_age: 300,
            nonce: proof.nonce.clone(),
            bounds,
        };
        let compact = sign(
            detached_artifact_proof_signing_input(&proof, &bounds).unwrap(),
            &self.holder,
            SigningKind::DetachedArtifactProof,
        );
        let credentials = Credentials {
            grant,
            proof: compact,
        };
        let facts = check_detached_artifact_envelope(&credentials, &expected).unwrap();
        (credentials, expected, facts)
    }
}
fn service_members(credentials: &Credentials, expected: &ExpectedArtifact) -> RecoveryMembers {
    RecoveryMembers {
        authority_scope: "urn:example:scope".into(),
        caller_identity: "stable-caller".into(),
        invocation_id: expected.invocation_id.clone(),
        grant_hash: Sha256::digest(&credentials.grant).into(),
        artifact_digest: expected.artifact_digest,
        artifact_format: expected.artifact_format.clone(),
        operation: expected.operation.clone(),
        cast_arguments: expected.cast_arguments.clone(),
    }
}
fn context(members: &RecoveryMembers) -> RecoveryContext {
    RecoveryContext {
        authority_scope: members.authority_scope.clone(),
        caller_identity: members.caller_identity.clone(),
        cast_arguments: members.cast_arguments.clone(),
    }
}
// Independent framing/projection is a property oracle, not a normative corpus.
fn typed(value: &JsonValue) -> JsonValue {
    let pair = |tag: &str, value| JsonValue::Array(vec![JsonValue::String(tag.into()), value]);
    match value {
        JsonValue::Null => JsonValue::Array(vec![JsonValue::String("null".into())]),
        JsonValue::Bool(value) => pair("boolean", JsonValue::Bool(*value)),
        JsonValue::Int(value) => pair("integer", JsonValue::Int(*value)),
        JsonValue::Float(value) => pair("float", JsonValue::Float(*value)),
        JsonValue::String(value) => pair("string", JsonValue::String(value.clone())),
        JsonValue::Array(values) => pair(
            "array",
            JsonValue::Array(values.iter().map(typed).collect()),
        ),
        JsonValue::Object(values) => pair(
            "object",
            JsonValue::Object(values.iter().map(|(k, v)| (k.clone(), typed(v))).collect()),
        ),
    }
}
fn request_preimage(operation: &str, arguments: &JsonValue) -> Vec<u8> {
    bap::jcs_encode(
        &JsonValue::Array(vec![JsonValue::String(operation.into()), typed(arguments)]),
        &Bounds::maximum(),
    )
    .unwrap()
}
fn independent_request_hash(prefix: &[u8], preimage: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(preimage);
    hash.finalize().into()
}
fn independent(m: &RecoveryMembers) -> [u8; 32] {
    let p = request_preimage(&m.operation, &m.cast_arguments);
    let mut hash = Sha256::new();
    hash.update(b"BAP-ARTIFACT-PROOF\0RECOVERY\0");
    for part in [
        m.authority_scope.as_bytes(),
        m.caller_identity.as_bytes(),
        m.invocation_id.as_bytes(),
        &m.grant_hash,
        &m.artifact_digest,
        m.artifact_format.as_bytes(),
        &p,
    ] {
        hash.update(u64::try_from(part.len()).unwrap().to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}
#[test]
fn service_and_real_verified_host_facts_agree_for_generated_bounded_arrivals() {
    for n in 0..16 {
        let arguments = JsonValue::Object(vec![
            ("count".into(), JsonValue::Int(n)),
            (
                "typed".into(),
                JsonValue::Array(vec![
                    JsonValue::Float(n as f64),
                    JsonValue::Bool(n % 2 == 0),
                    JsonValue::Null,
                ]),
            ),
        ]);
        let (credentials, expected, facts) = Arrival::new(arguments).verify();
        let m = service_members(&credentials, &expected);
        assert_eq!(m.grant_hash, facts.grant_hash);
        assert_eq!(
            recovery_fingerprint(&m, &expected.bounds).unwrap(),
            independent(&m)
        );
        assert_eq!(
            recovery_fingerprint_for_facts(&facts, &context(&m), &expected.bounds),
            recovery_fingerprint(&m, &expected.bounds)
        );
        // RF-8: real verified facts need not have issued_at <= not_before.
        assert!(facts.issued_at > facts.not_before);
    }
}
#[test]
fn changing_each_member_changes_the_concrete_fingerprint() {
    let arrival = Arrival::new(JsonValue::Int(2));
    let (credentials, expected, _) = arrival.verify();
    let base = service_members(&credentials, &expected);
    let wanted = recovery_fingerprint(&base, &expected.bounds).unwrap();
    for member in 0..8 {
        let mut other = arrival.clone();
        match member {
            2 => other.proof.invocation_id = "01234567-89ab-4def-8123-456789abcde0".into(),
            3 => other.grant.grant_id = "reissued-grant".into(),
            4 => other.artifact.push(b'!'),
            5 => other.proof.artifact_format.push_str(".another"),
            6 => other.proof.operation = "inspect".into(),
            7 => other.proof.cast_arguments = JsonValue::Int(3),
            _ => {}
        }
        let (credentials, expected, facts) = other.verify();
        let mut m = service_members(&credentials, &expected);
        if member == 0 {
            m.authority_scope.push_str(":another");
        }
        if member == 1 {
            m.caller_identity.push_str("-another");
        }
        let changed = recovery_fingerprint(&m, &expected.bounds).unwrap();
        assert!(changed != wanted, "member {member} was omitted");
        assert_eq!(
            recovery_fingerprint_for_facts(&facts, &context(&m), &expected.bounds),
            Ok(changed)
        );
    }
}
#[test]
fn real_resigning_and_audience_selection_do_not_change_recovery() {
    let arrival = Arrival::new(JsonValue::Int(2));
    let (first, expected, facts) = arrival.verify();
    let m = service_members(&first, &expected);
    let wanted = recovery_fingerprint_for_facts(&facts, &context(&m), &expected.bounds).unwrap();
    for transport in 0..4 {
        let mut other = arrival.clone();
        if transport == 0 || transport == 3 {
            other.proof.proof_id = "fresh-proof".into();
        }
        if transport == 1 || transport == 3 {
            other.proof.issued_at = 1510;
        }
        if transport == 2 || transport == 3 {
            other.proof.nonce = Some("fresh-challenge".into());
        }
        let (credentials, expected, facts) = other.verify();
        assert!(
            credentials.proof != first.proof,
            "real transport re-signing control"
        );
        assert_eq!(
            recovery_fingerprint_for_facts(&facts, &context(&m), &expected.bounds),
            Ok(wanted)
        );
    }
    let mut another = arrival.clone();
    another.audience = "another-receiver".into();
    let (_, expected, facts) = another.verify();
    assert_eq!(
        recovery_fingerprint_for_facts(&facts, &context(&m), &expected.bounds),
        Ok(wanted)
    );
}
#[test]
fn typed_numbers_ordering_and_negative_zero_follow_existing_request_jcs() {
    let arrival = Arrival::new(JsonValue::Int(1));
    let (credentials, expected, _) = arrival.verify();
    let m = service_members(&credentials, &expected);
    let fingerprint = |arguments| {
        let mut changed = m.clone();
        changed.cast_arguments = arguments;
        recovery_fingerprint(&changed, &expected.bounds).unwrap()
    };
    assert!(fingerprint(JsonValue::Int(1)) != fingerprint(JsonValue::Float(1.0)));
    assert_eq!(
        fingerprint(JsonValue::Float(-0.0)),
        fingerprint(JsonValue::Float(0.0))
    );
    let a = ("a".into(), JsonValue::Int(1));
    let b = ("b".into(), JsonValue::Float(2.0));
    assert_eq!(
        fingerprint(JsonValue::Object(vec![a.clone(), b.clone()])),
        fingerprint(JsonValue::Object(vec![b, a]))
    );
}
#[test]
fn identifiers_and_length_framing_preserve_exact_bytes() {
    let (credentials, expected, _) = Arrival::new(JsonValue::Null).verify();
    let mut m = service_members(&credentials, &expected);
    for identifier in [
        "urn:example:scope".to_owned(),
        "opaque\0scope".to_owned(),
        "x".repeat(512),
    ] {
        m.authority_scope = identifier;
        assert!(recovery_fingerprint(&m, &expected.bounds).is_ok());
    }
    for identifier in ["".to_owned(), "tenant:a b".to_owned(), "x".repeat(513)] {
        m.authority_scope = identifier;
        assert_eq!(recovery_fingerprint(&m, &expected.bounds), Err(Invalid));
    }
    m.authority_scope = "a\0b".into();
    m.caller_identity = "c".into();
    let first = recovery_fingerprint(&m, &expected.bounds).unwrap();
    m.authority_scope = "a".into();
    m.caller_identity = "\0bc".into();
    assert!(recovery_fingerprint(&m, &expected.bounds).unwrap() != first);
}
#[test]
fn malformed_members_arguments_and_tightened_bounds_return_only_invalid() {
    let (credentials, expected, _) = Arrival::new(JsonValue::Int(2)).verify();
    let m = service_members(&credentials, &expected);
    let mut invalids = Vec::new();
    let mut changed = m.clone();
    changed.grant_hash = [0; 32];
    invalids.push(changed);
    let mut changed = m.clone();
    changed.artifact_digest = [0; 32];
    invalids.push(changed);
    let mut changed = m.clone();
    changed.invocation_id.make_ascii_uppercase();
    invalids.push(changed);
    let mut changed = m.clone();
    changed.operation.clear();
    invalids.push(changed);
    let mut changed = m.clone();
    changed.artifact_format = "\n".into();
    invalids.push(changed);
    for value in [
        JsonValue::Float(f64::NAN),
        JsonValue::Float(f64::INFINITY),
        JsonValue::Float(f64::NEG_INFINITY),
        JsonValue::Object(vec![
            ("x".into(), JsonValue::Int(1)),
            ("x".into(), JsonValue::Int(2)),
        ]),
    ] {
        let mut changed = m.clone();
        changed.cast_arguments = value;
        invalids.push(changed);
    }
    for bad in invalids {
        assert_eq!(recovery_fingerprint(&bad, &expected.bounds), Err(Invalid));
    }
    for (name, value) in [
        ("identifier_bytes", 2),
        ("operation_bytes", 2),
        ("jcs_bytes", 1),
        ("integer_magnitude", 1),
    ] {
        let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
            name.into(),
            JsonValue::Int(value),
        )])))
        .unwrap();
        assert_eq!(recovery_fingerprint(&m, &bounds), Err(Invalid));
    }
}
#[test]
fn facts_request_binding_major_and_coherent_times_are_revalidated() {
    let (credentials, expected, facts) = Arrival::new(JsonValue::Int(2)).verify();
    let m = service_members(&credentials, &expected);
    let c = context(&m);
    let mut context = c.clone();
    context.cast_arguments = JsonValue::Int(3);
    assert_eq!(
        recovery_fingerprint_for_facts(&facts, &context, &expected.bounds),
        Err(Invalid)
    );
    let mut invalids = Vec::new();
    let mut f = facts.clone();
    f.version = 3;
    invalids.push(f);
    let mut f = facts.clone();
    f.request_hash = [0; 32];
    invalids.push(f);
    let mut f = facts.clone();
    f.grant_hash = [0; 32];
    invalids.push(f);
    let mut f = facts.clone();
    f.artifact_digest = [0; 32];
    invalids.push(f);
    let mut f = facts.clone();
    f.issued_at = f.expires_at;
    invalids.push(f);
    let mut f = facts.clone();
    f.not_before = f.expires_at;
    invalids.push(f);
    for f in invalids {
        assert_eq!(
            recovery_fingerprint_for_facts(&f, &c, &expected.bounds),
            Err(Invalid)
        );
    }
}

// AUTHORED ONLY: this discriminator has not compiled or executed.
#[test]
fn tight_argument_bounds_do_not_filter_excluded_timestamps_or_major() {
    let mut arrival = Arrival::new(JsonValue::Int(0));
    arrival.grant.issued_at = 900;
    arrival.grant.not_before = 910;
    arrival.grant.expires_at = 1000;
    arrival.evaluation_time = 995;
    arrival.clock_skew = 10;
    let tight = Bounds::new(Some(&JsonValue::Object(vec![(
        "integer_magnitude".into(),
        JsonValue::Int(1),
    )])))
    .unwrap();
    let mut first_grant: Option<Vec<u8>> = None;
    let mut wanted: Option<[u8; 32]> = None;
    for proof_time in [990, 1003, 690] {
        let mut variant = arrival.clone();
        variant.proof.issued_at = proof_time;
        // Every control uses real signing and the real item1 verifier.
        let (credentials, expected, facts) = variant.verify();
        assert_eq!(facts.version, 2);
        assert_eq!(facts.proof_issued_at, proof_time);
        assert!(tight.integer_magnitude() < facts.version as u64);
        if let Some(grant) = &first_grant {
            assert!(grant == &credentials.grant, "exact original grant retained");
        } else {
            first_grant = Some(credentials.grant.clone());
        }
        let members = service_members(&credentials, &expected);
        let host_context = context(&members);
        let maximum = recovery_fingerprint(&members, &Bounds::maximum()).unwrap();
        assert_eq!(recovery_fingerprint(&members, &tight), Ok(maximum));
        assert_eq!(
            recovery_fingerprint_for_facts(&facts, &host_context, &tight),
            Ok(maximum)
        );
        if let Some(previous) = wanted {
            assert_eq!(maximum, previous);
        } else {
            wanted = Some(maximum);
        }
        // Raw wire numbers remain subject to raw-parser bounds. This is a
        // distinct control from Recovery's already-verified facts contract.
        let mut raw_expected = expected.clone();
        raw_expected.bounds = tight;
        assert_eq!(
            check_detached_artifact_envelope(&credentials, &raw_expected),
            Err(Invalid)
        );
    }
    // The three-argument coherence rule also permits issued_at > not_before.
    arrival.grant.issued_at = 920;
    arrival.proof.issued_at = 990;
    let (credentials, expected, facts) = arrival.verify();
    assert!(facts.issued_at > facts.not_before);
    let members = service_members(&credentials, &expected);
    assert_eq!(
        recovery_fingerprint_for_facts(&facts, &context(&members), &tight),
        recovery_fingerprint(&members, &tight),
    );
    assert!(recovery_fingerprint(&members, &tight).is_ok());
}

// AUTHORED ONLY: protects the existing public ASCII return representation
// while Recovery checks the real verified facts' raw major-2 request hash.
#[test]
fn public_request_bytes_and_raw_facts_hash_keep_the_existing_contract() {
    type RequestDigest = fn(&str, &JsonValue, &Bounds) -> bap::Result<Vec<u8>>;
    let functions: [(&[u8], RequestDigest); 3] = [
        (b"BAP1-REQUEST\0", bap::request_digest),
        (b"BAP2-REQUEST\0", bap::v2::request_digest),
        (b"BAP3-REQUEST\0", bap::v3::request_digest),
    ];
    for arguments in [
        JsonValue::Null,
        JsonValue::Int(0),
        JsonValue::Int(1),
        JsonValue::Float(1.0),
        JsonValue::Float(-0.0),
        JsonValue::Object(vec![
            ("b".into(), JsonValue::Float(2.0)),
            ("a".into(), JsonValue::Int(1)),
        ]),
    ] {
        let (credentials, expected, facts) = Arrival::new(arguments).verify();
        let preimage = request_preimage(&expected.operation, &expected.cast_arguments);
        for (prefix, digest) in functions {
            let raw = independent_request_hash(prefix, &preimage);
            let public = digest(
                &expected.operation,
                &expected.cast_arguments,
                &expected.bounds,
            )
            .unwrap();
            assert_eq!(
                public.len(),
                43,
                "public request digest stays base64url ASCII"
            );
            assert!(public
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_'));
            assert_eq!(public, bap::base64url_encode(&raw));
            assert_eq!(bap::base64url_decode(&public).unwrap(), raw.to_vec());
        }
        let raw = independent_request_hash(b"BAP2-REQUEST\0", &preimage);
        assert_eq!(facts.request_hash.len(), 32);
        assert_eq!(
            facts.request_hash, raw,
            "verified facts retain raw request-hash bytes"
        );
        let members = service_members(&credentials, &expected);
        assert_eq!(
            recovery_fingerprint_for_facts(&facts, &context(&members), &expected.bounds),
            recovery_fingerprint(&members, &expected.bounds),
        );
        assert!(
            recovery_fingerprint_for_facts(&facts, &context(&members), &expected.bounds).is_ok()
        );
    }
}

// AUTHORED ONLY: start with real verified facts, then isolate invalid scalar
// grammar from request binding by recomputing the independent raw hash.
#[test]
fn recovery_members_and_facts_reuse_the_shared_operation_grammar() {
    let (credentials, expected, facts) = Arrival::new(JsonValue::Null).verify();
    let members = service_members(&credentials, &expected);
    let host_context = context(&members);
    assert!(recovery_fingerprint(&members, &expected.bounds).is_ok());
    assert!(recovery_fingerprint_for_facts(&facts, &host_context, &expected.bounds).is_ok());
    for value in ["", "\0", "\t", "\x1f", "\x7f", "read\n", "café"] {
        for field in 0..2 {
            let mut bad_members = members.clone();
            let mut bad_facts = facts.clone();
            if field == 0 {
                bad_members.operation = value.into();
                bad_facts.operation = value.into();
                let preimage = request_preimage(value, &host_context.cast_arguments);
                bad_facts.request_hash = independent_request_hash(b"BAP2-REQUEST\0", &preimage);
            } else {
                bad_members.artifact_format = value.into();
                bad_facts.artifact_format = value.into();
            }
            assert_eq!(
                recovery_fingerprint(&bad_members, &expected.bounds),
                Err(Invalid)
            );
            assert_eq!(
                recovery_fingerprint_for_facts(&bad_facts, &host_context, &expected.bounds),
                Err(Invalid)
            );
        }
    }
}

fn identifier_cases() -> [(&'static str, &'static str, bool); 10] {
    [
        ("percent-escape", "urn:example:value%20ok", true),
        ("userinfo", "http://user:password@host.test/path", true),
        ("plain-unicode", "plain-\u{2603}", true),
        ("plain-nul", "plain\0identifier", true),
        ("opaque-brackets", "urn:example:[value]", false),
        ("two-fragments", "urn:example:#x#y", false),
        ("invalid-ip-literal", "http://[not-ipv6]/", false),
        ("ip-literal-suffix", "http://[::1]tail/", false),
        ("nonnumeric-port", "http://host.test:bad/", false),
        ("duplicate-userinfo", "http://user@@host.test/", false),
    ]
}

#[test]
fn recovery_identifiers_follow_the_shared_uri_owner() {
    let arrival = Arrival::new(JsonValue::Null);
    let (credentials, expected, facts) = arrival.verify();
    let base = service_members(&credentials, &expected);
    let bounds = Bounds::maximum();
    assert_eq!(
        recovery_fingerprint(&base, &bounds),
        recovery_fingerprint_for_facts(&facts, &context(&base), &bounds)
    );
    let mut actual = Vec::new();
    let mut wanted = Vec::new();
    for (name, value, valid) in identifier_cases() {
        for field in ["authority_scope", "caller_identity"] {
            let mut members = base.clone();
            if field == "authority_scope" {
                members.authority_scope = value.into();
            } else {
                members.caller_identity = value.into();
            }
            actual.push((
                name,
                field,
                recovery_fingerprint(&members, &bounds).is_ok(),
                recovery_fingerprint_for_facts(&facts, &context(&members), &bounds).is_ok(),
            ));
            wanted.push((name, field, valid, valid));
        }
        for field in ["issuer", "grant_id", "matched_audience", "proof_id"] {
            let mut changed = facts.clone();
            match field {
                "issuer" => changed.issuer = value.into(),
                "grant_id" => changed.grant_id = value.into(),
                "matched_audience" => changed.matched_audience = value.into(),
                "proof_id" => changed.proof_id = value.into(),
                _ => unreachable!(),
            }
            actual.push((
                name,
                field,
                recovery_fingerprint_for_facts(&changed, &context(&base), &bounds).is_ok(),
                true,
            ));
            wanted.push((name, field, valid, true));
        }
    }
    assert_eq!(
        actual, wanted,
        "shared identifier URI predicate on both contexts and four inherited fact identifiers"
    );
}

// Invalid incoming credentials still carry real signatures. Constructing raw
// received JWS bytes independently lets the decoder and verifier be tested even
// when the producer correctly refuses the structured invalid input.
fn resign_json(
    compact: &[u8],
    signer: &SigningKey,
    update: impl FnOnce(&mut serde_json::Value),
) -> Vec<u8> {
    let text = std::str::from_utf8(compact).unwrap();
    let parts: Vec<_> = text.split('.').collect();
    assert_eq!(parts.len(), 3);
    let mut payload: serde_json::Value =
        serde_json::from_slice(&bap::base64url_decode(parts[1].as_bytes()).unwrap()).unwrap();
    update(&mut payload);
    let segment = String::from_utf8(bap::base64url_encode(
        &serde_json::to_vec(&payload).unwrap(),
    ))
    .unwrap();
    let message = format!("{}.{segment}", parts[0]);
    let signature = signer.sign(message.as_bytes()).to_bytes();
    let mut raw = message.into_bytes();
    raw.push(b'.');
    raw.extend_from_slice(&bap::base64url_encode(&signature));
    raw
}

#[test]
fn actual_signed_artifact_identifier_surfaces_share_the_uri_owner() {
    let arrival = Arrival::new(JsonValue::Null);
    let (credentials, original_expected, _) = arrival.verify();
    let bounds = Bounds::maximum();
    let mut actual = Vec::new();
    let mut wanted = Vec::new();
    for (name, value, valid) in identifier_cases() {
        for field in ["issuer", "grant_id", "matched_audience", "proof_id"] {
            let grant = resign_json(&credentials.grant, &arrival.issuer, |p| match field {
                "issuer" => p["iss"] = value.into(),
                "grant_id" => p["jti"] = value.into(),
                "matched_audience" => p["aud"] = serde_json::json!([value]),
                _ => {}
            });
            let proof = resign_json(&credentials.proof, &arrival.holder, |p| {
                p["ath"] = String::from_utf8(bap::base64url_encode(&Sha256::digest(&grant)))
                    .unwrap()
                    .into();
                if field == "proof_id" {
                    p["jti"] = value.into();
                }
            });
            let received = Credentials { grant, proof };
            let mut expected = original_expected.clone();
            if field == "issuer" {
                expected.issuer = value.into();
            }
            if field == "matched_audience" {
                expected.audience = value.into();
            }
            let mut grant_input = arrival.grant.clone();
            let mut proof_input = arrival.proof.clone();
            proof_input.grant_compact = received.grant.clone();
            let (producer_valid, decoder_valid) = match field {
                "proof_id" => {
                    proof_input.proof_id = value.into();
                    (
                        detached_artifact_proof_signing_input(&proof_input, &bounds).is_ok(),
                        bap::detached_artifact::decode_detached_artifact_proof(
                            &received.proof,
                            &bounds,
                        )
                        .is_ok(),
                    )
                }
                _ => {
                    match field {
                        "issuer" => grant_input.issuer = value.into(),
                        "grant_id" => grant_input.grant_id = value.into(),
                        "matched_audience" => grant_input.audiences = vec![value.into()],
                        _ => unreachable!(),
                    }
                    (
                        bap::v2::grant_signing_input(&grant_input, &bounds).is_ok(),
                        bap::v2::decode_grant(&received.grant, &bounds).is_ok(),
                    )
                }
            };
            let verified = check_detached_artifact_envelope(&received, &expected);
            let recovery_valid = verified.as_ref().ok().map(|facts| {
                let members = service_members(&received, &expected);
                recovery_fingerprint_for_facts(facts, &context(&members), &bounds).is_ok()
            });
            actual.push((
                name,
                field,
                producer_valid,
                decoder_valid,
                verified.is_ok(),
                recovery_valid,
            ));
            wanted.push((name, field, valid, valid, valid, valid.then_some(true)));
        }
    }
    assert_eq!(actual, wanted, "producer, raw signed decoder, envelope verifier, and actual facts wrapper share identifiers");
}

#[test]
fn grant_identifier_producers_share_the_uri_owner_across_majors() {
    let grant = Arrival::new(JsonValue::Null).grant;
    let bounds = Bounds::maximum();
    let producers = [
        (
            "major1",
            bap::v1::grant_signing_input
                as fn(&GrantInput, &Bounds) -> bap::Result<ProducedSigningInput>,
        ),
        ("major2", bap::v2::grant_signing_input),
        ("major3", bap::v3::grant_signing_input),
    ];
    let mut actual = Vec::new();
    let mut wanted = Vec::new();
    for (major, producer) in producers {
        assert!(!producer(&grant, &bounds)
            .expect("known-positive public signing input")
            .message
            .is_empty());
        for (name, value, valid) in identifier_cases() {
            for field in ["issuer", "grant_id", "audience"] {
                let mut input = grant.clone();
                match field {
                    "issuer" => input.issuer = value.into(),
                    "grant_id" => input.grant_id = value.into(),
                    "audience" => input.audiences = vec![value.into()],
                    _ => unreachable!(),
                }
                actual.push((major, name, field, producer(&input, &bounds).is_ok()));
                wanted.push((major, name, field, valid));
            }
        }
    }
    assert_eq!(
        actual, wanted,
        "one shared identifier predicate across all public grant producers"
    );
}

fn raw_identifier_status(valid: bool) -> bap::Result<()> {
    if valid {
        Ok(())
    } else {
        Err(Invalid)
    }
}
fn raw_identifier_grant_update(payload: &mut serde_json::Value, field: &str, value: &str) {
    match field {
        "issuer" => payload["iss"] = value.into(),
        "grant_id" => payload["jti"] = value.into(),
        "audience-array" => payload["aud"] = serde_json::json!([value]),
        "audience-string" => payload["aud"] = value.into(),
        "proof_id" => {}
        _ => unreachable!(),
    }
}
fn sign_http_ed25519(
    produced: ProducedSigningInput,
    signer: &SigningKey,
    kind: SigningKind,
) -> Vec<u8> {
    let signature = signer.sign(&produced.message).to_bytes();
    bap::v1::assemble_compact(
        &SigningInput {
            kind,
            protected_segment: produced.protected_segment,
            payload_segment: produced.payload_segment,
        },
        &signature,
        None,
    )
    .unwrap()
}
fn ec_key() -> p256::ecdsa::SigningKey {
    for _ in 0..16 {
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut seed)
            .unwrap();
        if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&seed) {
            return key;
        }
    }
    panic!("OS random input did not yield a P-256 scalar");
}
fn ec_signature(message: &[u8], key: &p256::ecdsa::SigningKey) -> [u8; 64] {
    let signature: p256::ecdsa::Signature = key.sign(message);
    signature.normalize_s().to_bytes().into()
}
fn sign_http_es256(
    produced: ProducedSigningInput,
    signer: &p256::ecdsa::SigningKey,
    kind: SigningKind,
) -> Vec<u8> {
    let signature = ec_signature(&produced.message, signer);
    bap::v3::assemble_compact(
        &SigningInput {
            kind,
            protected_segment: produced.protected_segment,
            payload_segment: produced.payload_segment,
        },
        &signature,
        None,
    )
    .unwrap()
}
fn resign_json_es256(
    compact: &[u8],
    signer: &p256::ecdsa::SigningKey,
    update: impl FnOnce(&mut serde_json::Value),
) -> Vec<u8> {
    let text = std::str::from_utf8(compact).unwrap();
    let parts: Vec<_> = text.split('.').collect();
    assert_eq!(parts.len(), 3);
    let mut payload: serde_json::Value =
        serde_json::from_slice(&bap::base64url_decode(parts[1].as_bytes()).unwrap()).unwrap();
    update(&mut payload);
    let segment = String::from_utf8(bap::base64url_encode(
        &serde_json::to_vec(&payload).unwrap(),
    ))
    .unwrap();
    let message = format!("{}.{segment}", parts[0]);
    let signature = ec_signature(message.as_bytes(), signer);
    let mut raw = message.into_bytes();
    raw.push(b'.');
    raw.extend_from_slice(&bap::base64url_encode(&signature));
    raw
}

#[test]
fn raw_received_ed25519_http_identifiers_follow_shared_rules() {
    let bounds = Bounds::maximum();

    let arrival = Arrival::new(JsonValue::Null);
    let issuer = arrival.issuer;
    let holder = arrival.holder;
    let grant_input = arrival.grant;
    let issuer_public = issuer.verifying_key().to_bytes();
    let holder_public = holder.verifying_key().to_bytes();
    let original_grant = sign_http_ed25519(
        bap::v1::grant_signing_input(&grant_input, &bounds).unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let proof_input = bap::types::ProofInput {
        proof_id: "http-proof".into(),
        method: "POST".into(),
        target_uri: "https://receiver.example.test/resource".into(),
        invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
        operation: "ingest".into(),
        cast_arguments: JsonValue::Null,
        grant_compact: original_grant.clone(),
        holder_public_key: holder_public,
        issued_at: 1500,
    };
    let original_proof = sign_http_ed25519(
        bap::v1::proof_signing_input(&proof_input, &bounds).unwrap(),
        &holder,
        SigningKind::Proof,
    );
    let trusted = bap::types::TrustedIssuer {
        key_id: grant_input.key_id.clone(),
        public_key: issuer_public,
    };
    let base_expected = bap::types::ExpectedRequest {
        issuer: grant_input.issuer.clone(),
        audience: grant_input.audiences[0].clone(),
        evaluation_time: 1550,
        skew: 0,
        bounds,
        method: proof_input.method.clone(),
        target_uri: proof_input.target_uri.clone(),
        invocation_id: proof_input.invocation_id.clone(),
        operation: proof_input.operation.clone(),
        cast_arguments: proof_input.cast_arguments.clone(),
        proof_max_age: 300,
        nonce_mode: bap::types::NonceMode::NotRequired,
        trusted_issuer: trusted.clone(),
    };

    let base_grant_expected = bap::types::ExpectedGrant {
        issuer: base_expected.issuer.clone(),
        audience: base_expected.audience.clone(),
        evaluation_time: 1550,
        skew: 0,
        bounds,
    };
    bap::v1::decode_grant(&original_grant, &bounds).unwrap();
    bap::v1::decode_proof(&original_proof, &bounds).unwrap();
    bap::v1::verify_grant(&original_grant, &trusted, &base_grant_expected).unwrap();
    bap::v1::check_envelope(
        &Credentials {
            grant: original_grant.clone(),
            proof: original_proof.clone(),
        },
        &base_expected,
    )
    .unwrap();
    let extra_cases = [
        ("empty-authority", "http://", true),
        ("empty-authority-path", "http:///path", true),
    ];
    let mut actual = Vec::new();
    let mut wanted = Vec::new();
    let mut producer_refusals = 0;
    for (name, value, valid) in identifier_cases().into_iter().chain(extra_cases) {
        for field in [
            "issuer",
            "grant_id",
            "audience-array",
            "audience-string",
            "proof_id",
        ] {
            let grant = resign_json(&original_grant, &issuer, |p| {
                raw_identifier_grant_update(p, field, value)
            });
            let proof = resign_json(&original_proof, &holder, |p| {
                p["ath"] = String::from_utf8(bap::base64url_encode(&Sha256::digest(&grant)))
                    .unwrap()
                    .into();
                if field == "proof_id" {
                    p["jti"] = value.into();
                }
            });
            let mut expected = base_expected.clone();
            if field == "issuer" {
                expected.issuer = value.into();
            }
            if field.starts_with("audience-") {
                expected.audience = value.into();
            }
            let grant_expected = bap::types::ExpectedGrant {
                issuer: expected.issuer.clone(),
                audience: expected.audience.clone(),
                evaluation_time: expected.evaluation_time,
                skew: expected.skew,
                bounds,
            };
            let mut structured_grant = grant_input.clone();
            let mut structured_proof = proof_input.clone();
            structured_proof.grant_compact = grant.clone();
            let produced = if field == "proof_id" {
                structured_proof.proof_id = value.into();
                bap::v1::proof_signing_input(&structured_proof, &bounds).map(|_| ())
            } else {
                match field {
                    "issuer" => structured_grant.issuer = value.into(),
                    "grant_id" => structured_grant.grant_id = value.into(),
                    _ => structured_grant.audiences = vec![value.into()],
                }
                bap::v1::grant_signing_input(&structured_grant, &bounds).map(|_| ())
            };
            if !valid {
                assert_eq!(
                    produced,
                    Err(Invalid),
                    "public producer still refuses {name}/{field}"
                );
                producer_refusals += 1;
            }
            actual.push((
                name,
                field,
                produced,
                bap::v1::decode_grant(&grant, &bounds).map(|_| ()),
                bap::v1::decode_proof(&proof, &bounds).map(|_| ()),
                bap::v1::verify_grant(&grant, &trusted, &grant_expected).map(|_| ()),
                bap::v1::check_envelope(&Credentials { grant, proof }, &expected).map(|_| ()),
            ));
            wanted.push((
                name,
                field,
                raw_identifier_status(valid),
                raw_identifier_status(field == "proof_id" || valid),
                raw_identifier_status(field != "proof_id" || valid),
                raw_identifier_status(field == "proof_id" || valid),
                raw_identifier_status(valid),
            ));
        }
    }
    println!("RUST_RAW_IDENTIFIER bap::v1 raw_rows={} producer_refusals={producer_refusals} backend=real-Ed25519", actual.len());
    assert_eq!(
        producer_refusals, 30,
        "producer guards stay active during raw-parser-only mutations"
    );
    assert_eq!(actual, wanted, "raw received grant/proof decoders, verify_grant, and envelope must enforce identifiers independently of producers");
}

#[test]
fn raw_received_es256_http_identifiers_follow_shared_rules() {
    let bounds = Bounds::maximum();

    let issuer = ec_key();
    let holder = ec_key();
    let issuer_public: [u8; 65] = issuer
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let holder_public: [u8; 65] = holder
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let mut grant_input = Arrival::new(JsonValue::Null).grant;
    grant_input.holder_thumbprint = bap::v3::thumbprint_raw(&holder_public).unwrap();
    let original_grant = sign_http_es256(
        bap::v3::grant_signing_input(&grant_input, &bounds).unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let proof_input = bap::v3::ProofInput {
        proof_id: "http-proof".into(),
        method: "POST".into(),
        target_uri: "https://receiver.example.test/resource".into(),
        invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
        operation: "ingest".into(),
        cast_arguments: JsonValue::Null,
        grant_compact: original_grant.clone(),
        holder_public_key: holder_public,
        issued_at: 1500,
    };
    let original_proof = sign_http_es256(
        bap::v3::proof_signing_input(&proof_input, &bounds).unwrap(),
        &holder,
        SigningKind::Proof,
    );
    let trusted = bap::v3::TrustedIssuer {
        key_id: grant_input.key_id.clone(),
        public_key: issuer_public,
    };
    let base_expected = bap::v3::ExpectedRequest {
        issuer: grant_input.issuer.clone(),
        audience: grant_input.audiences[0].clone(),
        evaluation_time: 1550,
        skew: 0,
        bounds,
        method: proof_input.method.clone(),
        target_uri: proof_input.target_uri.clone(),
        invocation_id: proof_input.invocation_id.clone(),
        operation: proof_input.operation.clone(),
        cast_arguments: proof_input.cast_arguments.clone(),
        proof_max_age: 300,
        nonce_mode: bap::types::NonceMode::NotRequired,
        trusted_issuer: trusted.clone(),
    };

    let base_grant_expected = bap::types::ExpectedGrant {
        issuer: base_expected.issuer.clone(),
        audience: base_expected.audience.clone(),
        evaluation_time: 1550,
        skew: 0,
        bounds,
    };
    bap::v3::decode_grant(&original_grant, &bounds).unwrap();
    bap::v3::decode_proof(&original_proof, &bounds).unwrap();
    bap::v3::verify_grant(&original_grant, &trusted, &base_grant_expected).unwrap();
    bap::v3::check_envelope(
        &Credentials {
            grant: original_grant.clone(),
            proof: original_proof.clone(),
        },
        &base_expected,
    )
    .unwrap();
    let extra_cases = [
        ("empty-authority", "http://", true),
        ("empty-authority-path", "http:///path", true),
    ];
    let mut actual = Vec::new();
    let mut wanted = Vec::new();
    let mut producer_refusals = 0;
    for (name, value, valid) in identifier_cases().into_iter().chain(extra_cases) {
        for field in [
            "issuer",
            "grant_id",
            "audience-array",
            "audience-string",
            "proof_id",
        ] {
            let grant = resign_json_es256(&original_grant, &issuer, |p| {
                raw_identifier_grant_update(p, field, value)
            });
            let proof = resign_json_es256(&original_proof, &holder, |p| {
                p["ath"] = String::from_utf8(bap::base64url_encode(&Sha256::digest(&grant)))
                    .unwrap()
                    .into();
                if field == "proof_id" {
                    p["jti"] = value.into();
                }
            });
            let mut expected = base_expected.clone();
            if field == "issuer" {
                expected.issuer = value.into();
            }
            if field.starts_with("audience-") {
                expected.audience = value.into();
            }
            let grant_expected = bap::types::ExpectedGrant {
                issuer: expected.issuer.clone(),
                audience: expected.audience.clone(),
                evaluation_time: expected.evaluation_time,
                skew: expected.skew,
                bounds,
            };
            let mut structured_grant = grant_input.clone();
            let mut structured_proof = proof_input.clone();
            structured_proof.grant_compact = grant.clone();
            let produced = if field == "proof_id" {
                structured_proof.proof_id = value.into();
                bap::v3::proof_signing_input(&structured_proof, &bounds).map(|_| ())
            } else {
                match field {
                    "issuer" => structured_grant.issuer = value.into(),
                    "grant_id" => structured_grant.grant_id = value.into(),
                    _ => structured_grant.audiences = vec![value.into()],
                }
                bap::v3::grant_signing_input(&structured_grant, &bounds).map(|_| ())
            };
            if !valid {
                assert_eq!(
                    produced,
                    Err(Invalid),
                    "public producer still refuses {name}/{field}"
                );
                producer_refusals += 1;
            }
            actual.push((
                name,
                field,
                produced,
                bap::v3::decode_grant(&grant, &bounds).map(|_| ()),
                bap::v3::decode_proof(&proof, &bounds).map(|_| ()),
                bap::v3::verify_grant(&grant, &trusted, &grant_expected).map(|_| ()),
                bap::v3::check_envelope(&Credentials { grant, proof }, &expected).map(|_| ()),
            ));
            wanted.push((
                name,
                field,
                raw_identifier_status(valid),
                raw_identifier_status(field == "proof_id" || valid),
                raw_identifier_status(field != "proof_id" || valid),
                raw_identifier_status(field == "proof_id" || valid),
                raw_identifier_status(valid),
            ));
        }
    }
    println!("RUST_RAW_IDENTIFIER bap::v3 raw_rows={} producer_refusals={producer_refusals} backend=real-P256-lowS", actual.len());
    assert_eq!(
        producer_refusals, 30,
        "producer guards stay active during raw-parser-only mutations"
    );
    assert_eq!(actual, wanted, "raw received grant/proof decoders, verify_grant, and envelope must enforce identifiers independently of producers");
}

fn invocation_uuid_cases() -> Vec<(String, String, bool)> {
    let mut cases = Vec::new();
    for version in b'1'..=b'5' {
        for variant in *b"89ab" {
            let mut bytes = b"01234567-89ab-4def-8123-456789abcdef".to_vec();
            bytes[14] = version;
            bytes[19] = variant;
            cases.push((
                format!("valid-{}-{}", version as char, variant as char),
                String::from_utf8(bytes).unwrap(),
                true,
            ));
        }
    }
    for (name, at, value) in [
        ("version-zero", 14, b'0'),
        ("version-six", 14, b'6'),
        ("variant-zero", 19, b'0'),
        ("variant-c", 19, b'c'),
    ] {
        let mut bytes = b"01234567-89ab-4def-8123-456789abcdef".to_vec();
        bytes[at] = value;
        cases.push((name.into(), String::from_utf8(bytes).unwrap(), false));
    }
    cases
}

#[test]
fn uuid_grammar_ed25519_http_and_loopback() {
    let bounds = Bounds::maximum();
    let arrival = Arrival::new(JsonValue::Null);
    let holder_public = arrival.holder.verifying_key().to_bytes();
    let trusted = TrustedIssuer {
        key_id: arrival.grant.key_id.clone(),
        public_key: arrival.issuer.verifying_key().to_bytes(),
    };
    let mut deviations = Vec::new();
    let mut rows = 0;
    for (major, loopback) in [(1, false), (2, false), (1, true)] {
        let produced = if major == 1 {
            bap::v1::grant_signing_input(&arrival.grant, &bounds)
        } else {
            bap::v2::grant_signing_input(&arrival.grant, &bounds)
        }
        .unwrap();
        let sign = |produced: ProducedSigningInput, signer: &SigningKey, kind: SigningKind| {
            let signature = signer.sign(&produced.message).to_bytes();
            let input = SigningInput {
                kind,
                protected_segment: produced.protected_segment,
                payload_segment: produced.payload_segment,
            };
            match (major, kind) {
                (1, SigningKind::LocalLoopbackHttpProof) => {
                    bap::assemble_local_loopback_http_compact(&input, &signature, None)
                }
                (1, SigningKind::Grant | SigningKind::Proof) => {
                    bap::v1::assemble_compact(&input, &signature, None)
                }
                (2, SigningKind::Grant | SigningKind::Proof) => {
                    bap::v2::assemble_compact(&input, &signature, None)
                }
                _ => panic!("unexpected test major/kind"),
            }
            .unwrap()
        };
        let grant = sign(produced, &arrival.issuer, SigningKind::Grant);
        let proof = bap::types::ProofInput {
            proof_id: "uuid-proof".into(),
            method: "POST".into(),
            target_uri: if loopback {
                "http://127.0.0.1/uuid"
            } else {
                "https://receiver.example.test/uuid"
            }
            .into(),
            invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
            operation: "ingest".into(),
            cast_arguments: JsonValue::Null,
            grant_compact: grant.clone(),
            holder_public_key: holder_public,
            issued_at: 1500,
        };
        let loop_input = |id: String| bap::types::LocalLoopbackHttpProofInput {
            proof_id: proof.proof_id.clone(),
            method: proof.method.clone(),
            target_uri: proof.target_uri.clone(),
            invocation_id: id,
            operation: proof.operation.clone(),
            cast_arguments: proof.cast_arguments.clone(),
            grant_compact: proof.grant_compact.clone(),
            holder_public_key: holder_public,
            issued_at: 1500,
            nonce: "server-nonce".into(),
        };
        let produce = |id: &str| {
            if loopback {
                bap::local_loopback_http_proof_signing_input(&loop_input(id.into()), &bounds)
            } else {
                let mut changed = proof.clone();
                changed.invocation_id = id.into();
                if major == 1 {
                    bap::v1::proof_signing_input(&changed, &bounds)
                } else {
                    bap::v2::proof_signing_input(&changed, &bounds)
                }
            }
        };
        let produced = produce(&proof.invocation_id).unwrap();
        let original = sign(
            produced,
            &arrival.holder,
            if loopback {
                SigningKind::LocalLoopbackHttpProof
            } else {
                SigningKind::Proof
            },
        );
        let mut expected = bap::types::ExpectedRequest {
            trusted_issuer: trusted.clone(),
            issuer: arrival.grant.issuer.clone(),
            audience: arrival.audience.clone(),
            method: proof.method.clone(),
            target_uri: proof.target_uri.clone(),
            invocation_id: proof.invocation_id.clone(),
            operation: proof.operation.clone(),
            cast_arguments: JsonValue::Null,
            evaluation_time: 1550,
            skew: 0,
            proof_max_age: 300,
            nonce_mode: if loopback {
                bap::types::NonceMode::Required("server-nonce".into())
            } else {
                bap::types::NonceMode::NotRequired
            },
            bounds,
        };
        let verify = |credentials: &Credentials, context: &bap::types::ExpectedRequest| {
            if loopback {
                bap::check_local_loopback_http_envelope(credentials, context)
            } else if major == 1 {
                bap::v1::check_envelope(credentials, context)
            } else {
                bap::v2::check_envelope(credentials, context)
            }
        };
        assert!(
            verify(
                &Credentials {
                    grant: grant.clone(),
                    proof: original.clone()
                },
                &expected
            )
            .is_ok(),
            "real signed positive control"
        );
        for (name, id, valid) in invocation_uuid_cases() {
            let raw = resign_json(&original, &arrival.holder, |p| {
                p["ba_inv"] = id.clone().into()
            });
            expected.invocation_id = id.clone();
            let decoded = if loopback {
                bap::decode_local_loopback_http_proof(&raw, &bounds).is_ok()
            } else if major == 1 {
                bap::v1::decode_proof(&raw, &bounds).is_ok()
            } else {
                bap::v2::decode_proof(&raw, &bounds).is_ok()
            };
            let actual = (
                produce(&id).is_ok(),
                decoded,
                verify(
                    &Credentials {
                        grant: grant.clone(),
                        proof: raw,
                    },
                    &expected,
                )
                .is_ok(),
            );
            if actual != (valid, valid, valid) {
                deviations.push((major, loopback, name, actual));
            }
            rows += 1;
        }
    }
    println!("RUST_UUID_ED25519 rows={rows} profiles=3 surfaces=producer,raw-decode,envelope deviations={deviations:?}");
    assert!(
        deviations.is_empty(),
        "UUID version/variant mismatch: {deviations:?}"
    );
}

#[test]
fn uuid_grammar_es256_http() {
    let bounds = Bounds::maximum();
    let issuer = ec_key();
    let holder = ec_key();
    let issuer_public: [u8; 65] = issuer
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let holder_public: [u8; 65] = holder
        .verifying_key()
        .to_sec1_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let mut grant_input = Arrival::new(JsonValue::Null).grant;
    grant_input.holder_thumbprint = bap::v3::thumbprint_raw(&holder_public).unwrap();
    let grant = sign_http_es256(
        bap::v3::grant_signing_input(&grant_input, &bounds).unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let mut proof = bap::v3::ProofInput {
        proof_id: "uuid-proof".into(),
        method: "POST".into(),
        target_uri: "https://receiver.example.test/uuid".into(),
        invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
        operation: "ingest".into(),
        cast_arguments: JsonValue::Null,
        grant_compact: grant.clone(),
        holder_public_key: holder_public,
        issued_at: 1500,
    };
    let original = sign_http_es256(
        bap::v3::proof_signing_input(&proof, &bounds).unwrap(),
        &holder,
        SigningKind::Proof,
    );
    let mut expected = bap::v3::ExpectedRequest {
        trusted_issuer: bap::v3::TrustedIssuer {
            key_id: grant_input.key_id.clone(),
            public_key: issuer_public,
        },
        issuer: grant_input.issuer.clone(),
        audience: grant_input.audiences[0].clone(),
        method: proof.method.clone(),
        target_uri: proof.target_uri.clone(),
        invocation_id: proof.invocation_id.clone(),
        operation: proof.operation.clone(),
        cast_arguments: JsonValue::Null,
        evaluation_time: 1550,
        skew: 0,
        proof_max_age: 300,
        nonce_mode: bap::types::NonceMode::NotRequired,
        bounds,
    };
    assert!(
        bap::v3::check_envelope(
            &Credentials {
                grant: grant.clone(),
                proof: original.clone()
            },
            &expected
        )
        .is_ok(),
        "real low-S signed positive control"
    );
    let mut deviations = Vec::new();
    let mut rows = 0;
    for (name, id, valid) in invocation_uuid_cases() {
        proof.invocation_id = id.clone();
        expected.invocation_id = id.clone();
        let raw = resign_json_es256(&original, &holder, |p| p["ba_inv"] = id.clone().into());
        let actual = (
            bap::v3::proof_signing_input(&proof, &bounds).is_ok(),
            bap::v3::decode_proof(&raw, &bounds).is_ok(),
            bap::v3::check_envelope(
                &Credentials {
                    grant: grant.clone(),
                    proof: raw,
                },
                &expected,
            )
            .is_ok(),
        );
        if actual != (valid, valid, valid) {
            deviations.push((name, actual));
        }
        rows += 1;
    }
    println!("RUST_UUID_ES256 rows={rows} profiles=1 surfaces=producer,raw-decode,envelope deviations={deviations:?}");
    assert!(
        deviations.is_empty(),
        "UUID version/variant mismatch: {deviations:?}"
    );
}

#[test]
fn uuid_grammar_artifact_recovery_and_ingestion() {
    let arrival = Arrival::new(JsonValue::Null);
    let (credentials, expected, facts) = arrival.verify();
    let original_members = service_members(&credentials, &expected);
    let ctx = context(&original_members);
    let bounds = expected.bounds;
    assert!(recovery_fingerprint(&original_members, &bounds).is_ok());
    assert!(recovery_fingerprint_for_facts(&facts, &ctx, &bounds).is_ok());
    let record = bap::detached_artifact::IngestionRecord {
        record_id: "uuid-record".into(),
        evaluation_time: 1550,
        retention: bap::detached_artifact::Retention::BytesDigest(
            artifact_digest(&arrival.artifact, &bounds).unwrap(),
        ),
    };
    assert!(bap::detached_artifact::ingestion_reference_digest(&facts, &record, &bounds).is_ok());
    let mut deviations = Vec::new();
    let mut rows = 0;
    for (name, id, valid) in invocation_uuid_cases() {
        let mut input = arrival.proof.clone();
        input.grant_compact = credentials.grant.clone();
        input.invocation_id = id.clone();
        let mut exp = expected.clone();
        exp.invocation_id = id.clone();
        let raw = resign_json(&credentials.proof, &arrival.holder, |p| {
            p["ba_inv"] = id.clone().into()
        });
        let mut members = original_members.clone();
        members.invocation_id = id.clone();
        let mut changed_facts = facts.clone();
        changed_facts.invocation_id = id;
        let actual = [
            detached_artifact_proof_signing_input(&input, &bounds).is_ok(),
            bap::detached_artifact::decode_detached_artifact_proof(&raw, &bounds).is_ok(),
            check_detached_artifact_envelope(
                &Credentials {
                    grant: credentials.grant.clone(),
                    proof: raw,
                },
                &exp,
            )
            .is_ok(),
            recovery_fingerprint(&members, &bounds).is_ok(),
            recovery_fingerprint_for_facts(&changed_facts, &ctx, &bounds).is_ok(),
            bap::detached_artifact::ingestion_reference_digest(&changed_facts, &record, &bounds)
                .is_ok(),
        ];
        if actual != [valid; 6] {
            deviations.push((name, actual));
        }
        rows += 1;
    }
    println!("RUST_UUID_ARTIFACT rows={rows} profiles=1 surfaces=producer,raw-decode,envelope,recovery-members,recovery-facts,ingestion-facts deviations={deviations:?}");
    assert!(
        deviations.is_empty(),
        "UUID version/variant mismatch: {deviations:?}"
    );
}
