//! Ingestion reference. Real-signing properties; independent corpus is separate.
use bap::detached_artifact::{
    artifact_digest, assemble_detached_artifact_compact, check_detached_artifact_envelope,
    detached_artifact_proof_signing_input, ingestion_reference_digest,
    recovery_fingerprint_for_facts, ArtifactFacts, DetachedArtifactProofInput, ExpectedArtifact,
    IngestionRecord, RecoveryContext, RetainedPointer, Retention,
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
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}
fn sign(p: ProducedSigningInput, k: &SigningKey, kind: SigningKind) -> Vec<u8> {
    let signature = k.sign(&p.message).to_bytes();
    let input = SigningInput {
        kind,
        protected_segment: p.protected_segment,
        payload_segment: p.payload_segment,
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
    bytes: Vec<u8>,
    audience: String,
    evaluation_time: i64,
    clock_skew: u64,
}
impl Arrival {
    fn new() -> Self {
        let issuer = key();
        let holder = key();
        let bytes = b"retained exact artifact\0bytes".to_vec();
        let grant = GrantInput {
            issuer: "urn:issuer".into(),
            grant_id: "grant".into(),
            key_id: "issuer-key".into(),
            holder_thumbprint: bap::thumbprint_raw(&holder.verifying_key().to_bytes()).unwrap(),
            issued_at: -2,
            not_before: -3,
            expires_at: 20,
            audiences: vec!["urn:receiver".into(), "urn:other".into()],
            operations: ["process", "reconcile"]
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
        let proof = DetachedArtifactProofInput {
            holder_public_key: holder.verifying_key().to_bytes(),
            proof_id: "proof".into(),
            issued_at: 0,
            nonce: None,
            invocation_id: "ab73d6ad-c465-449a-a0ba-acd79bab6231".into(),
            operation: "process".into(),
            grant_compact: Vec::new(),
            cast_arguments: JsonValue::Int(0),
            artifact_digest: artifact_digest(&bytes, &Bounds::maximum()).unwrap(),
            artifact_format: "tool-call-json".into(),
        };
        Self {
            issuer,
            holder,
            grant,
            proof,
            bytes,
            audience: "urn:receiver".into(),
            evaluation_time: 5,
            clock_skew: 0,
        }
    }
    fn verify(&self) -> (ArtifactFacts, RecoveryContext, IngestionRecord) {
        let b = Bounds::maximum();
        let grant = sign(
            bap::v2::grant_signing_input(&self.grant, &b).unwrap(),
            &self.issuer,
            SigningKind::Grant,
        );
        let mut p = self.proof.clone();
        p.grant_compact = grant.clone();
        p.artifact_digest = artifact_digest(&self.bytes, &b).unwrap();
        let expected = ExpectedArtifact {
            trusted_issuer: TrustedIssuer {
                key_id: self.grant.key_id.clone(),
                public_key: self.issuer.verifying_key().to_bytes(),
            },
            issuer: self.grant.issuer.clone(),
            audience: self.audience.clone(),
            invocation_id: p.invocation_id.clone(),
            operation: p.operation.clone(),
            cast_arguments: p.cast_arguments.clone(),
            artifact_digest: p.artifact_digest,
            artifact_format: p.artifact_format.clone(),
            evaluation_time: self.evaluation_time,
            clock_skew: self.clock_skew,
            proof_max_age: 300,
            nonce: p.nonce.clone(),
            bounds: b,
        };
        let proof = sign(
            detached_artifact_proof_signing_input(&p, &b).unwrap(),
            &self.holder,
            SigningKind::DetachedArtifactProof,
        );
        let f = check_detached_artifact_envelope(&Credentials { grant, proof }, &expected).unwrap();
        let c = RecoveryContext {
            authority_scope: "urn:authority".into(),
            caller_identity: "caller".into(),
            cast_arguments: p.cast_arguments,
        };
        let r = IngestionRecord {
            record_id: "urn:ingestion:record".into(),
            evaluation_time: self.evaluation_time,
            retention: Retention::BytesDigest(f.artifact_digest),
        };
        (f, c, r)
    }
}
fn pointer(location: &str, generation: &str) -> Retention {
    Retention::ImmutablePointer(RetainedPointer {
        location: location.into(),
        generation: generation.into(),
    })
}
fn tight(key: &str, value: i64) -> bap::Result<Bounds> {
    Bounds::new(Some(&JsonValue::Object(vec![(
        key.into(),
        JsonValue::Int(value),
    )])))
}
// Independent property encoder; it is never called by production code.
fn frame(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes)
}
fn fact_parts(f: &ArtifactFacts) -> Vec<Vec<u8>> {
    vec![
        f.version.to_be_bytes().to_vec(),
        f.issuer.as_bytes().to_vec(),
        f.grant_id.as_bytes().to_vec(),
        f.matched_audience.as_bytes().to_vec(),
        f.issuer_key_fingerprint.to_vec(),
        f.holder_thumbprint.to_vec(),
        f.issued_at.to_be_bytes().to_vec(),
        f.not_before.to_be_bytes().to_vec(),
        f.expires_at.to_be_bytes().to_vec(),
        f.proof_id.as_bytes().to_vec(),
        f.invocation_id.as_bytes().to_vec(),
        f.operation.as_bytes().to_vec(),
        f.proof_issued_at.to_be_bytes().to_vec(),
        f.grant_hash.to_vec(),
        f.request_hash.to_vec(),
        f.artifact_digest.to_vec(),
        f.artifact_format.as_bytes().to_vec(),
    ]
}
fn oracle(f: &ArtifactFacts, r: &IngestionRecord, omit: Option<usize>) -> (Vec<u8>, [u8; 32]) {
    let mut facts = Vec::new();
    for (n, p) in fact_parts(f).iter().enumerate() {
        if Some(n) != omit {
            frame(&mut facts, p)
        }
    }
    let mut record = Vec::new();
    frame(&mut record, r.record_id.as_bytes());
    frame(&mut record, &r.evaluation_time.to_be_bytes());
    let mut bytes = b"BAP-ARTIFACT-PROOF\0INGESTION\0".to_vec();
    frame(&mut bytes, &facts);
    frame(&mut bytes, &record);
    match &r.retention {
        Retention::BytesDigest(d) => {
            bytes.push(0);
            frame(&mut bytes, d)
        }
        Retention::ImmutablePointer(p) => {
            bytes.push(1);
            frame(&mut bytes, p.location.as_bytes());
            frame(&mut bytes, p.generation.as_bytes())
        }
    }
    let digest = Sha256::digest(&bytes).into();
    (bytes, digest)
}
#[test]
fn actual_signed_facts_match_purpose_encoder_for_both_retention_alternatives() {
    for n in 0..12 {
        let mut a = Arrival::new();
        a.proof.cast_arguments = JsonValue::Object(vec![
            ("amount".into(), JsonValue::Int(n)),
            ("typed".into(), JsonValue::Float(n as f64)),
        ]);
        let (f, _, mut r) = a.verify();
        assert_eq!(
            ingestion_reference_digest(&f, &r, &Bounds::maximum()),
            Ok(oracle(&f, &r, None).1)
        );
        r.retention = pointer("host qualified: opaque? key\0", "generation\0");
        assert_eq!(
            ingestion_reference_digest(&f, &r, &Bounds::maximum()),
            Ok(oracle(&f, &r, None).1)
        );
        assert!(f.issued_at < 0)
    }
}
fn changed(mut d: [u8; 32]) -> [u8; 32] {
    d[0] ^= 1;
    if d == [0; 32] {
        d[1] = 1
    }
    d
}
#[test]
fn each_constructed_fact_value_and_every_field_frame_is_sensitive() {
    let (f, _, r) = Arrival::new().verify();
    let expected = ingestion_reference_digest(&f, &r, &Bounds::maximum()).unwrap();
    for field in 0..17 {
        assert_ne!(
            oracle(&f, &r, Some(field)).1,
            expected,
            "independent omitted field {field}"
        );
        if field == 0 {
            continue;
        }
        let mut value = f.clone();
        match field {
            1 => value.issuer = "urn:issuer:other".into(),
            2 => value.grant_id = "grant-other".into(),
            3 => value.matched_audience = "urn:receiver:other".into(),
            4 => value.issuer_key_fingerprint = changed(f.issuer_key_fingerprint),
            5 => value.holder_thumbprint = changed(f.holder_thumbprint),
            6 => value.issued_at += 1,
            7 => value.not_before += 1,
            8 => value.expires_at += 1,
            9 => value.proof_id = "proof-other".into(),
            10 => value.invocation_id = "cb73d6ad-c465-449a-a0ba-acd79bab6231".into(),
            11 => value.operation = "reconcile".into(),
            12 => value.proof_issued_at += 1,
            13 => value.grant_hash = changed(f.grant_hash),
            14 => value.request_hash = changed(f.request_hash),
            15 => value.artifact_digest = changed(f.artifact_digest),
            _ => value.artifact_format = "binary".into(),
        };
        assert_eq!(
            fact_parts(&f)
                .iter()
                .zip(fact_parts(&value))
                .filter(|(a, b)| *a != b)
                .count(),
            1,
            "single constructed field"
        );
        let got = ingestion_reference_digest(&value, &r, &Bounds::maximum()).unwrap();
        assert_eq!(got, oracle(&value, &r, None).1);
        assert_ne!(
            got, expected,
            "constructed value is not newly verified evidence"
        )
    }
}
#[test]
fn independently_variable_signed_evidence_fields_change_reference() {
    let a = Arrival::new();
    let (f, _, r) = a.verify();
    let expected = ingestion_reference_digest(&f, &r, &Bounds::maximum()).unwrap();
    for field in 0..6 {
        let mut other = a.clone();
        match field {
            0 => other.audience = "urn:other".into(),
            1 => other.proof.proof_id = "proof-other".into(),
            2 => other.proof.issued_at = 1,
            3 => other.proof.invocation_id = "cb73d6ad-c465-449a-a0ba-acd79bab6231".into(),
            4 => other.bytes.push(b'!'),
            _ => other.proof.artifact_format = "binary".into(),
        };
        let (changed, _, _) = other.verify();
        let differences: Vec<_> = fact_parts(&f)
            .iter()
            .zip(fact_parts(&changed))
            .enumerate()
            .filter_map(|(i, (left, right))| if *left != right { Some(i) } else { None })
            .collect();
        assert_eq!(
            differences,
            vec![[3, 9, 12, 10, 15, 16][field]],
            "one independently variable actual verified fact"
        );
        assert_ne!(
            ingestion_reference_digest(&changed, &r, &Bounds::maximum()).unwrap(),
            expected
        )
    }
}
#[test]
fn record_context_retained_spelling_and_pointer_bytes_are_bound() {
    let a = Arrival::new();
    let (f, _, r) = a.verify();
    let expected = ingestion_reference_digest(&f, &r, &Bounds::maximum()).unwrap();
    for field in 0..5 {
        let mut changed = r.clone();
        match field {
            0 => changed.record_id = "another-record".into(),
            1 => changed.evaluation_time = -1,
            2 => changed.retention = Retention::BytesDigest(Sha256::digest(&a.bytes).into()),
            3 => {
                changed.retention = Retention::BytesDigest(
                    artifact_digest(b"different retained whole file", &Bounds::maximum()).unwrap(),
                )
            }
            _ => {
                changed.retention = pointer(
                    &String::from_utf8(bap::base64url_encode(&f.artifact_digest)).unwrap(),
                    "digest",
                )
            }
        };
        let got = ingestion_reference_digest(&f, &changed, &Bounds::maximum()).unwrap();
        assert_ne!(got, expected);
        assert_eq!(got, oracle(&f, &changed, None).1)
    }
    let mut first = r.clone();
    first.retention = pointer("opaque %2f key\0", "generation");
    let wanted = ingestion_reference_digest(&f, &first, &Bounds::maximum()).unwrap();
    for retention in [
        pointer("opaque %2F key\0", "generation"),
        pointer("opaque %2f key\0", "Generation"),
    ] {
        first.retention = retention;
        assert_ne!(
            ingestion_reference_digest(&f, &first, &Bounds::maximum()).unwrap(),
            wanted
        )
    }
}
#[test]
fn pointer_and_generation_limits_count_exact_utf8_bytes() {
    let (f, _, mut r) = Arrival::new().verify();
    assert_eq!(Bounds::maximum().retention_location_bytes(), 8192);
    for n in [1, 8192] {
        let b = tight("retention_location_bytes", n).unwrap();
        r.retention = pointer(&"x".repeat(n as usize), "g");
        assert!(ingestion_reference_digest(&f, &r, &b).is_ok())
    }
    for n in [0, 8193, -1] {
        assert_eq!(tight("retention_location_bytes", n), Err(Invalid))
    }
    for retained in [
        pointer("", "g"),
        pointer(&"x".repeat(8193), "g"),
        pointer("x", ""),
        pointer("x", &"g".repeat(513)),
        Retention::BytesDigest([0; 32]),
    ] {
        r.retention = retained;
        assert_eq!(
            ingestion_reference_digest(&f, &r, &Bounds::maximum()),
            Err(Invalid)
        )
    }
    r.retention = pointer("é", "é");
    assert!(
        ingestion_reference_digest(&f, &r, &tight("retention_location_bytes", 2).unwrap()).is_ok()
    );
    assert_eq!(
        ingestion_reference_digest(&f, &r, &tight("retention_location_bytes", 1).unwrap()),
        Err(Invalid)
    );
    assert_eq!(
        ingestion_reference_digest(&f, &r, &tight("object_version_bytes", 1).unwrap()),
        Err(Invalid)
    );
    r.retention = pointer("bad:uri space\0", "g\0");
    assert!(ingestion_reference_digest(&f, &r, &Bounds::maximum()).is_ok())
}
#[test]
fn ingestion_bounds_encoded_integers_while_recovery_excludes_them() {
    let (mut f, c, mut r) = Arrival::new().verify();
    f.issued_at = -1;
    f.not_before = -1;
    f.expires_at = 1;
    f.proof_issued_at = 0;
    r.evaluation_time = 0;
    let one = tight("integer_magnitude", 1).unwrap();
    assert!(recovery_fingerprint_for_facts(&f, &c, &one).is_ok());
    assert_eq!(
        ingestion_reference_digest(&f, &r, &one),
        Err(Invalid),
        "fixed version2 is encoded"
    );
    let b = tight("integer_magnitude", 2).unwrap();
    for value in [-2, 2] {
        r.evaluation_time = value;
        assert_eq!(
            ingestion_reference_digest(&f, &r, &b),
            Ok(oracle(&f, &r, None).1)
        )
    }
    for value in [-3, 3, i64::MIN, i64::MAX] {
        r.evaluation_time = value;
        assert_eq!(ingestion_reference_digest(&f, &r, &b), Err(Invalid))
    }
    r.evaluation_time = 0;
    for value in [-3, 3, i64::MIN, i64::MAX] {
        f.proof_issued_at = value;
        assert_eq!(ingestion_reference_digest(&f, &r, &b), Err(Invalid))
    }
}
#[test]
fn invalid_facts_and_record_values_return_fixed_invalid_and_debug_is_redacted() {
    let (f, _, r) = Arrival::new().verify();
    for field in 0..8 {
        let mut bad = f.clone();
        match field {
            0 => bad.version = 3,
            1 => bad.issued_at = f.expires_at,
            2 => bad.not_before = f.expires_at,
            3 => bad.grant_hash = [0; 32],
            4 => bad.artifact_digest = [0; 32],
            5 => bad.proof_id.clear(),
            6 => bad.operation = "\t".into(),
            _ => bad.invocation_id.make_ascii_uppercase(),
        };
        assert_eq!(
            ingestion_reference_digest(&bad, &r, &Bounds::maximum()),
            Err(Invalid)
        )
    }
    for id in ["".into(), "bad:uri space".into(), "x".repeat(513)] {
        let mut bad = r.clone();
        bad.record_id = id;
        assert_eq!(
            ingestion_reference_digest(&f, &bad, &Bounds::maximum()),
            Err(Invalid)
        )
    }
    let rendered = format!("{r:?}");
    assert!(!rendered.contains(&r.record_id));
    assert!(
        !rendered.contains(&String::from_utf8(bap::base64url_encode(&f.artifact_digest)).unwrap())
    )
}

#[test]
fn maximum_closed_preimages_are_actual_bounded_values() {
    let (mut facts, _, mut record) = Arrival::new().verify();
    facts.issuer = "i".repeat(512);
    facts.grant_id = "g".repeat(512);
    facts.matched_audience = "a".repeat(512);
    facts.proof_id = "p".repeat(512);
    facts.operation = "o".repeat(128);
    facts.artifact_format = "f".repeat(128);
    let maximum = 9_007_199_254_740_991_i64;
    facts.issued_at = -maximum;
    facts.not_before = -maximum + 1;
    facts.expires_at = maximum;
    facts.proof_issued_at = maximum - 1;
    record.record_id = "r".repeat(512);
    record.evaluation_time = -maximum;
    let (inline, digest) = oracle(&facts, &record, None);
    assert_eq!(inline.len(), 3298);
    assert_eq!(
        ingestion_reference_digest(&facts, &record, &Bounds::maximum()),
        Ok(digest)
    );
    record.retention = pointer(&"l".repeat(8192), &"g".repeat(512));
    let (pointed, digest) = oracle(&facts, &record, None);
    assert_eq!(pointed.len(), 11978);
    assert_eq!(
        ingestion_reference_digest(&facts, &record, &Bounds::maximum()),
        Ok(digest)
    );
}
#[test]
fn every_encoded_native_integer_extreme_returns_invalid_without_panicking() {
    let (facts, _, record) = Arrival::new().verify();
    for field in 0..6 {
        for extreme in [i64::MIN, i64::MAX] {
            let mut f = facts.clone();
            let mut r = record.clone();
            match field {
                0 => f.version = extreme,
                1 => f.issued_at = extreme,
                2 => f.not_before = extreme,
                3 => f.expires_at = extreme,
                4 => f.proof_issued_at = extreme,
                _ => r.evaluation_time = extreme,
            }
            assert_eq!(
                std::panic::catch_unwind(|| ingestion_reference_digest(&f, &r, &Bounds::maximum()))
                    .expect("native i64 extremes cannot panic"),
                Err(Invalid)
            );
        }
    }
}
#[test]
fn record_identifier_uses_the_shared_owner_while_pointer_text_is_opaque() {
    let (f, _, mut r) = Arrival::new().verify();
    for id in [
        "http://user:password@host.test/path",
        "urn:example:value%20ok",
        "plain 🦀\0",
        "http://",
        "http:///path",
    ] {
        r.record_id = id.into();
        assert!(ingestion_reference_digest(&f, &r, &Bounds::maximum()).is_ok());
    }
    for id in [
        "urn:example:[value]",
        "urn:example:#x#y",
        "http://[not-ipv6]/",
        "http://[::1]tail/",
        "http://user@@host.test/",
    ] {
        r.record_id = id.into();
        assert_eq!(
            ingestion_reference_digest(&f, &r, &Bounds::maximum()),
            Err(Invalid)
        );
    }
    r.record_id = "record".into();
    r.retention = pointer("urn:example:[value] #x#y\0", "space : [] # %\0");
    assert!(ingestion_reference_digest(&f, &r, &Bounds::maximum()).is_ok());
    assert_eq!(format!("{:?}", r.retention), "Retention { .. }");
}

// Independent official shared vectors; native API, constructor, and compiler outcomes stay distinct.
type V = JsonValue;
use bap::facts::NotEvaluated;
use std::collections::{BTreeMap, BTreeSet};
const EXPANSION_MAX: usize = 65_536;
const FACTS: &[&str] = &[
    "version",
    "issuer",
    "grant_id",
    "issuer_key_fingerprint",
    "holder_thumbprint",
    "matched_audience",
    "issued_at",
    "not_before",
    "expires_at",
    "authorization",
    "proof_id",
    "invocation_id",
    "operation",
    "grant_hash",
    "request_hash",
    "proof_issued_at",
    "artifact_digest",
    "artifact_format",
];
const INGESTION_COMPILER_CASES: &[&str] = &[
    "missing-fact-artifact_digest",
    "missing-fact-artifact_format",
    "missing-fact-authorization",
    "missing-fact-expires_at",
    "missing-fact-grant_hash",
    "missing-fact-grant_id",
    "missing-fact-holder_thumbprint",
    "missing-fact-invocation_id",
    "missing-fact-issued_at",
    "missing-fact-issuer",
    "missing-fact-issuer_key_fingerprint",
    "missing-fact-matched_audience",
    "missing-fact-not_before",
    "missing-fact-operation",
    "missing-fact-proof_id",
    "missing-fact-proof_issued_at",
    "missing-fact-request_hash",
    "missing-fact-version",
    "extra-fact",
    "wrong-facts-type-105",
    "wrong-facts-type-106",
    "wrong-facts-type-107",
    "wrong-facts-type-108",
    "wrong-facts-type-109",
    "invalid-fact-version-112",
    "invalid-fact-version-113",
    "invalid-fact-authorization-114",
    "invalid-fact-authorization-115",
    "invalid-fact-issued_at-116",
    "invalid-fact-not_before-117",
    "invalid-fact-expires_at-118",
    "invalid-fact-proof_issued_at-119",
    "invalid-fact-proof_issued_at-120",
    "invalid-width-artifact_digest-0",
    "invalid-width-artifact_digest-31",
    "invalid-width-artifact_digest-33",
    "invalid-digest-type-artifact_digest-132",
    "invalid-digest-type-artifact_digest-133",
    "invalid-width-grant_hash-0",
    "invalid-width-grant_hash-31",
    "invalid-width-grant_hash-33",
    "invalid-digest-type-grant_hash-137",
    "invalid-digest-type-grant_hash-138",
    "invalid-width-holder_thumbprint-0",
    "invalid-width-holder_thumbprint-31",
    "invalid-width-holder_thumbprint-33",
    "invalid-digest-type-holder_thumbprint-142",
    "invalid-digest-type-holder_thumbprint-143",
    "invalid-width-issuer_key_fingerprint-0",
    "invalid-width-issuer_key_fingerprint-31",
    "invalid-width-issuer_key_fingerprint-33",
    "invalid-digest-type-issuer_key_fingerprint-147",
    "invalid-digest-type-issuer_key_fingerprint-148",
    "invalid-width-request_hash-0",
    "invalid-width-request_hash-31",
    "invalid-width-request_hash-33",
    "invalid-digest-type-request_hash-152",
    "invalid-digest-type-request_hash-153",
    "invalid-issuer-type",
    "invalid-grant_id-type",
    "invalid-matched_audience-type",
    "invalid-proof_id-type",
    "missing-record-record_id",
    "missing-record-evaluation_time",
    "missing-record-retention",
    "extra-record",
    "wrong-record-type-194",
    "wrong-record-type-195",
    "wrong-record-type-196",
    "wrong-record-type-197",
    "invalid-record-id-202",
    "invalid-record-id-203",
    "invalid-evaluation-204",
    "invalid-evaluation-205",
    "invalid-evaluation-206",
    "invalid-evaluation-207",
    "closed-retention-213",
    "closed-retention-214",
    "closed-retention-215",
    "closed-retention-216",
    "closed-retention-217",
    "closed-retention-218",
    "closed-retention-219",
    "closed-retention-220",
    "closed-retention-221",
    "closed-retention-222",
    "invalid-retained-digest-0",
    "invalid-retained-digest-31",
    "invalid-retained-digest-33",
    "invalid-retained-digest-type-227",
    "invalid-retained-digest-type-228",
    "invalid-pointer-location-type",
    "invalid-pointer-location-null",
    "invalid-pointer-generation-type",
    "invalid-pointer-generation-null",
    "raw-pointer-location-bytes",
];
const INGESTION_STRING_CONSTRUCTOR_CASES: &[&str] = &[
    "invalid-issuer-surrogate",
    "invalid-grant_id-surrogate",
    "invalid-matched_audience-surrogate",
    "invalid-proof_id-surrogate",
    "invalid-record-id-201",
    "invalid-pointer-location-surrogate",
    "invalid-pointer-generation-surrogate",
];
const INGESTION_BOUNDS_CONSTRUCTOR_CASES: &[&str] = &[
    "invalid-bounds-243",
    "invalid-bounds-244",
    "invalid-bounds-245",
    "invalid-bounds-246",
    "invalid-bounds-247",
    "invalid-bounds-248",
    "invalid-bounds-250",
    "invalid-bounds-251",
    "invalid-bounds-252",
    "invalid-bounds-253",
    "invalid-bounds-254",
    "invalid-bounds-255",
    "invalid-bounds-256",
    "invalid-bounds-258",
];
fn obj(v: &V) -> &Vec<(String, V)> {
    if let V::Object(x) = v {
        x
    } else {
        panic!("metadata object required")
    }
}
fn arr(v: &V) -> &Vec<V> {
    if let V::Array(x) = v {
        x
    } else {
        panic!("metadata array required")
    }
}
fn text(v: &V) -> &str {
    if let V::String(x) = v {
        x
    } else {
        panic!("String construction/type obligation was not classified")
    }
}
fn int(v: &V) -> i64 {
    if let V::Int(x) = v {
        *x
    } else {
        panic!("i64 construction/type obligation was not classified")
    }
}
fn optional<'a>(v: &'a V, k: &str) -> Option<&'a V> {
    obj(v).iter().find(|(n, _)| n == k).map(|(_, v)| v)
}
fn get<'a>(v: &'a V, k: &str) -> &'a V {
    optional(v, k).unwrap_or_else(|| panic!("missing metadata {k}"))
}
fn set(v: &mut V, k: &str, value: V) {
    let V::Object(m) = v else {
        panic!("object target")
    };
    if let Some((_, v)) = m.iter_mut().find(|(n, _)| n == k) {
        *v = value
    } else {
        m.push((k.into(), value))
    }
}
fn shape(v: &V, required: &[&str], options: &[&str]) {
    let names: BTreeSet<_> = obj(v).iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names.len(), obj(v).len(), "duplicate metadata keys");
    for key in required {
        assert!(names.contains(key), "required metadata {key}")
    }
    assert!(
        names
            .iter()
            .all(|k| required.contains(k) || options.contains(k)),
        "unknown metadata field"
    )
}
fn hex(b: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(b.len() * 2);
    for byte in b {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 15) as usize] as char);
    }
    out
}
fn sha(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}
fn unhex(s: &str) -> Vec<u8> {
    assert!(
        s.len() % 2 == 0 && s.len() / 2 <= EXPANSION_MAX,
        "bounded hex"
    );
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let d = |x| match x {
                b'0'..=b'9' => x - b'0',
                b'a'..=b'f' => x - b'a' + 10,
                _ => panic!("canonical hex"),
            };
            d(p[0]) * 16 + d(p[1])
        })
        .collect()
}
fn un64(v: &V) -> Vec<u8> {
    let s = text(v);
    if s.is_empty() {
        Vec::new()
    } else {
        bap::base64url_decode(s.as_bytes()).expect("canonical metadata base64url")
    }
}
fn fixed(v: &V) -> [u8; 32] {
    un64(v)
        .try_into()
        .expect("unclassified fixed-array obligation")
}
fn string(s: impl Into<String>) -> V {
    V::String(s.into())
}
fn encoded(b: &[u8]) -> V {
    string(String::from_utf8(bap::base64url_encode(b)).unwrap())
}
fn metadata(raw: &[u8]) -> V {
    bap::json_decode(raw, &Bounds::maximum()).expect("bounded metadata FAILURE, not API refusal")
}
fn facts_value(f: &ArtifactFacts) -> V {
    V::Object(vec![
        ("version".into(), V::Int(f.version)),
        ("issuer".into(), string(f.issuer.clone())),
        ("grant_id".into(), string(f.grant_id.clone())),
        (
            "issuer_key_fingerprint".into(),
            encoded(&f.issuer_key_fingerprint),
        ),
        ("holder_thumbprint".into(), encoded(&f.holder_thumbprint)),
        (
            "matched_audience".into(),
            string(f.matched_audience.clone()),
        ),
        ("issued_at".into(), V::Int(f.issued_at)),
        ("not_before".into(), V::Int(f.not_before)),
        ("expires_at".into(), V::Int(f.expires_at)),
        ("authorization".into(), string("not_evaluated")),
        ("proof_id".into(), string(f.proof_id.clone())),
        ("invocation_id".into(), string(f.invocation_id.clone())),
        ("operation".into(), string(f.operation.clone())),
        ("grant_hash".into(), encoded(&f.grant_hash)),
        ("request_hash".into(), encoded(&f.request_hash)),
        ("proof_issued_at".into(), V::Int(f.proof_issued_at)),
        ("artifact_digest".into(), encoded(&f.artifact_digest)),
        ("artifact_format".into(), string(f.artifact_format.clone())),
    ])
}
fn facts(v: &V) -> ArtifactFacts {
    shape(v, FACTS, &[]);
    assert_eq!(text(get(v, "authorization")), "not_evaluated");
    ArtifactFacts {
        version: int(get(v, "version")),
        issuer: text(get(v, "issuer")).into(),
        grant_id: text(get(v, "grant_id")).into(),
        issuer_key_fingerprint: fixed(get(v, "issuer_key_fingerprint")),
        holder_thumbprint: fixed(get(v, "holder_thumbprint")),
        matched_audience: text(get(v, "matched_audience")).into(),
        issued_at: int(get(v, "issued_at")),
        not_before: int(get(v, "not_before")),
        expires_at: int(get(v, "expires_at")),
        authorization: NotEvaluated,
        proof_id: text(get(v, "proof_id")).into(),
        invocation_id: text(get(v, "invocation_id")).into(),
        operation: text(get(v, "operation")).into(),
        grant_hash: fixed(get(v, "grant_hash")),
        request_hash: fixed(get(v, "request_hash")),
        proof_issued_at: int(get(v, "proof_issued_at")),
        artifact_digest: fixed(get(v, "artifact_digest")),
        artifact_format: text(get(v, "artifact_format")).into(),
    }
}
fn arrival(v: &V) -> ArtifactFacts {
    shape(
        v,
        &[
            "id",
            "expected",
            "grant_compact",
            "proof_compact",
            "artifact_base64url",
            "facts",
        ],
        &[],
    );
    let e = get(v, "expected");
    shape(
        e,
        &[
            "trusted_issuer",
            "issuer",
            "audience",
            "invocation_id",
            "operation",
            "cast_arguments",
            "artifact_digest",
            "artifact_format",
            "evaluation_time",
            "clock_skew",
            "proof_max_age",
            "nonce",
        ],
        &[],
    );
    let t = get(e, "trusted_issuer");
    shape(t, &["key_id", "public_key"], &[]);
    let expected = ExpectedArtifact {
        trusted_issuer: TrustedIssuer {
            key_id: text(get(t, "key_id")).into(),
            public_key: fixed(get(t, "public_key")),
        },
        issuer: text(get(e, "issuer")).into(),
        audience: text(get(e, "audience")).into(),
        invocation_id: text(get(e, "invocation_id")).into(),
        operation: text(get(e, "operation")).into(),
        cast_arguments: get(e, "cast_arguments").clone(),
        artifact_digest: fixed(get(e, "artifact_digest")),
        artifact_format: text(get(e, "artifact_format")).into(),
        evaluation_time: int(get(e, "evaluation_time")),
        clock_skew: u64::try_from(int(get(e, "clock_skew"))).unwrap(),
        proof_max_age: u64::try_from(int(get(e, "proof_max_age"))).unwrap(),
        nonce: match get(e, "nonce") {
            V::Null => None,
            V::String(s) => Some(s.clone()),
            _ => panic!("nonce metadata"),
        },
        bounds: Bounds::maximum(),
    };
    assert_eq!(
        artifact_digest(&un64(get(v, "artifact_base64url")), &expected.bounds),
        Ok(expected.artifact_digest)
    );
    let credentials = Credentials {
        grant: text(get(v, "grant_compact")).as_bytes().to_vec(),
        proof: text(get(v, "proof_compact")).as_bytes().to_vec(),
    };
    let actual = check_detached_artifact_envelope(&credentials, &expected)
        .expect("actual signed arrival verification");
    let actual_value = facts_value(&actual);
    let reference = get(v, "facts");
    shape(reference, FACTS, &[]);
    for field in FACTS {
        assert_eq!(
            get(&actual_value, field),
            get(reference, field),
            "{} actual facts {field}",
            text(get(v, "id"))
        )
    }
    assert_eq!(actual.authorization, NotEvaluated);
    actual
}
fn decimal(s: &str) -> i64 {
    let body = s.strip_prefix('-').unwrap_or(s);
    assert!(
        !body.is_empty()
            && body.bytes().all(|b| b.is_ascii_digit())
            && (body == "0" || !body.starts_with('0'))
            && s != "-0",
        "canonical integer decimal"
    );
    s.parse()
        .expect("native i64 recipe overflow: loader/type failure, not API refusal")
}
fn float(s: &str) -> f64 {
    match s {
        "nan" => f64::NAN,
        "inf" => f64::INFINITY,
        "-inf" => f64::NEG_INFINITY,
        _ => {
            let b = s.as_bytes();
            let mut i = usize::from(b.first() == Some(&b'-'));
            assert!(i < b.len() && b[i].is_ascii_digit(), "float integer");
            if b[i] == b'0' {
                i += 1
            } else {
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1
                }
            }
            let mut fractional = false;
            if b.get(i) == Some(&b'.') {
                fractional = true;
                i += 1;
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1
                }
                assert!(i > start, "float fraction")
            }
            if matches!(b.get(i), Some(b'e' | b'E')) {
                fractional = true;
                i += 1;
                if matches!(b.get(i), Some(b'+' | b'-')) {
                    i += 1
                }
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1
                }
                assert!(i > start, "float exponent")
            }
            assert!(fractional && i == b.len(), "float lexeme grammar");
            let n: f64 = s.parse().expect("float parse");
            assert!(n.is_finite(), "explicit nonfinite recipe only");
            n
        }
    }
}

const FACT_NAMES: &[&str] = &[
    "version",
    "issuer",
    "grant_id",
    "matched_audience",
    "issuer_key_fingerprint",
    "holder_thumbprint",
    "issued_at",
    "not_before",
    "expires_at",
    "proof_id",
    "invocation_id",
    "operation",
    "proof_issued_at",
    "grant_hash",
    "request_hash",
    "artifact_digest",
    "artifact_format",
];
const INGESTION_INDEX_SHA: &str =
    "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3";
fn ingestion_corpus() -> (V, Vec<V>, Vec<V>, Vec<V>, Vec<V>) {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("conformance/priv/conformance/application-profiles/detached-artifact-digests");
    let raw =
        std::fs::read(folder.join("index.json")).expect("official shared corpus is mandatory");
    assert_eq!(sha(&raw), INGESTION_INDEX_SHA);
    let index = metadata(&raw);
    shape(
        &index,
        &[
            "profile",
            "status",
            "revision",
            "private_material_tracked",
            "arrival_count",
            "case_count",
            "relation_count",
            "public_key_fingerprints",
            "canonicalization",
            "facts_time_policy",
            "builder_sha256",
            "files",
            "ingestion",
        ],
        &[],
    );
    assert_eq!(
        text(get(&index, "profile")),
        "bap-detached-artifact-digests"
    );
    assert_eq!(get(&index, "private_material_tracked"), &V::Bool(false));
    for (key, n) in [
        ("revision", 1),
        ("arrival_count", 31),
        ("case_count", 134),
        ("relation_count", 26),
    ] {
        assert_eq!(int(get(&index, key)), n);
    }
    let specification = get(&index, "ingestion");
    shape(
        specification,
        &[
            "case_files",
            "encoder_control_files",
            "relations_file",
            "case_count",
            "valid_count",
            "invalid_count",
            "verified_context_count",
            "encoder_control_count",
            "relation_count",
            "integer_encoding",
            "length_encoding",
            "maximum_preimage_bytes",
            "saved_reference_sha256",
        ],
        &[],
    );
    assert_eq!(
        text(get(specification, "integer_encoding")),
        "signed-int64-big-endian-after-symmetric-magnitude"
    );
    assert_eq!(
        text(get(specification, "length_encoding")),
        "uint64-big-endian"
    );
    for (key, n) in [
        ("case_count", 278),
        ("valid_count", 108),
        ("invalid_count", 170),
        ("verified_context_count", 32),
        ("encoder_control_count", 17),
        ("relation_count", 37),
    ] {
        assert_eq!(int(get(specification, key)), n);
    }
    let case_files: BTreeSet<_> = arr(get(specification, "case_files"))
        .iter()
        .map(text)
        .collect();
    let control_files: BTreeSet<_> = arr(get(specification, "encoder_control_files"))
        .iter()
        .map(text)
        .collect();
    assert_eq!(case_files.len(), 18);
    assert_eq!(control_files.len(), 1);
    assert_eq!(
        text(get(specification, "relations_file")),
        "ingestion-relations.json"
    );
    let (mut arrivals, mut cases, mut controls, mut relations) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut seen = BTreeSet::new();
    let mut old = 0;
    for row in arr(get(&index, "files")) {
        shape(row, &["path", "sha256", "bytes"], &[]);
        let name = text(get(row, "path"));
        assert!(name.ends_with(".json") && !name.contains('/') && !name.contains('\\'));
        assert!(seen.insert(name.to_owned()));
        let raw = std::fs::read(folder.join(name)).unwrap();
        assert_eq!(raw.len() as i64, int(get(row, "bytes")));
        assert_eq!(sha(&raw), text(get(row, "sha256")));
        let value = metadata(&raw);
        if matches!(name, "arrivals-1.json" | "arrivals-2.json") {
            arrivals.extend(arr(&value).clone())
        } else if case_files.contains(name) {
            cases.extend(arr(&value).clone())
        } else if control_files.contains(name) {
            controls.extend(arr(&value).clone())
        } else if name == "ingestion-relations.json" {
            relations = arr(&value).clone()
        } else {
            assert!(matches!(
                name,
                "recovery-cases-1.json"
                    | "recovery-cases-2.json"
                    | "recovery-cases-3.json"
                    | "recovery-cases-4.json"
                    | "recovery-cases-5.json"
                    | "recovery-cases-6.json"
                    | "relations.json"
            ));
            old += 1;
        }
    }
    assert!(case_files
        .iter()
        .chain(control_files.iter())
        .all(|n| seen.contains(*n)));
    assert_eq!(
        (
            seen.len(),
            arrivals.len(),
            cases.len(),
            controls.len(),
            relations.len(),
            old
        ),
        (29, 31, 278, 17, 37, 7)
    );
    (specification.clone(), arrivals, cases, controls, relations)
}
fn chunks(v: &V) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in arr(v) {
        let chunk = text(chunk);
        assert!(chunk.len() <= 4096);
        out.extend(unhex(chunk));
        assert!(out.len() <= EXPANSION_MAX)
    }
    out
}
fn ingestion_target<'a>(v: &'a mut V, path: &[String]) -> &'a mut V {
    if path.is_empty() {
        return v;
    }
    let child = &mut obj_mut(v)
        .iter_mut()
        .find(|(k, _)| k == &path[0])
        .expect("existing recipe target")
        .1;
    ingestion_target(child, &path[1..])
}
fn obj_mut(v: &mut V) -> &mut Vec<(String, V)> {
    if let V::Object(fields) = v {
        fields
    } else {
        panic!("recipe object path")
    }
}
fn restore_ingestion(case: &V) -> (V, Option<Vec<u8>>) {
    let mut input = get(case, "input").clone();
    let mut invalid_text = None;
    let mut paths: Vec<Vec<String>> = Vec::new();
    for recipe in optional(case, "runtime_recipes")
        .map(arr)
        .into_iter()
        .flatten()
    {
        let path: Vec<String> = arr(get(recipe, "path"))
            .iter()
            .map(|v| text(v).to_owned())
            .collect();
        assert!(
            !path.is_empty()
                && path.len() <= 32
                && ["facts", "record", "bounds"].contains(&path[0].as_str())
        );
        assert!(
            paths
                .iter()
                .all(|p| !p.starts_with(&path) && !path.starts_with(p)),
            "recipe overlap"
        );
        paths.push(path.clone());
        let slot = ingestion_target(&mut input, &path);
        assert_eq!(slot, &V::Null, "recipe placeholder");
        match text(get(recipe, "kind")) {
            "integer_decimal" => {
                shape(recipe, &["path", "kind", "value"], &[]);
                *slot = V::Int(decimal(text(get(recipe, "value"))))
            }
            "float_lexeme" => {
                shape(recipe, &["path", "kind", "value"], &[]);
                *slot = V::Float(float(text(get(recipe, "value"))))
            }
            "text_repeat" => {
                shape(recipe, &["path", "kind", "unit", "count"], &[]);
                let unit = text(get(recipe, "unit"));
                let count = usize::try_from(int(get(recipe, "count"))).unwrap();
                let length = unit.len().checked_mul(count).expect("finite repeat");
                assert!(length <= EXPANSION_MAX);
                *slot = string(unit.repeat(count))
            }
            "utf8_text_chunks" => {
                shape(recipe, &["path", "kind", "hex_chunks"], &[]);
                *slot = string(
                    String::from_utf8(chunks(get(recipe, "hex_chunks")))
                        .expect("valid UTF-8 recipe"),
                )
            }
            "invalid_utf8_text" => {
                shape(
                    recipe,
                    &["path", "kind", "hex_chunks", "python_decode"],
                    &[],
                );
                assert_eq!(text(get(recipe, "python_decode")), "utf-8-surrogatepass");
                assert!(invalid_text
                    .replace(chunks(get(recipe, "hex_chunks")))
                    .is_none());
            }
            "raw_bytes" => {
                shape(recipe, &["path", "kind", "base64url"], &[]);
                let actual = un64(get(recipe, "base64url"));
                assert_eq!(actual, vec![255]);
                assert!(
                    INGESTION_COMPILER_CASES.contains(&text(get(case, "id"))),
                    "bytes are never coerced to String"
                );
            }
            _ => panic!("unknown ingestion recipe kind"),
        }
    }
    (input, invalid_text)
}
fn ingestion_record(v: &V) -> IngestionRecord {
    shape(v, &["record_id", "evaluation_time", "retention"], &[]);
    let retention = get(v, "retention");
    let retention = match text(get(retention, "tag")) {
        "bytes_digest" => {
            shape(retention, &["tag", "digest"], &[]);
            Retention::BytesDigest(fixed(get(retention, "digest")))
        }
        "immutable_pointer" => {
            shape(retention, &["tag", "location", "generation"], &[]);
            pointer(
                text(get(retention, "location")),
                text(get(retention, "generation")),
            )
        }
        _ => panic!("unclassified closed retention type obligation"),
    };
    IngestionRecord {
        record_id: text(get(v, "record_id")).into(),
        evaluation_time: int(get(v, "evaluation_time")),
        retention,
    }
}
fn compare_ingestion_material(
    f: &ArtifactFacts,
    r: &IngestionRecord,
    material: &V,
    actual: [u8; 32],
) -> Vec<u8> {
    let (preimage, digest) = oracle(f, r, None);
    assert_eq!(preimage, chunks(get(material, "preimage_hex_chunks")));
    assert_eq!(actual, digest);
    assert_eq!(hex(&actual), text(get(material, "digest_hex")));
    assert_eq!(encoded(&actual), get(material, "digest_base64url").clone());
    assert_eq!(
        actual.to_vec(),
        arr(get(material, "digest_raw"))
            .iter()
            .map(|v| u8::try_from(int(v)).unwrap())
            .collect::<Vec<_>>()
    );
    let parts = fact_parts(f);
    let fields = arr(get(material, "fact_fields"));
    assert_eq!(fields.len(), 17);
    let mut fact_bytes = Vec::new();
    for (n, part) in parts.iter().enumerate() {
        assert_eq!(text(get(&fields[n], "name")), FACT_NAMES[n]);
        assert_eq!(*part, chunks(get(&fields[n], "bytes_hex_chunks")));
        assert_eq!(
            unhex(text(get(&fields[n], "length_prefix_hex"))),
            u64::try_from(part.len()).unwrap().to_be_bytes()
        );
        frame(&mut fact_bytes, part)
    }
    assert_eq!(fact_bytes, chunks(get(material, "facts_bytes_hex_chunks")));
    let record_parts = [
        r.record_id.as_bytes().to_vec(),
        r.evaluation_time.to_be_bytes().to_vec(),
    ];
    let displayed = arr(get(material, "record_fields"));
    assert_eq!(displayed.len(), 2);
    let mut record_bytes = Vec::new();
    for (n, part) in record_parts.iter().enumerate() {
        assert_eq!(
            text(get(&displayed[n], "name")),
            ["record_id", "evaluation_time"][n]
        );
        assert_eq!(*part, chunks(get(&displayed[n], "bytes_hex_chunks")));
        assert_eq!(
            unhex(text(get(&displayed[n], "length_prefix_hex"))),
            u64::try_from(part.len()).unwrap().to_be_bytes()
        );
        frame(&mut record_bytes, part)
    }
    assert_eq!(
        record_bytes,
        chunks(get(material, "record_bytes_hex_chunks"))
    );
    let retention = get(material, "retention");
    let (tag, values): (u8, Vec<&[u8]>) = match &r.retention {
        Retention::BytesDigest(d) => (0, vec![d]),
        Retention::ImmutablePointer(p) => (1, vec![p.location.as_bytes(), p.generation.as_bytes()]),
    };
    assert_eq!(unhex(text(get(retention, "tag_hex"))), vec![tag]);
    let displayed = arr(get(retention, "fields"));
    assert_eq!(displayed.len(), values.len());
    for (n, value) in values.iter().enumerate() {
        assert_eq!(
            chunks(get(&displayed[n], "bytes_hex_chunks")).as_slice(),
            *value
        );
        assert_eq!(
            unhex(text(get(&displayed[n], "length_prefix_hex"))),
            u64::try_from(value.len()).unwrap().to_be_bytes()
        );
    }
    preimage
}
#[test]
fn official_runtime_constructor_kats_omissions_and_relations_with_compiler_obligations_separate() {
    let (index, arrivals, cases, controls, relations) = ingestion_corpus();
    let mut genuine = BTreeMap::new();
    let mut raw_arrivals = BTreeMap::new();
    for row in arrivals {
        let id = text(get(&row, "id")).to_owned();
        assert!(genuine.insert(id.clone(), arrival(&row)).is_none());
        raw_arrivals.insert(id, row);
    }
    assert!(Bounds::new(None).is_ok());
    assert_eq!(
        String::from_utf8("real UTF-8 control 🦀".as_bytes().to_vec()).unwrap(),
        "real UTF-8 control 🦀"
    );
    assert!(bap::json_decode(br#"{"x":1}"#, &Bounds::maximum()).is_ok());
    let mut bound_cache: Vec<(V, bap::Result<Bounds>)> = Vec::new();
    let mut utf8_cache: BTreeMap<Vec<u8>, bool> = BTreeMap::new();
    let mut api = 0;
    let mut valid = 0;
    let mut invalid = 0;
    let mut ctor_string = 0;
    let mut ctor_bounds = 0;
    let mut compiler_pending = BTreeSet::new();
    let mut raw_count = 0;
    let mut extra_contexts = 0;
    let mut maximum_inline = 0;
    let mut maximum_pointer = 0;
    let mut results = BTreeMap::new();
    let mut values = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for case in &cases {
        let id = text(get(case, "id"));
        assert!(ids.insert(id.to_owned()));
        let expected = get(case, "expected");
        if let Some(surface) = optional(case, "surface") {
            assert_eq!(text(surface), "json_boundary_before_ingestion");
            assert_eq!(
                bap::json_decode(&un64(get(case, "raw_json_base64url")), &Bounds::maximum()),
                Err(Invalid)
            );
            raw_count += 1;
            continue;
        }
        shape(
            case,
            &["id", "facts_provenance", "input", "expected"],
            &["retained_bytes_recipe", "runtime_recipes"],
        );
        let (input, bad_text) = restore_ingestion(case);
        shape(&input, &["facts", "record", "bounds"], &[]);
        if INGESTION_STRING_CONSTRUCTOR_CASES.contains(&id) {
            let bytes = bad_text.expect("actual malformed UTF-8 bytes");
            let refused = *utf8_cache
                .entry(bytes.clone())
                .or_insert_with(|| String::from_utf8(bytes).is_err());
            assert!(refused);
            assert_eq!(text(get(expected, "verdict")), "invalid");
            ctor_string += 1;
            continue;
        }
        assert!(bad_text.is_none());
        if INGESTION_COMPILER_CASES.contains(&id) {
            assert_eq!(text(get(expected, "verdict")), "invalid");
            compiler_pending.insert(id.to_owned());
            continue;
        } // Not an API denial or an executed compiler pass.
        let configuration = get(&input, "bounds");
        let bound = if let Some((_, b)) = bound_cache.iter().find(|(v, _)| v == configuration) {
            *b
        } else {
            let b = Bounds::new(Some(configuration));
            bound_cache.push((configuration.clone(), b));
            b
        };
        if INGESTION_BOUNDS_CONSTRUCTOR_CASES.contains(&id) {
            assert_eq!(bound, Err(Invalid));
            assert_eq!(text(get(expected, "verdict")), "invalid");
            ctor_bounds += 1;
            continue;
        }
        let bound = bound.expect("unclassified Bounds constructor failure");
        let provenance = get(case, "facts_provenance");
        let f = if text(get(provenance, "kind")) == "verified_arrival" {
            let arrival_id = text(get(provenance, "arrival_id"));
            let f = if let Some(overrides) = optional(provenance, "expected_overrides") {
                let mut row = raw_arrivals.get(arrival_id).unwrap().clone();
                for (k, v) in obj(overrides) {
                    set(
                        ingestion_target(&mut row, &["expected".into()]),
                        k,
                        v.clone(),
                    )
                }
                extra_contexts += 1;
                arrival(&row)
            } else {
                genuine.get(arrival_id).unwrap().clone()
            };
            for field in FACTS {
                assert_eq!(
                    get(&facts_value(&f), field),
                    get(get(&input, "facts"), field),
                    "derived facts {id}/{field}"
                );
            }
            f
        } else {
            assert_eq!(text(get(provenance, "kind")), "constructed_value_contract");
            facts(get(&input, "facts"))
        };
        let r = ingestion_record(get(&input, "record"));
        if let Some(recipe) = optional(case, "retained_bytes_recipe") {
            let (bytes, plain) = if let Some(arrival_id) = optional(recipe, "arrival_artifact_id") {
                (
                    un64(get(
                        raw_arrivals.get(text(arrival_id)).unwrap(),
                        "artifact_base64url",
                    )),
                    true,
                )
            } else {
                (un64(get(recipe, "base64url")), false)
            };
            let digest = if plain {
                <[u8; 32]>::from(Sha256::digest(&bytes))
            } else {
                artifact_digest(&bytes, &Bounds::maximum()).unwrap()
            };
            assert_eq!(r.retention, Retention::BytesDigest(digest));
        }
        let got = ingestion_reference_digest(&f, &r, &bound);
        api += 1;
        if text(get(expected, "verdict")) == "invalid" {
            assert_eq!(got, Err(Invalid), "{id} actual API refusal");
            invalid += 1;
        } else {
            assert_eq!(text(get(expected, "verdict")), "valid");
            let got = got.expect("valid actual API result");
            let preimage = compare_ingestion_material(&f, &r, get(expected, "material"), got);
            match &r.retention {
                Retention::BytesDigest(_) => maximum_inline = maximum_inline.max(preimage.len()),
                Retention::ImmutablePointer(_) => {
                    maximum_pointer = maximum_pointer.max(preimage.len())
                }
            }
            results.insert(id.to_owned(), got);
            values.insert(id.to_owned(), (f, r));
            valid += 1;
        }
    }
    assert_eq!(
        (
            api,
            valid,
            invalid,
            ctor_string,
            ctor_bounds,
            compiler_pending.len(),
            raw_count,
            extra_contexts
        ),
        (159, 108, 51, 7, 14, 96, 2, 1)
    );
    assert_eq!((maximum_inline, maximum_pointer), (3298, 11978));
    assert_eq!(
        int(get(get(&index, "maximum_preimage_bytes"), "inline")),
        maximum_inline as i64
    );
    assert_eq!(
        int(get(get(&index, "maximum_preimage_bytes"), "pointer")),
        maximum_pointer as i64
    );
    let (base_f, _) = values.get("constructed-encoder-base").unwrap();
    let base_parts = fact_parts(base_f);
    let mut contrasts = 0;
    for (id, (f, _)) in &values {
        if id.starts_with("constructed-field-") {
            let differences: Vec<_> = base_parts
                .iter()
                .zip(fact_parts(f))
                .enumerate()
                .filter_map(|(n, (a, b))| if *a != b { Some(n) } else { None })
                .collect();
            assert_eq!(differences.len(), 1);
            assert_eq!(
                FACT_NAMES[differences[0]],
                id.strip_prefix("constructed-field-").unwrap()
            );
            contrasts += 1;
        }
    }
    assert_eq!(contrasts, 16);
    let mut omitted = BTreeSet::new();
    for control in controls {
        assert_eq!(text(get(&control, "transformation")), "omit_framed_fact");
        let field = text(get(&control, "field"));
        let n = FACT_NAMES.iter().position(|name| *name == field).unwrap();
        assert!(omitted.insert(n));
        let id = text(get(&control, "case_id"));
        let (f, r) = values.get(id).unwrap();
        let (preimage, digest) = oracle(f, r, Some(n));
        assert_eq!(
            preimage,
            chunks(get(&control, "mutated_preimage_hex_chunks"))
        );
        assert_eq!(hex(&digest), text(get(&control, "mutated_digest_hex")));
        let mut facts_bytes = Vec::new();
        for (i, part) in fact_parts(f).iter().enumerate() {
            if i != n {
                frame(&mut facts_bytes, part)
            }
        }
        assert_eq!(
            facts_bytes,
            chunks(get(&control, "mutated_facts_bytes_hex_chunks"))
        );
        assert_ne!(&digest, results.get(id).unwrap());
    }
    assert_eq!(omitted.len(), 17);
    for relation in relations {
        shape(&relation, &["left", "right", "relation"], &[]);
        let a = results
            .get(text(get(&relation, "left")))
            .expect("executed left API result");
        let b = results
            .get(text(get(&relation, "right")))
            .expect("executed right API result");
        match text(get(&relation, "relation")) {
            "equal" => assert_eq!(a, b),
            "different" => assert_ne!(a, b),
            _ => panic!("unknown relation"),
        }
    }
    println!("BAP_INGESTION_RUNTIME {{\"arrivals_verified\":31,\"additional_contexts_verified\":1,\"api_calls\":159,\"api_valid\":108,\"api_invalid\":51,\"constructor_obligations\":21,\"compiler_obligations_pending_separate_gate\":96,\"raw_decoder_cases\":2,\"omission_controls\":17,\"constructed_contrasts\":16,\"relations\":37,\"maximum_inline\":3298,\"maximum_pointer\":11978}}");
}
