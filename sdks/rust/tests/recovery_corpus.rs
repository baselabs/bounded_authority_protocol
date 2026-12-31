//! Runtime API, constructor, and compiler evidence stay distinct.
use bap::detached_artifact::{
    artifact_digest, check_detached_artifact_envelope, recovery_fingerprint,
    recovery_fingerprint_for_facts, ArtifactFacts, ExpectedArtifact, RecoveryContext,
    RecoveryMembers,
};
use bap::facts::NotEvaluated;
use bap::types::{Credentials, TrustedIssuer};
use bap::{Bounds, Invalid, JsonValue as V};
use bounded_authority_protocol as bap;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
const INDEX_SHA: &str = "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3";
const EXPANSION_MAX: usize = 65_536;
const MEMBERS: &[&str] = &[
    "authority_scope",
    "caller_identity",
    "invocation_id",
    "grant_hash",
    "artifact_digest",
    "artifact_format",
    "operation",
    "cast_arguments",
];
const CONTEXT: &[&str] = &["authority_scope", "caller_identity", "cast_arguments"];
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
const TYPE_OBLIGATIONS: &[(&str, &str)] = &[
    ("authority_scope-type", "members"),
    ("authority_scope-type", "facts"),
    ("caller_identity-type", "members"),
    ("caller_identity-type", "facts"),
    ("grant_hash-width-0", "members"),
    ("grant_hash-width-31", "members"),
    ("grant_hash-width-33", "members"),
    ("artifact_digest-width-0", "members"),
    ("artifact_digest-width-31", "members"),
    ("artifact_digest-width-33", "members"),
    ("extra-member", "members"),
    ("missing-member-artifact_digest", "members"),
    ("missing-member-artifact_format", "members"),
    ("missing-member-authority_scope", "members"),
    ("missing-member-caller_identity", "members"),
    ("missing-member-cast_arguments", "members"),
    ("missing-member-grant_hash", "members"),
    ("missing-member-invocation_id", "members"),
    ("missing-member-operation", "members"),
    ("facts-version-71", "facts"),
    ("facts-authorization-72", "facts"),
    ("facts-proof_issued_at-76", "facts"),
    ("facts-extra-79", "facts"),
    ("facts-issuer_key_fingerprint-width-31", "facts"),
    ("facts-issuer_key_fingerprint-width-33", "facts"),
    ("facts-holder_thumbprint-width-31", "facts"),
    ("facts-holder_thumbprint-width-33", "facts"),
    ("facts-grant_hash-width-31", "facts"),
    ("facts-grant_hash-width-33", "facts"),
    ("facts-request_hash-width-31", "facts"),
    ("facts-request_hash-width-33", "facts"),
    ("facts-artifact_digest-width-31", "facts"),
    ("facts-artifact_digest-width-33", "facts"),
    ("missing-facts-proof-id", "facts"),
    ("extra-context", "facts"),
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
fn remove(v: &mut V, k: &str) {
    let V::Object(m) = v else {
        panic!("object target")
    };
    let n = m.len();
    m.retain(|(x, _)| x != k);
    assert_eq!(m.len() + 1, n, "existing removal target")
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
fn root() -> PathBuf {
    std::env::var_os("BAP_RECOVERY_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("conformance/priv/conformance/application-profiles/detached-artifact-digests")
        })
}
fn metadata(raw: &[u8]) -> V {
    bap::json_decode(raw, &Bounds::maximum()).expect("bounded metadata FAILURE, not API refusal")
}
#[derive(Default)]
struct Corpus {
    index: Option<V>,
    arrivals: Vec<V>,
    cases: Vec<V>,
    relations: Vec<V>,
}
fn load() -> Corpus {
    let folder = root();
    let raw = std::fs::read(folder.join("index.json")).expect("actual generated corpus required");
    assert_eq!(sha(&raw), INDEX_SHA);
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
    assert_eq!(int(get(&index, "revision")), 1);
    assert_eq!(get(&index, "private_material_tracked"), &V::Bool(false));
    let mut c = Corpus::default();
    let mut seen = BTreeSet::new();
    for e in arr(get(&index, "files")) {
        shape(e, &["path", "sha256", "bytes"], &[]);
        let name = text(get(e, "path"));
        assert!(
            name.ends_with(".json") && !name.contains('/') && !name.contains('\\'),
            "safe indexed path"
        );
        assert!(seen.insert(name.to_owned()), "duplicate indexed file");
        let raw = std::fs::read(folder.join(name)).unwrap();
        assert_eq!(raw.len() as i64, int(get(e, "bytes")));
        assert_eq!(sha(&raw), text(get(e, "sha256")));
        let value = metadata(&raw);
        if name.starts_with("arrivals-") {
            c.arrivals.extend(arr(&value).clone())
        } else if name.starts_with("recovery-cases-") {
            c.cases.extend(arr(&value).clone())
        } else if name == "relations.json" {
            c.relations = arr(&value).clone()
        } else {
            let ingestion = get(&index, "ingestion");
            let listed = arr(get(ingestion, "case_files"))
                .iter()
                .chain(arr(get(ingestion, "encoder_control_files")).iter())
                .any(|v| text(v) == name)
                || text(get(ingestion, "relations_file")) == name;
            assert!(listed, "unrecognized indexed family");
        }
    }
    assert_eq!(
        (
            seen.len(),
            c.arrivals.len(),
            c.cases.len(),
            c.relations.len()
        ),
        (29, 31, 134, 26)
    );
    for (k, n) in [
        ("arrival_count", 31),
        ("case_count", 134),
        ("relation_count", 26),
    ] {
        assert_eq!(int(get(&index, k)), n)
    }
    c.index = Some(index);
    c
}
fn typed(v: &V) -> V {
    let pair = |t: &str, v| V::Array(vec![string(t), v]);
    match v {
        V::Null => V::Array(vec![string("null")]),
        V::Bool(b) => pair("boolean", V::Bool(*b)),
        V::Int(n) => pair("integer", V::Int(*n)),
        V::Float(n) => pair("float", V::Float(*n)),
        V::String(s) => pair("string", string(s.clone())),
        V::Array(v) => pair("array", V::Array(v.iter().map(typed).collect())),
        V::Object(v) => pair(
            "object",
            V::Object(v.iter().map(|(k, v)| (k.clone(), typed(v))).collect()),
        ),
    }
}
fn oracle(m: &RecoveryMembers) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    let p = bap::jcs_encode(
        &V::Array(vec![string(m.operation.clone()), typed(&m.cast_arguments)]),
        &Bounds::maximum(),
    )
    .unwrap();
    let mut frame = b"BAP-ARTIFACT-PROOF\0RECOVERY\0".to_vec();
    for part in [
        m.authority_scope.as_bytes(),
        m.caller_identity.as_bytes(),
        m.invocation_id.as_bytes(),
        &m.grant_hash,
        &m.artifact_digest,
        m.artifact_format.as_bytes(),
        &p,
    ] {
        frame.extend_from_slice(&u64::try_from(part.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(part)
    }
    let hash = Sha256::digest(&frame).into();
    (p, frame, hash)
}
fn members(v: &V) -> RecoveryMembers {
    shape(v, MEMBERS, &[]);
    RecoveryMembers {
        authority_scope: text(get(v, "authority_scope")).into(),
        caller_identity: text(get(v, "caller_identity")).into(),
        invocation_id: text(get(v, "invocation_id")).into(),
        grant_hash: fixed(get(v, "grant_hash")),
        artifact_digest: fixed(get(v, "artifact_digest")),
        artifact_format: text(get(v, "artifact_format")).into(),
        operation: text(get(v, "operation")).into(),
        cast_arguments: get(v, "cast_arguments").clone(),
    }
}
fn context(v: &V) -> RecoveryContext {
    shape(v, CONTEXT, &[]);
    RecoveryContext {
        authority_scope: text(get(v, "authority_scope")).into(),
        caller_identity: text(get(v, "caller_identity")).into(),
        cast_arguments: get(v, "cast_arguments").clone(),
    }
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
// Each unchanged signed corpus arrival is verified once per test process.
fn data() -> &'static (Corpus, BTreeMap<String, ArtifactFacts>) {
    static DATA: std::sync::OnceLock<(Corpus, BTreeMap<String, ArtifactFacts>)> =
        std::sync::OnceLock::new();
    DATA.get_or_init(|| {
        let corpus = load();
        let mut verified = BTreeMap::new();
        let mut keys = BTreeSet::new();
        for v in &corpus.arrivals {
            let f = arrival(v);
            keys.insert(text(&encoded(&f.issuer_key_fingerprint)).to_owned());
            keys.insert(text(&encoded(&f.holder_thumbprint)).to_owned());
            assert!(
                verified.insert(text(get(v, "id")).to_owned(), f).is_none(),
                "duplicate arrival"
            )
        }
        let expected: BTreeSet<_> = arr(get(
            corpus.index.as_ref().unwrap(),
            "public_key_fingerprints",
        ))
        .iter()
        .map(|v| text(v).to_owned())
        .collect();
        assert_eq!(keys, expected);
        (corpus, verified)
    })
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Key(String),
    Index(usize),
}
fn path(v: &V) -> Vec<Step> {
    let p: Vec<_> = arr(v)
        .iter()
        .map(|s| match s {
            V::String(k) => Step::Key(k.clone()),
            V::Int(n) if *n >= 0 => Step::Index(usize::try_from(*n).unwrap()),
            _ => panic!("finite recipe path component"),
        })
        .collect();
    assert!(!p.is_empty() && p.len() <= 32, "finite path");
    assert!(
        matches!(&p[0],Step::Key(k)if ["members","context","facts_overrides","bounds"].contains(&k.as_str())),
        "recipe root allowlist"
    );
    p
}
fn target<'a>(v: &'a mut V, p: &[Step]) -> &'a mut V {
    if p.is_empty() {
        return v;
    }
    match (&p[0], v) {
        (Step::Key(k), V::Object(m)) => target(
            &mut m
                .iter_mut()
                .find(|(n, _)| n == k)
                .expect("existing recipe target")
                .1,
            &p[1..],
        ),
        (Step::Index(n), V::Array(a)) => {
            target(a.get_mut(*n).expect("existing recipe index"), &p[1..])
        }
        _ => panic!("recipe target container"),
    }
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
fn code_points(v: &V) -> Vec<u8> {
    let mut bytes = Vec::new();
    for v in arr(v) {
        let n = u32::try_from(int(v)).unwrap();
        assert!(n <= 0x10ffff, "code point range");
        if (0xd800..=0xdfff).contains(&n) {
            bytes.extend_from_slice(&[
                (0xe0 | (n >> 12)) as u8,
                (0x80 | ((n >> 6) & 63)) as u8,
                (0x80 | (n & 63)) as u8,
            ])
        } else {
            let mut buf = [0; 4];
            bytes.extend_from_slice(char::from_u32(n).unwrap().encode_utf8(&mut buf).as_bytes())
        }
        assert!(bytes.len() <= EXPANSION_MAX, "finite restoration")
    }
    bytes
}
#[derive(Default)]
struct Construction {
    utf8: BTreeMap<Vec<u8>, Option<String>>,
    bad_inputs: BTreeSet<Vec<u8>>,
    recipes: usize,
    nonfinite_cases: usize,
}
fn restore(case: &mut V, proofs: &mut Construction) -> BTreeMap<Vec<Step>, Vec<u8>> {
    let mut bad = BTreeMap::new();
    let mut paths = Vec::new();
    let recipes = optional(case, "programmatic_mutations")
        .map(arr)
        .cloned()
        .unwrap_or_default();
    for recipe in recipes {
        shape(&recipe, &["path", "kind", "value"], &[]);
        let p = path(get(&recipe, "path"));
        assert!(
            paths
                .iter()
                .all(|other: &Vec<Step>| !p.starts_with(other) && !other.starts_with(&p)),
            "duplicate or overlapping paths"
        );
        paths.push(p.clone());
        let kind = text(get(&recipe, "kind"));
        let value = get(&recipe, "value");
        let slot = target(case, &p);
        if ["integer_decimal", "float_lexeme"].contains(&kind) {
            assert_eq!(slot, &V::Null, "numeric placeholder")
        } else {
            assert_eq!(slot, &string("programmatic-value"), "string placeholder")
        }
        *slot = match kind {
            "integer_decimal" => V::Int(decimal(text(value))),
            "float_lexeme" => V::Float(float(text(value))),
            "string_code_points" | "utf8_hex_chunks" => {
                let raw = if kind == "string_code_points" {
                    code_points(value)
                } else {
                    let chunks = arr(value);
                    assert!(!chunks.is_empty(), "hex chunks required");
                    let mut out = Vec::new();
                    for (n, chunk) in chunks.iter().enumerate() {
                        let chunk = text(chunk);
                        assert!(
                            !chunk.is_empty()
                                && chunk.len() <= 4096
                                && (n + 1 == chunks.len() || chunk.len() == 4096),
                            "canonical bounded chunks"
                        );
                        out.extend(unhex(chunk));
                        assert!(out.len() <= EXPANSION_MAX, "finite chunk expansion")
                    }
                    out
                };
                let result=proofs.utf8.entry(raw.clone()).or_insert_with(||match String::from_utf8(raw.clone()){Ok(value)=>Some(value),Err(error)=>{println!("BAP_RECOVERY_CONSTRUCTOR invalid_utf8={} valid_up_to={} error_len={:?}",hex(&raw),error.utf8_error().valid_up_to(),error.utf8_error().error_len());assert_eq!(error.as_bytes(),raw.as_slice());None}});
                match result {
                    Some(s) => string(s.clone()),
                    None => {
                        assert_eq!(kind, "string_code_points", "chunks require UTF-8");
                        proofs.bad_inputs.insert(raw.clone());
                        bad.insert(p, raw);
                        string("constructor-refused")
                    }
                }
            }
            _ => panic!("unknown programmatic mutation kind"),
        };
        proofs.recipes += 1;
    }
    if let Some(runtime) = optional(case, "runtime_argument").cloned() {
        shape(&runtime, &["float_lexeme"], &[]);
        let lexeme = text(get(&runtime, "float_lexeme"));
        assert!(
            ["nan", "inf", "-inf"].contains(&lexeme),
            "finite runtime argument algebra"
        );
        for root in ["members", "context"] {
            let p = vec![Step::Key(root.into()), Step::Key("cast_arguments".into())];
            assert!(
                paths
                    .iter()
                    .all(|other| !p.starts_with(other) && !other.starts_with(&p)),
                "runtime/recipe overlap"
            );
            *target(case, &p) = V::Float(float(lexeme))
        }
        proofs.nonfinite_cases += 1
    }
    bad
}
fn case_shape(v: &V) {
    if text(get(v, "surface")) == "json_boundary_before_recovery" {
        shape(v, &["id", "surface", "raw_json_base64url", "expected"], &[]);
        shape(get(v, "expected"), &["verdict", "evidence"], &[]);
        assert_eq!(text(get(get(v, "expected"), "verdict")), "invalid")
    } else {
        assert_eq!(text(get(v, "surface")), "both");
        shape(
            v,
            &[
                "id",
                "arrival_id",
                "surface",
                "members",
                "context",
                "bounds",
                "expected",
            ],
            &[
                "facts_overrides",
                "remove_member",
                "remove_fact",
                "runtime_argument",
                "programmatic_mutations",
            ],
        );
        let e = get(v, "expected");
        let fields = [
            "request_jcs_hex",
            "preimage_hex",
            "fingerprint_hex",
            "fingerprint_base64url",
            "fingerprint_raw",
        ];
        if matches!(get(e, "members"), V::String(_)) {
            shape(
                e,
                &[
                    "members",
                    "facts",
                    "request_jcs_hex",
                    "preimage_hex",
                    "fingerprint_hex",
                    "fingerprint_base64url",
                    "fingerprint_raw",
                ],
                &[],
            );
            assert_eq!(text(get(e, "members")), "valid");
            assert_eq!(text(get(e, "facts")), "valid")
        } else {
            shape(e, &["members", "facts"], &[]);
            for side in ["members", "facts"] {
                let value = get(e, side);
                if text(get(value, "verdict")) == "valid" {
                    shape(value, &["verdict", "material"], &[]);
                    shape(get(value, "material"), &fields, &[])
                } else {
                    shape(value, &["verdict", "evidence"], &[]);
                    assert_eq!(text(get(value, "verdict")), "invalid")
                }
            }
        }
    }
}
fn verdict<'a>(case: &'a V, surface: &str) -> &'a str {
    let v = get(get(case, "expected"), surface);
    let result = if let V::String(s) = v {
        s.as_str()
    } else {
        shape(v, &["verdict"], &["material", "evidence"]);
        text(get(v, "verdict"))
    };
    assert!(
        ["valid", "invalid"].contains(&result),
        "no pending/unknown verdict"
    );
    result
}
fn material<'a>(case: &'a V, surface: &str) -> &'a V {
    let e = get(case, "expected");
    if matches!(get(e, surface), V::String(_)) {
        e
    } else {
        get(get(e, surface), "material")
    }
}
fn compare(
    case: &V,
    surface: &str,
    result: bap::Result<[u8; 32]>,
    values: &RecoveryMembers,
) -> Option<[u8; 32]> {
    let id = text(get(case, "id"));
    if verdict(case, surface) == "invalid" {
        assert_eq!(result, Err(Invalid), "{id} {surface} API refusal");
        None
    } else {
        let actual = result.unwrap_or_else(|_| panic!("{id} {surface} valid API result"));
        let expected = material(case, surface);
        let (p, frame, hash) = oracle(values);
        assert_eq!(
            p,
            unhex(text(get(expected, "request_jcs_hex"))),
            "{id} oracle P"
        );
        assert_eq!(
            frame,
            unhex(text(get(expected, "preimage_hex"))),
            "{id} oracle frame"
        );
        assert_eq!(actual, hash, "{id} {surface} actual API bytes");
        assert_eq!(hex(&actual), text(get(expected, "fingerprint_hex")));
        assert_eq!(
            encoded(&actual),
            get(expected, "fingerprint_base64url").clone()
        );
        let raw: Vec<u8> = arr(get(expected, "fingerprint_raw"))
            .iter()
            .map(|n| u8::try_from(int(n)).unwrap())
            .collect();
        assert_eq!(actual.to_vec(), raw);
        Some(actual)
    }
}
fn members_for_facts(f: &ArtifactFacts, c: &RecoveryContext) -> RecoveryMembers {
    RecoveryMembers {
        authority_scope: c.authority_scope.clone(),
        caller_identity: c.caller_identity.clone(),
        invocation_id: f.invocation_id.clone(),
        grant_hash: f.grant_hash,
        artifact_digest: f.artifact_digest,
        artifact_format: f.artifact_format.clone(),
        operation: f.operation.clone(),
        cast_arguments: c.cast_arguments.clone(),
    }
}
#[test]
fn recovery_corpus_runtime_calls_constructor_boundaries_and_relations() {
    let (corpus, verified) = data();
    assert!(
        Bounds::new(None).is_ok(),
        "real Bounds constructor positive"
    );
    assert_eq!(
        String::from_utf8("control 🦀".as_bytes().to_vec()).unwrap(),
        "control 🦀"
    );
    assert!(
        bap::json_decode(br#"{"x":1}"#, &Bounds::maximum()).is_ok(),
        "real raw decoder positive"
    );
    let mut proofs = Construction::default();
    let mut results = BTreeMap::new();
    let mut compiler = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let (mut calls, mut valid, mut invalid, mut constructors, mut bounds_witnesses, mut decoders) =
        (0, 0, 0, 0, 0, 0);
    for original in &corpus.cases {
        case_shape(original);
        let id = text(get(original, "id")).to_owned();
        assert!(ids.insert(id.clone()), "duplicate case");
        if text(get(original, "surface")) == "json_boundary_before_recovery" {
            assert_eq!(
                bap::json_decode(
                    &un64(get(original, "raw_json_base64url")),
                    &Bounds::maximum()
                ),
                Err(Invalid),
                "{id} raw decoder refusal"
            );
            decoders += 1;
            continue;
        }
        let mut case = original.clone();
        let bad = restore(&mut case, &mut proofs);
        let bounds = match Bounds::new(Some(get(&case, "bounds"))) {
            Ok(b) => b,
            Err(Invalid) => {
                for surface in ["members", "facts"] {
                    assert_eq!(
                        verdict(&case, surface),
                        "invalid",
                        "{id} constructor expectation"
                    );
                    constructors += 1
                }
                bounds_witnesses += 1;
                println!("BAP_RECOVERY_CONSTRUCTOR bounds_case={id} result=Invalid");
                continue;
            }
        };
        let genuine = verified
            .get(text(get(&case, "arrival_id")))
            .expect("actual verified arrival");
        let mut fact_value = facts_value(genuine);
        if let Some(overrides) = optional(&case, "facts_overrides") {
            for (k, v) in obj(overrides) {
                set(&mut fact_value, k, v.clone())
            }
        }
        if let Some(field) = optional(&case, "remove_fact") {
            remove(&mut fact_value, text(field))
        }
        for surface in ["members", "facts"] {
            if TYPE_OBLIGATIONS.contains(&(id.as_str(), surface)) {
                assert_eq!(verdict(&case, surface), "invalid");
                assert!(compiler.insert((id.clone(), surface.to_owned())));
                continue;
            }
            let root = if surface == "members" {
                "members"
            } else {
                "context"
            };
            if bad.keys().any(|p| matches!(&p[0],Step::Key(k)if k==root)) {
                assert_eq!(verdict(&case, surface), "invalid");
                constructors += 1;
                continue;
            }
            let (value, result) = if surface == "members" {
                let m = members(get(&case, "members"));
                let result = recovery_fingerprint(&m, &bounds);
                (m, result)
            } else {
                let f = facts(&fact_value);
                let c = context(get(&case, "context"));
                let result = recovery_fingerprint_for_facts(&f, &c, &bounds);
                (members_for_facts(&f, &c), result)
            };
            calls += 1;
            if result.is_ok() {
                valid += 1
            } else {
                invalid += 1
            }
            if let Some(hash) = compare(&case, surface, result, &value) {
                results.insert((id.clone(), surface.to_owned()), hash);
            }
        }
    }
    let expected_compiler: BTreeSet<_> = TYPE_OBLIGATIONS
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    assert_eq!(
        compiler, expected_compiler,
        "compiler subjects retained, never API denials"
    );
    assert_eq!(
        (
            calls,
            valid,
            invalid,
            constructors,
            bounds_witnesses,
            decoders
        ),
        (215, 146, 69, 14, 5, 2)
    );
    assert_eq!(proofs.recipes, 14);
    assert_eq!(proofs.nonfinite_cases, 3);
    assert_eq!(proofs.bad_inputs.len(), 1);
    let mut relations = 0;
    for relation in &corpus.relations {
        shape(relation, &["left", "right", "relation"], &[]);
        for surface in ["members", "facts"] {
            let left = results
                .get(&(text(get(relation, "left")).to_owned(), surface.to_owned()))
                .expect("actual left API result");
            let right = results
                .get(&(text(get(relation, "right")).to_owned(), surface.to_owned()))
                .expect("actual right API result");
            let kind = text(get(relation, "relation"));
            assert!(["equal", "different"].contains(&kind));
            assert_eq!(left == right, kind == "equal", "actual {surface} relation");
            relations += 1
        }
    }
    assert_eq!(relations, 52);
    println!("BAP_RECOVERY_RUNTIME {{\"arrivals_verified\":31,\"api_calls\":215,\"api_valid\":146,\"api_invalid\":69,\"constructor_obligations\":14,\"bounds_constructor_refusals\":5,\"invalid_utf8_distinct_inputs\":1,\"compiler_obligations_pending_separate_gate\":35,\"raw_decoder_cases\":2,\"relation_comparisons\":52,\"programmatic_mutations\":14}}");
}
fn recipes_mut(v: &mut V) -> &mut Vec<V> {
    let V::Object(m) = v else { panic!("object") };
    let V::Array(a) = &mut m
        .iter_mut()
        .find(|(k, _)| k == "programmatic_mutations")
        .unwrap()
        .1
    else {
        panic!("recipes")
    };
    a
}
#[test]
fn recovery_metadata_recipes_refuse_unknown_fields_kinds_paths_and_overlap() {
    let (corpus, _) = data();
    let numeric = corpus
        .cases
        .iter()
        .find(|c| text(get(c, "id")) == "integer-magnitude-9007199254740992")
        .unwrap();
    let string_case = corpus
        .cases
        .iter()
        .find(|c| text(get(c, "id")) == "authority_scope-surrogate")
        .unwrap();
    let mut control = numeric.clone();
    assert!(restore(&mut control, &mut Construction::default()).is_empty());
    assert!(matches!(
        get(get(&control, "members"), "cast_arguments"),
        V::Int(9_007_199_254_740_992)
    ));
    for mode in 0..7 {
        let mut bad = if mode == 0 || mode == 2 {
            string_case.clone()
        } else {
            numeric.clone()
        };
        match mode {
            0 => set(&mut recipes_mut(&mut bad)[0], "kind", string("execute")),
            1 => {
                set(
                    &mut bad,
                    "outside",
                    V::Object(vec![("cast_arguments".into(), V::Null)]),
                );
                set(
                    &mut recipes_mut(&mut bad)[0],
                    "path",
                    V::Array(vec![string("outside"), string("cast_arguments")]),
                )
            }
            2 => {
                let value = V::Array(
                    "programmatic-value"
                        .chars()
                        .map(|c| V::Int(c as i64))
                        .collect(),
                );
                let first = &mut recipes_mut(&mut bad)[0];
                set(first, "value", value);
                let duplicate = first.clone();
                recipes_mut(&mut bad).push(duplicate)
            }
            3 => {
                let p = [
                    Step::Key("members".into()),
                    Step::Key("cast_arguments".into()),
                ];
                *target(&mut bad, &p) = V::Int(1)
            }
            4 => set(&mut recipes_mut(&mut bad)[0], "value", string("0x10")),
            5 => set(&mut recipes_mut(&mut bad)[0], "extra", V::Bool(true)),
            _ => set(
                &mut recipes_mut(&mut bad)[0],
                "path",
                V::Array(vec![string("members"), string("absent")]),
            ),
        };
        assert!(
            std::panic::catch_unwind(move || restore(&mut bad, &mut Construction::default()))
                .is_err(),
            "malformed metadata {mode} must fail at loader boundary"
        )
    }
}
#[test]
fn recovery_facts_value_validation_and_excluded_values_use_real_arrival_control() {
    let (corpus, verified) = data();
    let actual = verified.get("base").expect("real verified base");
    let source = corpus
        .cases
        .iter()
        .find(|c| text(get(c, "id")) == "base")
        .unwrap();
    let c = context(get(source, "context"));
    let bounds = Bounds::maximum();
    let wanted = recovery_fingerprint_for_facts(actual, &c, &bounds).unwrap();
    let mut supplemental_calls = 1;
    for field in ["issuer", "grant_id", "matched_audience", "proof_id"] {
        for value in ["".to_string(), "bad:uri space".into(), "x".repeat(513)] {
            let mut bad = facts_value(actual);
            set(&mut bad, field, string(value));
            supplemental_calls += 1;
            assert_eq!(
                recovery_fingerprint_for_facts(&facts(&bad), &c, &bounds),
                Err(Invalid),
                "facts identifier {field}"
            )
        }
    }
    for field in [
        "matched_audience",
        "proof_id",
        "issuer_key_fingerprint",
        "holder_thumbprint",
        "proof_issued_at",
    ] {
        let mut changed = (*actual).clone();
        match field {
            "matched_audience" => changed.matched_audience = "urn:receiver:other".into(),
            "proof_id" => changed.proof_id = "another-proof".into(),
            "issuer_key_fingerprint" => changed.issuer_key_fingerprint = actual.holder_thumbprint,
            "holder_thumbprint" => changed.holder_thumbprint = actual.issuer_key_fingerprint,
            _ => changed.proof_issued_at += 1,
        }
        supplemental_calls += 1;
        assert_eq!(
            recovery_fingerprint_for_facts(&changed, &c, &bounds),
            Ok(wanted),
            "excluded fact value {field}"
        )
    }
    assert_eq!(supplemental_calls, 18);
    println!("BAP_RECOVERY_SUPPLEMENTAL {{\"api_calls\":18}}");
}
