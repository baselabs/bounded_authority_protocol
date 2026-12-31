use bounded_authority_protocol::session_bounds::*;
use bounded_authority_protocol::{json_decode, Bounds, Invalid, JsonValue};
use sha2::{Digest, Sha256};

fn json(raw: &[u8]) -> JsonValue {
    json_decode(raw, &Bounds::maximum()).expect("valid test JSON")
}
fn policy() -> SandboxBounds {
    SandboxBounds {
        file_system_roots: vec![
            json(br#"{"path":"/work","mode":"write"}"#),
            json(br#"{"path":"/opt","mode":"read"}"#),
        ],
        command_patterns: vec![json(
            br#"{"executable":"/opt/bin/tool","arguments":["--serve",{"rest":true}]}"#,
        )],
        network_destinations: vec![
            "https://api.example.test/mcp".into(),
            "https://api.example.test/events".into(),
        ],
        publication: Some(json(br#"{"broker":"https://broker.example.test/publish"}"#)),
    }
}
fn session() -> SessionContext {
    SessionContext {
        working_directory: "/work/project".into(),
        roots: vec![json(br#"{"path":"/work/project","mode":"write"}"#), json(br#"{"path":"/opt","mode":"read"}"#)],
        tool_servers: vec![json(br#"{"type":"http","name":"api","url":"https://api.example.test/mcp","headers":[]}"#), json(br#"{"name":"helper","command":"/opt/bin/tool","args":["--serve","extra"],"env":[]}"#)],
        bounds: Bounds::maximum(),
    }
}

#[test]
fn canonical_policy_and_digest_use_independently_specified_bytes() {
    let p = policy();
    let expected = br#"{"command_patterns":[{"arguments":["--serve",{"rest":true}],"executable":"/opt/bin/tool"}],"file_system_roots":[{"mode":"read","path":"/opt"},{"mode":"write","path":"/work"}],"network_destinations":["https://api.example.test/events","https://api.example.test/mcp"],"publication":{"broker":"https://broker.example.test/publish"}}"#;
    let b = Bounds::maximum();
    assert_eq!(canonical_bounds(&p, &b).unwrap(), expected);
    let mut hash = Sha256::new();
    hash.update(b"BAP-SESSION-BOUNDS\0BOUNDS\0");
    hash.update((expected.len() as u64).to_be_bytes());
    hash.update(expected);
    let digest: [u8; 32] = hash.finalize().into();
    assert_eq!(bounds_digest(&p, &b).unwrap(), digest);
    let mut changed = p.clone();
    changed.file_system_roots.reverse();
    changed.network_destinations.reverse();
    assert_eq!(canonical_bounds(&changed, &b).unwrap(), expected);
    let tight = Bounds::new(Some(&JsonValue::Object(vec![(
        "jcs_bytes".into(),
        JsonValue::Int(expected.len() as i64),
    )])))
    .unwrap();
    assert!(canonical_bounds(&p, &tight).is_ok());
    let tight = Bounds::new(Some(&JsonValue::Object(vec![(
        "jcs_bytes".into(),
        JsonValue::Int(expected.len() as i64 - 1),
    )])))
    .unwrap();
    assert_eq!(canonical_bounds(&p, &tight), Err(Invalid));
    let tight = Bounds::new(Some(&JsonValue::Object(vec![(
        "array_items".into(),
        JsonValue::Int(5),
    )])))
    .unwrap();
    assert_eq!(canonical_bounds(&p, &tight), Err(Invalid));
}

#[test]
fn lexical_containment_has_accepting_controls_for_each_refusal_family() {
    let p = policy();
    let context = session();
    assert!(within_bounds(&p, &context));
    for path in [
        "",
        "relative",
        "/work/",
        "/work//a",
        "/work/.",
        "/work/../a",
        "/work\\a",
        "/work\0a",
        "/work\na",
        "/work\u{7f}a",
        "/workspace",
        "C:/work",
    ] {
        let mut changed = context.clone();
        changed.working_directory = path.into();
        assert!(!within_bounds(&p, &changed));
    }
    let mut changed = context.clone();
    changed.roots.clear();
    assert!(!within_bounds(&p, &changed));
    changed = context.clone();
    changed.tool_servers.clear();
    assert!(within_bounds(&p, &changed));
    changed = context.clone();
    changed.roots = vec![json(br#"{"path":"/opt","mode":"write"}"#)];
    assert!(!within_bounds(&p, &changed));
    for args in [
        vec!["--serve"],
        vec!["--serve", ""],
        vec!["--serve", "a", "b"],
    ] {
        changed = context.clone();
        changed.tool_servers = vec![JsonValue::Object(vec![
            ("name".into(), JsonValue::String("helper".into())),
            ("command".into(), JsonValue::String("/opt/bin/tool".into())),
            (
                "args".into(),
                JsonValue::Array(
                    args.into_iter()
                        .map(|v| JsonValue::String(v.into()))
                        .collect(),
                ),
            ),
            ("env".into(), JsonValue::Array(vec![])),
        ])];
        assert!(within_bounds(&p, &changed));
    }
    changed = context.clone();
    changed.tool_servers = vec![json(
        br#"{"name":"helper","command":"/opt/bin/tool","args":["other"],"env":[]}"#,
    )];
    assert!(!within_bounds(&p, &changed));
}

#[test]
fn destination_normalizer_fixed_points_have_the_three_additional_refusals() {
    for endpoint in [
        "http://api.example.test/mcp",
        "https://API.example.test/mcp",
        "https://api.example.test:443/mcp",
        "https://api.example.test:0444/mcp",
        "https://api.example.test/mcp?q=1",
        "https://api.example.test/mcp#x",
        "https://u@api.example.test/mcp",
        "https://*.example.test/mcp",
        "https://[v1.ab]/mcp",
        "https://[fe80::1%25eth0]/mcp",
    ] {
        let mut p = policy();
        p.network_destinations = vec![endpoint.into()];
        assert_eq!(canonical_bounds(&p, &Bounds::maximum()), Err(Invalid));
        p = policy();
        p.publication = Some(JsonValue::Object(vec![(
            "broker".into(),
            JsonValue::String(endpoint.into()),
        )]));
        assert_eq!(canonical_bounds(&p, &Bounds::maximum()), Err(Invalid));
    }
}

#[path = "support/session_bounds_corpus.rs"]
mod session_bounds_corpus;

#[test]
fn every_independent_indexed_session_case_executes_without_skips() {
    session_bounds_corpus::run();
}

#[test]
fn policy_encoding_obeys_json_bytes_independently_of_jcs_bytes() {
    let p = policy();
    let bytes = canonical_bounds(&p, &Bounds::maximum()).unwrap();
    let limits = |n| {
        Bounds::new(Some(&JsonValue::Object(vec![(
            "json_bytes".into(),
            JsonValue::Int(n),
        )])))
        .unwrap()
    };
    assert!(canonical_bounds(&p, &limits(bytes.len() as i64)).is_ok());
    assert_eq!(
        canonical_bounds(&p, &limits(bytes.len() as i64 - 1)),
        Err(Invalid)
    );
}

#[test]
fn tool_server_count_respects_the_profile_ceiling() {
    let p = policy();
    let mut c = session();
    c.tool_servers = (0..64).map(obj_server).collect();
    assert!(within_bounds(&p, &c));
    c.tool_servers.push(obj_server(64));
    assert!(!within_bounds(&p, &c));
    fn obj_server(i: usize) -> JsonValue {
        JsonValue::Object(vec![
            ("type".into(), JsonValue::String("http".into())),
            ("name".into(), JsonValue::String(format!("server-{i}"))),
            (
                "url".into(),
                JsonValue::String("https://api.example.test/mcp".into()),
            ),
            ("headers".into(), JsonValue::Array(vec![])),
        ])
    }
}
