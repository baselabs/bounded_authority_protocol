//! Public construction, refusal, and real signed lifecycle checks.
//! Real local signing/verification proves composition, not external MCP conformance.
use bap::detached_artifact::*;
use bap::tool_call_artifact::{prepare, PreparedToolCall, ToolCallContext};
use bap::types::{
    Credentials, GrantInput, GrantOperation, ProducedSigningInput, SigningInput, SigningKind,
    TrustedIssuer,
};
use bap::{json_decode, Bounds, Invalid, JsonValue};
use bounded_authority_protocol as bap;
use ed25519_dalek::{Signer, SigningKey};
use std::io::Read;
const FORMAT: &str = "io.bounded-authority/mcp-tool-call";
const CARRIER: &str = "io.bounded-authority/capability-authorization";
const CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const REVISION: &str = "io.modelcontextprotocol/protocolVersion";
fn ctx() -> ToolCallContext {
    ToolCallContext {
        artifact_format: FORMAT.into(),
        operation: "ingest".into(),
        required_capabilities: Vec::new(),
        transit_metadata_keys: Vec::new(),
    }
}
fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}
fn frame(members: &str, caps: &str, meta: &str) -> Vec<u8> {
    carried(members, caps, meta, "g.g.g", "p.p.p")
}
fn carried(members: &str, caps: &str, meta: &str, grant: &str, proof: &str) -> Vec<u8> {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{{\"_meta\":{{{}:{{\"grant\":{},\"proof\":{}}},{}:\"2026-07-28\",{}:{}{}}},{}}}}}",q(CARRIER),q(grant),q(proof),q(REVISION),q(CAPS),caps,meta,members).into_bytes()
}
fn member<'a>(v: &'a JsonValue, name: &str) -> Option<&'a JsonValue> {
    let JsonValue::Object(m) = v else { return None };
    m.iter().find_map(|(k, v)| (k == name).then_some(v))
}
fn prepared(raw: &[u8]) -> PreparedToolCall {
    prepare(raw, &ctx(), &Bounds::maximum()).unwrap()
}
fn refuse(raw: &[u8]) {
    assert_eq!(prepare(raw, &ctx(), &Bounds::maximum()), Err(Invalid));
}
fn response(v: &str) -> Vec<u8> {
    frame(
        &format!("\"name\":\"ingest\",\"inputResponses\":{{\"round\":{v}}}"),
        "{}",
        "",
    )
}
fn sampling(v: &str) -> String {
    format!("{{\"role\":\"assistant\",\"model\":\"\",\"content\":{v}}}")
}
fn projection(p: &PreparedToolCall) {
    let v = json_decode(&p.artifact, &Bounds::maximum()).unwrap();
    assert_eq!(v, p.dispatch_parameters);
    assert!(member(&v, "_meta").is_none());
    assert_eq!(
        member(&v, "arguments").unwrap_or(&JsonValue::Object(Vec::new())),
        &p.cast_arguments
    );
    assert_eq!(
        artifact_digest(&p.artifact, &Bounds::maximum()).unwrap(),
        p.artifact_digest
    );
    assert_eq!(p.verification, bap::facts::NotEvaluated);
    assert_eq!(p.artifact_format, FORMAT);
    assert_eq!(p.operation, "ingest");
    assert_eq!(format!("{p:?}"), "PreparedToolCall([REDACTED])");
}
#[test]
fn projection_uses_canonical_bytes_and_preserves_nested_metadata() {
    let mut outputs = Vec::new();
    for n in ["3", "3.0", "3e0"] {
        let p = prepared(&frame(
            &format!(
                "\"name\":\"ingest\",\"arguments\":{{\"n\":{n},\"_meta\":{{\"effect\":true}}}}"
            ),
            "{}",
            "",
        ));
        projection(&p);
        assert_eq!(member(&p.cast_arguments, "n"), Some(&JsonValue::Int(3)));
        assert!(member(&p.cast_arguments, "_meta").is_some());
        outputs.push(p.artifact);
    }
    assert!(outputs.windows(2).all(|p| p[0] == p[1]));
    let absent = prepared(&frame("\"name\":\"ingest\"", "{}", ""));
    let present = prepared(&frame("\"name\":\"ingest\",\"arguments\":{}", "{}", ""));
    assert_eq!(absent.cast_arguments, present.cast_arguments);
    assert_ne!(absent.artifact, present.artifact);
    refuse(&frame("\"name\":\"ingest\",\"arguments\":null", "{}", ""));
}
#[test]
fn metadata_closed_transit_separated_and_namespace_grammar() {
    let raw = frame("\"name\":\"ingest\"", "{}", "");
    let base = prepared(&raw);
    let mut c = ctx();
    c.transit_metadata_keys = vec!["com.example/trace".into()];
    let p=prepare(&frame("\"name\":\"ingest\"","{}",",\"progressToken\":3.0,\"io.modelcontextprotocol/logLevel\":\"info\",\"com.example/trace\":{\"span\":null}"),&c,&Bounds::maximum()).unwrap();
    assert_eq!(base.artifact, p.artifact);
    projection(&p);
    assert_eq!(
        base.artifact,
        prepared(&carried(
            "\"name\":\"ingest\"",
            "{}",
            "",
            "other.g.g",
            "other.p.p"
        ))
        .artifact
    );
    for k in [
        "arguments",
        "name",
        "skipChecks",
        "unknown",
        "com.example/trace",
    ] {
        refuse(&frame(
            "\"name\":\"ingest\"",
            "{}",
            &format!(",{}:true", q(k)),
        ));
    }
    for k in [
        CARRIER,
        CAPS,
        REVISION,
        "progressToken",
        "io.bounded-authority/trace",
        "io.modelcontextprotocol/trace",
        "dev.mcp/trace",
        "com.mcp.tools/trace",
        "IO.BOUNDED-AUTHORITY/trace",
        "io.Bounded-Authority/trace",
        "io.MCP/trace",
        "com.ModelContextProtocol.tools/trace",
    ] {
        let mut c = ctx();
        c.transit_metadata_keys = vec![k.into()];
        assert_eq!(prepare(&raw, &c, &Bounds::maximum()), Err(Invalid), "{k}");
        assert_eq!(
            prepare(
                &frame("\"name\":\"ingest\"", "{}", &format!(",{}:null", q(k))),
                &c,
                &Bounds::maximum()
            ),
            Err(Invalid),
            "carried {k}"
        );
    }
    for k in [
        "com.example.mcp/x",
        "com.example2/x",
        "com.Example/x",
        "io.bounded-authority-tools/x",
        "a/b",
        "com.example/",
        "trace",
        "com.example/a_b.c",
    ] {
        let mut c = ctx();
        c.transit_metadata_keys = vec![k.into()];
        assert!(
            prepare(
                &frame("\"name\":\"ingest\"", "{}", &format!(",{}:null", q(k))),
                &c,
                &Bounds::maximum()
            )
            .is_ok(),
            "{k}"
        );
    }
    for k in [
        "1bad.example/x",
        "com.1example/x",
        "com.-bad/x",
        "com.bad-/x",
        "com..example/x",
        "com.example/_x",
        "com.example/x_",
        "com.example/.x",
        "com.example/x.",
        "com.example/a/b",
    ] {
        let mut c = ctx();
        c.transit_metadata_keys = vec![k.into()];
        assert_eq!(prepare(&raw, &c, &Bounds::maximum()), Err(Invalid), "{k}");
    }
    let mut c = ctx();
    c.transit_metadata_keys = (0..17).map(|n| format!("com.example/t{n}")).collect();
    assert_eq!(prepare(&raw, &c, &Bounds::maximum()), Err(Invalid));
}
#[test]
fn whole_frame_ijson_includes_excluded_values_and_member_names() {
    let mut points: Vec<u32> = (0xfdd0..=0xfdef).collect();
    for plane in 0..=16 {
        points.extend([(plane << 16) | 0xfffe, (plane << 16) | 0xffff]);
    }
    for point in points {
        let s = char::from_u32(point).unwrap().to_string();
        let mut c = ctx();
        c.transit_metadata_keys = vec!["com.example/trace".into()];
        assert_eq!(
            prepare(
                &frame(
                    "\"name\":\"ingest\"",
                    "{}",
                    &format!(",\"com.example/trace\":{}", q(&s))
                ),
                &c,
                &Bounds::maximum()
            ),
            Err(Invalid)
        );
        for args in [format!("{{\"x\":{}}}", q(&s)), format!("{{{}:0}}", q(&s))] {
            refuse(&frame(
                &format!("\"name\":\"ingest\",\"arguments\":{args}"),
                "{}",
                "",
            ));
        }
    }
    let valid = String::from_utf8(frame("\"name\":\"ingest\"", "{}", "")).unwrap();
    refuse(
        valid
            .replace(
                "\"name\":\"ingest\"",
                "\"name\":\"ingest\",\"n\\u0061me\":\"ingest\"",
            )
            .as_bytes(),
    );
    for value in [
        "\"\\ud800\"",
        "\"\\uffff\"",
        "NaN",
        "Infinity",
        "9007199254740992",
        "-9007199254740992",
    ] {
        refuse(&frame(
            &format!("\"name\":\"ingest\",\"arguments\":{{\"x\":{value}}}"),
            "{}",
            "",
        ));
    }
    refuse(b"\xff");
    projection(&prepared(&frame(
        "\"name\":\"ingest\",\"arguments\":{\"x\":\"\\u0000λ\"}",
        "{}",
        "",
    )));
    // The real SHA-owner observation is tools/tool_call_mutations.py::OBSERVER,
    // tool_call_hash_observer::all_corpus_refusals_precede_actual_artifact_hash_initialization.
    let valid = String::from_utf8(frame("\"name\":\"ingest\"", "{}", "")).unwrap();
    let name = format!("{}:{{}}", q(CAPS));
    for other in [
        name.clone(),
        r#""io.modelcontextprotocol/client\u0043apabilities":{}"#.into(),
    ] {
        let duplicate = format!("{name},{other}");
        refuse(valid.replace(&name, &duplicate).as_bytes());
    }
}
#[test]
fn rpc_shape_revision_and_lexical_ids_are_closed() {
    let base = String::from_utf8(frame("\"name\":\"ingest\"", "{}", "")).unwrap();
    for id in ["null", "true", "1.0", "1e0", "-0.0", "[]", "{}"] {
        refuse(
            base.replace("\"id\":\"call\"", &format!("\"id\":{id}"))
                .as_bytes(),
        );
    }
    for id in ["0", "-1", "\"\""] {
        assert!(prepare(
            base.replace("\"id\":\"call\"", &format!("\"id\":{id}"))
                .as_bytes(),
            &ctx(),
            &Bounds::maximum()
        )
        .is_ok());
    }
    for (old, new) in [
        ("tools/call", "tools/list"),
        ("2.0", "1.0"),
        ("2026-07-28", "2025-06-18"),
        ("\"name\":\"ingest\"", "\"name\":\"other\""),
    ] {
        refuse(base.replace(old, new).as_bytes());
    }
    refuse(format!("{base} false").as_bytes());
    refuse(format!("[{base}]").as_bytes());
    refuse(base.replacen("{", "{\"extra\":0,", 1).as_bytes());
    for limit in [FORMAT.len(), FORMAT.len() - 1] {
        let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
            "operation_bytes".into(),
            JsonValue::Int(limit as i64),
        )])))
        .unwrap();
        assert_eq!(
            prepare(base.as_bytes(), &ctx(), &bounds).is_ok(),
            limit == FORMAT.len(),
            "fixed artifact format shares the operation byte bound at {limit}"
        );
    }
    let mut c = ctx();
    c.artifact_format = "unknown".into();
    assert_eq!(
        prepare(base.as_bytes(), &c, &Bounds::maximum()),
        Err(Invalid)
    );
    for op in ["", "tab\t", "λ"] {
        let mut c = ctx();
        c.operation = op.into();
        let matched = frame(&format!("\"name\":{}", q(op)), "{}", "");
        assert_eq!(
            prepare(&matched, &c, &Bounds::maximum()),
            Err(Invalid),
            "matching operation still obeys grammar"
        );
        assert_eq!(
            prepare(base.as_bytes(), &c, &Bounds::maximum()),
            Err(Invalid)
        );
    }
    let operation = "o".repeat(129);
    let mut c = ctx();
    c.operation = operation.clone();
    let matched = frame(&format!("\"name\":{}", q(&operation)), "{}", "");
    assert_eq!(prepare(&matched, &c, &Bounds::maximum()), Err(Invalid));
}
#[test]
fn open_capabilities_differ_from_recursive_jsonobject() {
    for v in ["null", "1.5", "true", "\"text\"", "[]", "{}"] {
        assert!(prepare(
            &frame("\"name\":\"ingest\"", &format!("{{\"custom\":{v}}}"), ""),
            &ctx(),
            &Bounds::maximum()
        )
        .is_ok());
    }
    for settings in ["{}", "{\"x\":1.0}", "{\"x\":[{},[],true,\"λ\",-0.0]}"] {
        for caps in [format!("{{\"sampling\":{{\"tools\":{settings}}}}}"),format!("{{\"elicitation\":{{\"form\":{settings}}}}}"),format!("{{\"extensions\":{{\"io.modelcontextprotocol/oauth-client-credentials\":{settings}}}}}"),format!("{{\"experimental\":{{\"bare\":{settings}}}}}")]{assert!(prepare(&frame("\"name\":\"ingest\"",&caps,""),&ctx(),&Bounds::maximum()).is_ok());}
    }
    for s in [
        "null",
        "{\"x\":null}",
        "{\"x\":[1.5]}",
        "{\"x\":{\"y\":null}}",
    ] {
        refuse(&frame(
            "\"name\":\"ingest\"",
            &format!("{{\"sampling\":{{\"tools\":{s}}}}}"),
            "",
        ));
    }
    refuse(&frame(
        "\"name\":\"ingest\"",
        "{\"extensions\":{\"bare\":{}}}",
        "",
    ));
    let mut c = ctx();
    c.required_capabilities = vec![vec!["sampling".into(), "tools".into()]];
    assert_eq!(
        prepare(
            &frame("\"name\":\"ingest\"", "{}", ""),
            &c,
            &Bounds::maximum()
        ),
        Err(Invalid)
    );
    assert!(prepare(
        &frame("\"name\":\"ingest\"", "{\"sampling\":{\"tools\":{}}}", ""),
        &c,
        &Bounds::maximum()
    )
    .is_ok());
    c.required_capabilities = vec![vec![]];
    assert_eq!(
        prepare(
            &frame("\"name\":\"ingest\"", "{}", ""),
            &c,
            &Bounds::maximum()
        ),
        Err(Invalid)
    );
}
#[test]
fn schema_unions_open_fields_and_annotations_are_not_extra_assertions() {
    for content in [
        r#"{"type":"text","text":"","extra":null}"#,
        r#"{"type":"image","data":"not-base64","mimeType":"custom"}"#,
        r#"{"type":"audio","data":"?","mimeType":""}"#,
        r#"{"type":"tool_use","id":"","name":"","input":{"x":null,"y":1.5}}"#,
        r#"{"type":"tool_result","toolUseId":"unassociated","content":[],"structuredContent":null,"isError":false}"#,
        "[]",
    ] {
        assert!(
            prepare(&response(&sampling(content)), &ctx(), &Bounds::maximum()).is_ok(),
            "{content}"
        );
    }
    for v in [
        r#"{"roots":[],"action":"accept"}"#,
        r#"{"roots":[],"action":false}"#,
        r#"{"action":"decline","open":null}"#,
        r#"{"action":"accept","content":{"integer":1e0,"strings":[],"b":true}}"#,
    ] {
        assert!(
            prepare(&response(v), &ctx(), &Bounds::maximum()).is_ok(),
            "{v}"
        );
    }
    for c in [
        r#"{"x":null}"#,
        r#"{"x":1.5}"#,
        r#"{"x":{}}"#,
        r#"{"x":["s",1]}"#,
    ] {
        refuse(&response(&format!(
            "{{\"action\":\"accept\",\"content\":{c}}}"
        )));
    }
    let resource = r#"{"type":"resource","resource":{"uri":"not-a-uri","text":"x","blob":"?"}}"#;
    let link = r#"{"type":"resource_link","name":"","uri":"?","description":"","title":"","size":-1.0,"icons":[{"src":"?","sizes":["arbitrary"],"theme":"dark"}]}"#;
    for c in [resource, link] {
        refuse(&response(&sampling(c)));
        assert!(prepare(
            &response(&sampling(&format!(
                "{{\"type\":\"tool_result\",\"toolUseId\":\"i\",\"content\":[{c}]}}"
            ))),
            &ctx(),
            &Bounds::maximum()
        )
        .is_ok());
    }
    refuse(&response(&sampling(
        r#"{"type":"tool_result","toolUseId":"i","content":[{"type":"tool_use","id":"i","name":"x","input":{}}]}"#,
    )));
    for e in ["null", "3", "\"false\""] {
        refuse(&response(&sampling(&format!(
            "{{\"type\":\"tool_result\",\"toolUseId\":\"i\",\"content\":[],\"isError\":{e}}}"
        ))));
    }
    assert!(prepare(&response(r#"{"roots":[{"uri":"file://anything","_meta":{"io.modelcontextprotocol/known":null}}]}"#),&ctx(),&Bounds::maximum()).is_ok());
    refuse(&response(r#"{"roots":[{"uri":"https://example.test"}]}"#));
    for p in ["0", "1", "0.5"] {
        assert!(prepare(&response(&sampling(&format!("{{\"type\":\"text\",\"text\":\"x\",\"annotations\":{{\"priority\":{p},\"audience\":[\"user\",\"assistant\"],\"lastModified\":\"received\"}}}}"))),&ctx(),&Bounds::maximum()).is_ok());
    }
    for p in ["-0.01", "1.01", "true", "null", "\"0\""] {
        refuse(&response(&sampling(&format!(
            "{{\"type\":\"text\",\"text\":\"x\",\"annotations\":{{\"priority\":{p}}}}}"
        ))));
    }
}
#[test]
fn client_implementation_and_carried_string_boundaries() {
    let info = r#","io.modelcontextprotocol/clientInfo":{"name":"","version":"","description":"","title":"","websiteUrl":"?","icons":[{"src":"?","sizes":["not-WxH"],"theme":"light"}],"extra":null}"#;
    assert!(prepare(
        &frame("\"name\":\"ingest\"", "{}", info),
        &ctx(),
        &Bounds::maximum()
    )
    .is_ok());
    for n in [8192, 8193] {
        let compact = format!("a.b.{}", "c".repeat(n - 4));
        for (g, p) in [(compact.as_str(), "p.p.p"), ("g.g.g", compact.as_str())] {
            assert_eq!(
                prepare(
                    &carried("\"name\":\"ingest\"", "{}", "", g, p),
                    &ctx(),
                    &Bounds::maximum()
                )
                .is_ok(),
                n == 8192
            );
        }
        assert_eq!(
            prepare(
                &frame(
                    &format!("\"name\":\"ingest\",\"requestState\":{}", q(&"s".repeat(n))),
                    "{}",
                    ""
                ),
                &ctx(),
                &Bounds::maximum()
            )
            .is_ok(),
            n == 8192
        );
    }
    let raw = frame("\"name\":\"ingest\",\"arguments\":{\"a\":1}", "{}", "");
    let p = prepared(&raw);
    for (k, n) in [
        ("json_bytes", raw.len() - 1),
        ("jcs_bytes", p.artifact.len() - 1),
        ("artifact_bytes", p.artifact.len() - 1),
        ("compact_bytes", 1),
    ] {
        let b = Bounds::new(Some(&JsonValue::Object(vec![(
            k.into(),
            JsonValue::Int(n as i64),
        )])))
        .unwrap();
        assert_eq!(prepare(&raw, &ctx(), &b), Err(Invalid), "{k}");
    }
}
fn key() -> SigningKey {
    let mut seed = [0; 32];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    SigningKey::from_bytes(&seed)
}
fn sign(p: ProducedSigningInput, k: &SigningKey, kind: SigningKind) -> Vec<u8> {
    let sig = k.sign(&p.message).to_bytes();
    let i = SigningInput {
        kind,
        protected_segment: p.protected_segment,
        payload_segment: p.payload_segment,
    };
    if kind == SigningKind::DetachedArtifactProof {
        assemble_detached_artifact_compact(&i, &sig, None).unwrap()
    } else {
        bap::v2::assemble_compact(&i, &sig, None).unwrap()
    }
}
#[test]
fn real_signed_lifecycle_binds_received_dispatch_and_round() {
    let b = Bounds::maximum();
    let issuer = key();
    let holder = key();
    let g = GrantInput {
        issuer: "https://issuer.example.test".into(),
        grant_id: "tool-grant".into(),
        key_id: "issuer".into(),
        holder_thumbprint: bap::thumbprint_raw(&holder.verifying_key().to_bytes()).unwrap(),
        issued_at: 1000,
        not_before: 1000,
        expires_at: 2000,
        audiences: vec!["receiver".into()],
        operations: vec![GrantOperation {
            name: "ingest".into(),
            selectors: vec![json_decode(br#"{"kind":"all"}"#, &b).unwrap()],
        }],
    };
    let grant = sign(
        bap::v2::grant_signing_input(&g, &b).unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let gt = std::str::from_utf8(&grant).unwrap();
    let members="\"name\":\"ingest\",\"arguments\":{\"n\":3.0,\"_meta\":{\"effect\":true}},\"requestState\":\"round-state\"";
    let initial = prepared(&carried(members, "{}", "", gt, "p.p.p"));
    let pi = DetachedArtifactProofInput {
        holder_public_key: holder.verifying_key().to_bytes(),
        proof_id: "tool-proof".into(),
        issued_at: 1500,
        nonce: None,
        invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
        operation: "ingest".into(),
        grant_compact: grant.clone(),
        cast_arguments: initial.cast_arguments.clone(),
        artifact_digest: initial.artifact_digest,
        artifact_format: FORMAT.into(),
    };
    let proof = sign(
        detached_artifact_proof_signing_input(&pi, &b).unwrap(),
        &holder,
        SigningKind::DetachedArtifactProof,
    );
    let pt = std::str::from_utf8(&proof).unwrap();
    let raw = carried(members, "{}", "", gt, pt);
    let received = prepared(&raw);
    projection(&received);
    let e = ExpectedArtifact {
        trusted_issuer: TrustedIssuer {
            key_id: "issuer".into(),
            public_key: issuer.verifying_key().to_bytes(),
        },
        issuer: g.issuer,
        audience: "receiver".into(),
        invocation_id: pi.invocation_id,
        operation: received.operation.clone(),
        cast_arguments: received.cast_arguments.clone(),
        artifact_digest: received.artifact_digest,
        artifact_format: received.artifact_format.clone(),
        evaluation_time: 1500,
        clock_skew: 0,
        proof_max_age: 300,
        nonce: None,
        bounds: b,
    };
    assert_eq!(
        received.credentials,
        Credentials {
            grant: grant.clone(),
            proof: proof.clone()
        }
    );
    assert_eq!(
        check_detached_artifact_envelope(&received.credentials, &e)
            .unwrap()
            .authorization,
        bap::facts::NotEvaluated
    );
    assert_eq!(prepared(&raw).artifact, received.artifact);
    for changed in [
        members.replace("round-state", "next-round"),
        format!("{members},\"inputResponses\":{{\"round\":{{\"action\":\"accept\"}}}}"),
        members.replace("3.0", "3.5"),
    ] {
        let other = prepared(&carried(&changed, "{}", "", gt, pt));
        assert_ne!(other.artifact_digest, received.artifact_digest);
        let mut context = e.clone();
        context.cast_arguments = other.cast_arguments;
        context.artifact_digest = other.artifact_digest;
        assert_eq!(
            check_detached_artifact_envelope(&other.credentials, &context),
            Err(Invalid)
        );
    }
    // Host replay/effect execution and an OS pipe are separate parent-owned obligations.
}

#[test]
fn schema_required_and_optional_fields_are_isolated() {
    // Trusted structural fixtures use a test-only JSON builder. Raw duplicate,
    // Unicode, lexical-number, and trailing-input controls bypass that builder.
    type FieldCase<'a> = (&'a str, &'a str, &'a str, &'a [&'a str], &'a [&'a str]);
    let cases: &[FieldCase<'_>] = &[
  ("CallToolRequestParams","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"arguments\":{},\"inputResponses\":{},\"requestState\":\"\"}}","/params",&["_meta","name"],&["arguments","inputResponses","requestState"]),
  ("RequestMetaObject","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"\",\"version\":\"\"},\"io.modelcontextprotocol/logLevel\":\"info\",\"progressToken\":1},\"name\":\"ingest\"}}","/params/_meta",&["io.modelcontextprotocol/protocolVersion","io.modelcontextprotocol/clientCapabilities"],&["io.modelcontextprotocol/clientInfo","io.modelcontextprotocol/logLevel","progressToken"]),
  ("ClientCapabilities","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{\"sampling\":{\"tools\":{},\"context\":{}},\"elicitation\":{\"form\":{},\"url\":{}},\"roots\":{},\"experimental\":{\"bare\":{}},\"extensions\":{\"com.example/\":{}}}},\"name\":\"ingest\"}}","/params/_meta/io.modelcontextprotocol~1clientCapabilities",&[],&["sampling","elicitation","roots","experimental","extensions"]),
  ("sampling","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{\"sampling\":{\"tools\":{},\"context\":{}},\"elicitation\":{\"form\":{},\"url\":{}},\"roots\":{},\"experimental\":{\"bare\":{}},\"extensions\":{\"com.example/\":{}}}},\"name\":\"ingest\"}}","/params/_meta/io.modelcontextprotocol~1clientCapabilities/sampling",&[],&["context","tools"]),
  ("elicitation","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{\"sampling\":{\"tools\":{},\"context\":{}},\"elicitation\":{\"form\":{},\"url\":{}},\"roots\":{},\"experimental\":{\"bare\":{}},\"extensions\":{\"com.example/\":{}}}},\"name\":\"ingest\"}}","/params/_meta/io.modelcontextprotocol~1clientCapabilities/elicitation",&[],&["form","url"]),
  ("Implementation","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"\",\"version\":\"\",\"description\":\"\",\"title\":\"\",\"websiteUrl\":\"?\",\"icons\":[{\"src\":\"?\",\"mimeType\":\"\",\"sizes\":[\"free\"],\"theme\":\"light\"}]}},\"name\":\"ingest\"}}","/params/_meta/io.modelcontextprotocol~1clientInfo",&["name","version"],&["description","title","websiteUrl","icons"]),
  ("Icon","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{},\"io.modelcontextprotocol/clientInfo\":{\"name\":\"\",\"version\":\"\",\"description\":\"\",\"title\":\"\",\"websiteUrl\":\"?\",\"icons\":[{\"src\":\"?\",\"mimeType\":\"\",\"sizes\":[\"free\"],\"theme\":\"light\"}]}},\"name\":\"ingest\"}}","/params/_meta/io.modelcontextprotocol~1clientInfo/icons/0",&["src"],&["mimeType","sizes","theme"]),
  ("text","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"text\",\"_meta\":{},\"text\":\"\",\"annotations\":{}},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content",&["type","text"],&["_meta","annotations"]),
  ("image","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"image\",\"_meta\":{},\"data\":\"?\",\"mimeType\":\"\",\"annotations\":{}},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content",&["type","data","mimeType"],&["_meta","annotations"]),
  ("audio","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"audio\",\"_meta\":{},\"data\":\"?\",\"mimeType\":\"\",\"annotations\":{}},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content",&["type","data","mimeType"],&["_meta","annotations"]),
  ("tool_use","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_use\",\"_meta\":{},\"id\":\"\",\"name\":\"\",\"input\":{\"x\":null}},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content",&["type","id","name","input"],&["_meta"]),
  ("tool_result","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_result\",\"_meta\":{},\"toolUseId\":\"\",\"content\":[],\"isError\":false,\"structuredContent\":null},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content",&["type","toolUseId","content"],&["_meta","isError"]),
  ("CreateMessageResult","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"text\",\"text\":\"\"},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round",&["role","model","content"],&["stopReason"]),
  ("ListRootsResult","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"roots\":[]}}}}","/params/inputResponses/round",&["roots"],&[]),
  ("ElicitResult","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"action\":\"accept\",\"content\":{\"x\":1}}}}}","/params/inputResponses/round",&["action"],&["content"]),
  ("Root","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"roots\":[{\"uri\":\"file://anything\",\"name\":\"\",\"_meta\":{}}]}}}}","/params/inputResponses/round/roots/0",&["uri"],&["name","_meta"]),
  ("Annotations","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"text\",\"text\":\"\",\"annotations\":{\"audience\":[\"user\"],\"priority\":0.5,\"lastModified\":\"received\"}},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content/annotations",&[],&["audience","priority","lastModified"]),
  ("ResourceLink","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_result\",\"toolUseId\":\"\",\"content\":[{\"type\":\"resource_link\",\"name\":\"\",\"uri\":\"?\",\"description\":\"\",\"title\":\"\",\"icons\":[],\"mimeType\":\"\",\"size\":-1,\"_meta\":{},\"annotations\":{}}]},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content/content/0",&["type","name","uri"],&["description","title","icons","mimeType","size","_meta","annotations"]),
  ("EmbeddedResource-text","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_result\",\"toolUseId\":\"\",\"content\":[{\"type\":\"resource\",\"resource\":{\"uri\":\"?\",\"text\":\"?\",\"mimeType\":\"\",\"_meta\":{}},\"_meta\":{},\"annotations\":{}}]},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content/content/0",&["type","resource"],&["_meta","annotations"]),
  ("textResourceContents","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_result\",\"toolUseId\":\"\",\"content\":[{\"type\":\"resource\",\"resource\":{\"uri\":\"?\",\"text\":\"?\",\"mimeType\":\"\",\"_meta\":{}},\"_meta\":{},\"annotations\":{}}]},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content/content/0/resource",&["uri","text"],&["mimeType","_meta"]),
  ("EmbeddedResource-blob","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_result\",\"toolUseId\":\"\",\"content\":[{\"type\":\"resource\",\"resource\":{\"uri\":\"?\",\"blob\":\"?\",\"mimeType\":\"\",\"_meta\":{}},\"_meta\":{},\"annotations\":{}}]},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content/content/0",&["type","resource"],&["_meta","annotations"]),
  ("blobResourceContents","{\"jsonrpc\":\"2.0\",\"id\":\"call\",\"method\":\"tools/call\",\"params\":{\"_meta\":{\"io.bounded-authority/capability-authorization\":{\"grant\":\"g.g.g\",\"proof\":\"p.p.p\"},\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientCapabilities\":{}},\"name\":\"ingest\",\"inputResponses\":{\"round\":{\"role\":\"assistant\",\"model\":\"\",\"content\":{\"type\":\"tool_result\",\"toolUseId\":\"\",\"content\":[{\"type\":\"resource\",\"resource\":{\"uri\":\"?\",\"blob\":\"?\",\"mimeType\":\"\",\"_meta\":{}},\"_meta\":{},\"annotations\":{}}]},\"stopReason\":\"open-stop\"}}}}","/params/inputResponses/round/content/content/0/resource",&["uri","blob"],&["mimeType","_meta"]),
 ];
    for (label, raw, path, required, optional) in cases {
        let baseline: serde_json::Value = serde_json::from_str(raw).unwrap();
        assert!(
            prepare(raw.as_bytes(), &ctx(), &Bounds::maximum()).is_ok(),
            "{label} baseline"
        );
        for field in *required {
            let mut bad = baseline.clone();
            bad.pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(*field);
            assert_eq!(
                prepare(
                    &serde_json::to_vec(&bad).unwrap(),
                    &ctx(),
                    &Bounds::maximum()
                ),
                Err(Invalid),
                "{label} missing {field}"
            );
        }
        for field in required.iter().chain(optional.iter()) {
            let mut bad = baseline.clone();
            bad.pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert((*field).into(), serde_json::Value::Null);
            assert_eq!(
                prepare(
                    &serde_json::to_vec(&bad).unwrap(),
                    &ctx(),
                    &Bounds::maximum()
                ),
                Err(Invalid),
                "{label} null {field}"
            );
        }
    }
}

#[test]
fn escaped_noncharacters_and_open_capability_member_names_are_scanned() {
    let mut points: Vec<u32> = (0xfdd0..=0xfdef).collect();
    for plane in 0..=16 {
        points.extend([(plane << 16) | 0xfffe, (plane << 16) | 0xffff]);
    }
    for point in points {
        let escaped = if point <= 0xffff {
            format!("\\u{point:04x}")
        } else {
            let n = point - 0x10000;
            format!(
                "\\u{:04x}\\u{:04x}",
                0xd800 + (n >> 10),
                0xdc00 + (n & 0x3ff)
            )
        };
        // Open custom capability keys are not subject to MetaObject name grammar:
        // deleting only the I-JSON scan must make these exact assertions fail.
        for caps in [
            format!("{{\"{escaped}\":null}}"),
            format!("{{\"custom\":\"{escaped}\"}}"),
        ] {
            refuse(&frame("\"name\":\"ingest\"", &caps, ""));
        }
        let raw_name = char::from_u32(point).unwrap().to_string();
        refuse(&frame(
            "\"name\":\"ingest\"",
            &format!("{{{}:null}}", q(&raw_name)),
            "",
        ));
    }
}
#[test]
fn typed_request_bounds_are_checked_in_addition_to_raw_frame() {
    let b = Bounds::new(Some(&JsonValue::Object(vec![(
        "depth".into(),
        JsonValue::Int(4),
    )])))
    .unwrap();
    let raw = frame(
        "\"name\":\"ingest\",\"arguments\":{\"a\":{\"b\":1}}",
        "{}",
        "",
    );
    assert!(json_decode(&raw, &b).is_ok());
    assert_eq!(prepare(&raw, &ctx(), &b), Err(Invalid));
}
#[test]
fn real_float_range_refuses_integral_canonical_tag_and_accepts_fraction() {
    let b = Bounds::maximum();
    let issuer = key();
    let holder = key();
    let g = GrantInput {
        issuer: "https://issuer.example.test".into(),
        grant_id: "range-grant".into(),
        key_id: "issuer".into(),
        holder_thumbprint: bap::thumbprint_raw(&holder.verifying_key().to_bytes()).unwrap(),
        issued_at: 1000,
        not_before: 1000,
        expires_at: 2000,
        audiences: vec!["receiver".into()],
        operations: vec![GrantOperation {
            name: "ingest".into(),
            selectors: vec![
                json_decode(br#"{"kind":"lte","path":["n"],"value":4.5}"#, &b).unwrap(),
            ],
        }],
    };
    let grant = sign(
        bap::v2::grant_signing_input(&g, &b).unwrap(),
        &issuer,
        SigningKind::Grant,
    );
    let gt = std::str::from_utf8(&grant).unwrap();
    for (n, accept) in [("3.0", false), ("3.5", true)] {
        let fields = format!("\"name\":\"ingest\",\"arguments\":{{\"n\":{n}}}");
        let p = prepared(&carried(&fields, "{}", "", gt, "p.p.p"));
        let pi = DetachedArtifactProofInput {
            holder_public_key: holder.verifying_key().to_bytes(),
            proof_id: "range-proof".into(),
            issued_at: 1500,
            nonce: None,
            invocation_id: "01234567-89ab-4def-8123-456789abcdef".into(),
            operation: "ingest".into(),
            grant_compact: grant.clone(),
            cast_arguments: p.cast_arguments.clone(),
            artifact_digest: p.artifact_digest,
            artifact_format: FORMAT.into(),
        };
        let proof = sign(
            detached_artifact_proof_signing_input(&pi, &b).unwrap(),
            &holder,
            SigningKind::DetachedArtifactProof,
        );
        let received = prepared(&carried(
            &fields,
            "{}",
            "",
            gt,
            std::str::from_utf8(&proof).unwrap(),
        ));
        let e = ExpectedArtifact {
            trusted_issuer: TrustedIssuer {
                key_id: "issuer".into(),
                public_key: issuer.verifying_key().to_bytes(),
            },
            issuer: g.issuer.clone(),
            audience: "receiver".into(),
            invocation_id: pi.invocation_id,
            operation: "ingest".into(),
            cast_arguments: received.cast_arguments.clone(),
            artifact_digest: received.artifact_digest,
            artifact_format: FORMAT.into(),
            evaluation_time: 1500,
            clock_skew: 0,
            proof_max_age: 300,
            nonce: None,
            bounds: b,
        };
        assert_eq!(
            check_detached_artifact_envelope(&received.credentials, &e).is_ok(),
            accept,
            "canonical argument {n}"
        );
    }
}
#[test]
fn required_custom_capabilities_check_presence_without_object_or_truthiness_rules() {
    let mut required = ctx();
    required.required_capabilities = vec![vec!["custom".into()]];
    let baseline = prepared(&frame("\"name\":\"ingest\"", "{}", ""));
    for value in [
        "null",
        "false",
        "true",
        "0",
        "1.5",
        "\"declared\"",
        "[]",
        "{}",
    ] {
        let raw = frame(
            "\"name\":\"ingest\"",
            &format!("{{\"custom\":{value}}}"),
            "",
        );
        let p =
            prepare(&raw, &required, &Bounds::maximum()).expect("present OPEN custom declaration");
        assert_eq!(p.artifact, baseline.artifact);
        projection(&p);
    }
    assert_eq!(
        prepare(
            &frame("\"name\":\"ingest\"", "{}", ""),
            &required,
            &Bounds::maximum()
        ),
        Err(Invalid)
    );
    required.required_capabilities = vec![vec!["custom".into(), "leaf".into()]];
    for value in ["null", "false"] {
        let raw = frame(
            "\"name\":\"ingest\"",
            &format!("{{\"custom\":{{\"leaf\":{value}}}}}"),
            "",
        );
        assert!(prepare(&raw, &required, &Bounds::maximum()).is_ok());
    }
    for caps in ["{\"custom\":null}", "{\"custom\":false}", "{\"custom\":{}}"] {
        assert_eq!(
            prepare(
                &frame("\"name\":\"ingest\"", caps, ""),
                &required,
                &Bounds::maximum()
            ),
            Err(Invalid)
        );
    }
    required.required_capabilities = vec![vec!["sampling".into(), "tools".into()]];
    for value in ["null", "false", "1.5"] {
        let raw = frame(
            "\"name\":\"ingest\"",
            &format!("{{\"sampling\":{{\"tools\":{value}}}}}"),
            "",
        );
        assert_eq!(
            prepare(&raw, &required, &Bounds::maximum()),
            Err(Invalid),
            "known JSONObject keeps its own schema"
        );
    }
}
#[test]
fn configured_transit_override_names_refuse_even_when_absent() {
    let raw = frame("\"name\":\"ingest\"", "{}", "");
    for key in [
        "name",
        "arguments",
        "projection",
        "format",
        "artifact_format",
        "authority",
        "skip-check",
    ] {
        let mut bad = ctx();
        bad.transit_metadata_keys = vec![key.into()];
        assert_eq!(
            prepare(&raw, &bad, &Bounds::maximum()),
            Err(Invalid),
            "configured override {key}"
        );
        let present = frame("\"name\":\"ingest\"", "{}", &format!(",{}:null", q(key)));
        assert_eq!(
            prepare(&present, &bad, &Bounds::maximum()),
            Err(Invalid),
            "present override {key}"
        );
    }
}
#[test]
fn carrier_scan_is_bounded_shape_only_and_preserves_received_bytes() {
    for (grant, proof) in [
        ("g.g.g", "p.p.p"),
        ("a!a.b.?", "p.p.p"),
        ("g.g.g", "a!a.b.?"),
    ] {
        let p = prepared(&carried("\"name\":\"ingest\"", "{}", "", grant, proof));
        assert_eq!(p.credentials.grant, grant.as_bytes());
        assert_eq!(p.credentials.proof, proof.as_bytes());
        assert_eq!(p.verification, bap::facts::NotEvaluated);
    }
    let raw = String::from_utf8(frame("\"name\":\"ingest\"", "{}", "")).unwrap();
    let valid_carrier = r#"{"grant":"g.g.g","proof":"p.p.p"}"#;
    assert_eq!(raw.matches(valid_carrier).count(), 1);
    for invalid in [
        r#"{"grant":"g.g.g","proof":"p.p.p","extra":null}"#,
        r#"{"grant":"g.g.g"}"#,
        r#"{"proof":"p.p.p"}"#,
        "{}",
        "[]",
        r#"{"grant":true,"proof":"p.p.p"}"#,
        r#"{"grant":"g.g.g","proof":false}"#,
    ] {
        refuse(raw.replacen(valid_carrier, invalid, 1).as_bytes());
    }
    for malformed in ["", "g", "g.g", ".g.g", "g..g", "g.g.", "g.g.g.g"] {
        for (grant, proof) in [(malformed, "p.p.p"), ("g.g.g", malformed)] {
            refuse(&carried("\"name\":\"ingest\"", "{}", "", grant, proof));
        }
    }
    let b = Bounds::new(Some(&JsonValue::Object(vec![(
        "encoded_segment_bytes".into(),
        JsonValue::Int(1),
    )])))
    .unwrap();
    assert!(prepare(
        &carried("\"name\":\"ingest\"", "{}", "", "g.g.g", "p.p.p"),
        &ctx(),
        &b
    )
    .is_ok());
    for value in ["aa.b.c", "a.bb.c", "a.b.cc"] {
        assert_eq!(
            prepare(
                &carried("\"name\":\"ingest\"", "{}", "", value, "p.p.p"),
                &ctx(),
                &b
            ),
            Err(Invalid)
        );
    }
    // These are constructed carriage strings, not verified signed credentials.
}

#[test]
fn enum_and_constant_values_are_closed_with_unambiguous_parent_branches() {
    for (role, valid) in [
        ("assistant", true),
        ("user", true),
        ("system", false),
        ("", false),
        ("User", false),
        ("tool", false),
    ] {
        let message = serde_json::json!({"role":role,"model":"","content":[]});
        assert_eq!(
            prepare(&response(&message.to_string()), &ctx(), &Bounds::maximum()).is_ok(),
            valid,
            "sampling role {role}"
        );
        let content =
            serde_json::json!({"type":"text","text":"","annotations":{"audience":[role]}});
        assert_eq!(
            prepare(
                &response(&sampling(&content.to_string())),
                &ctx(),
                &Bounds::maximum()
            )
            .is_ok(),
            valid,
            "audience role {role}"
        );
    }
    for (action, valid) in [
        ("accept", true),
        ("cancel", true),
        ("decline", true),
        ("unknown", false),
        ("", false),
        ("Accept", false),
    ] {
        let response_value = serde_json::json!({"action":action});
        assert_eq!(
            prepare(
                &response(&response_value.to_string()),
                &ctx(),
                &Bounds::maximum()
            )
            .is_ok(),
            valid,
            "elicitation action {action}"
        );
    }
    for level in [
        "alert",
        "critical",
        "debug",
        "emergency",
        "error",
        "info",
        "notice",
        "warning",
    ] {
        let meta = format!(",{}:{}", q("io.modelcontextprotocol/logLevel"), q(level));
        assert!(prepare(
            &frame("\"name\":\"ingest\"", "{}", &meta),
            &ctx(),
            &Bounds::maximum()
        )
        .is_ok());
    }
    for level in ["trace", "INFO", ""] {
        let meta = format!(",{}:{}", q("io.modelcontextprotocol/logLevel"), q(level));
        refuse(&frame("\"name\":\"ingest\"", "{}", &meta));
    }
    for (theme, valid) in [
        ("dark", true),
        ("light", true),
        ("auto", false),
        ("Dark", false),
        ("", false),
    ] {
        let info = serde_json::json!({"name":"","version":"","icons":[{"src":"?","theme":theme}]});
        let meta = format!(",{}:{}", q("io.modelcontextprotocol/clientInfo"), info);
        assert_eq!(
            prepare(
                &frame("\"name\":\"ingest\"", "{}", &meta),
                &ctx(),
                &Bounds::maximum()
            )
            .is_ok(),
            valid,
            "metadata icon theme {theme}"
        );
        let link = serde_json::json!({"type":"resource_link","name":"","uri":"?","icons":[{"src":"?","theme":theme}]});
        let result = serde_json::json!({"type":"tool_result","toolUseId":"i","content":[link]});
        assert_eq!(
            prepare(
                &response(&sampling(&result.to_string())),
                &ctx(),
                &Bounds::maximum()
            )
            .is_ok(),
            valid,
            "covered icon theme {theme}"
        );
    }
    let values = vec![
        ("text", serde_json::json!({"type":"text","text":""}), true),
        (
            "image",
            serde_json::json!({"type":"image","data":"?","mimeType":""}),
            true,
        ),
        (
            "audio",
            serde_json::json!({"type":"audio","data":"?","mimeType":""}),
            true,
        ),
        (
            "tool_use",
            serde_json::json!({"type":"tool_use","id":"","name":"","input":{}}),
            true,
        ),
        (
            "tool_result",
            serde_json::json!({"type":"tool_result","toolUseId":"i","content":[]}),
            true,
        ),
        (
            "resource_link",
            serde_json::json!({"type":"resource_link","name":"","uri":"?"}),
            false,
        ),
        (
            "resource",
            serde_json::json!({"type":"resource","resource":{"uri":"?","text":""}}),
            false,
        ),
    ];
    for (kind, mut value, sampling_variant) in values {
        let received = |value: &serde_json::Value| {
            let content = if sampling_variant {
                value.clone()
            } else {
                serde_json::json!({"type":"tool_result","toolUseId":"i","content":[value]})
            };
            response(&sampling(&content.to_string()))
        };
        assert!(
            prepare(&received(&value), &ctx(), &Bounds::maximum()).is_ok(),
            "{kind} baseline"
        );
        value["type"] = serde_json::Value::String("unknown".into());
        refuse(&received(&value));
    }
}

#[test]
fn host_path_limits_are_separate_from_json_tree_node_limits() {
    let bounds = Bounds::new(Some(&JsonValue::Object(vec![(
        "total_nodes".into(),
        JsonValue::Int(16),
    )])))
    .unwrap();
    let raw = frame("\"name\":\"ingest\"", r#"{"":false}"#, "");
    assert!(
        json_decode(&raw, &bounds).is_ok(),
        "raw tree fits its node ceiling"
    );
    let mut context = ctx();
    context.required_capabilities = vec![vec![String::new()]];
    let one =
        prepare(&raw, &context, &bounds).expect("one nonempty path with an empty key segment");
    context.required_capabilities = vec![vec![String::new()]; 256];
    let many =
        prepare(&raw, &context, &bounds).expect("host list has its own finite collection bounds");
    assert_eq!(one.artifact, many.artifact);
    context.required_capabilities.push(vec![String::new()]);
    assert_eq!(
        prepare(&raw, &context, &bounds),
        Err(Invalid),
        "array_items bounds host list"
    );
    context.required_capabilities = vec![Vec::new()];
    assert_eq!(
        prepare(&raw, &context, &bounds),
        Err(Invalid),
        "path itself is nonempty"
    );
    let path_bound = Bounds::new(Some(&JsonValue::Object(vec![(
        "path_segments".into(),
        JsonValue::Int(1),
    )])))
    .unwrap();
    context.required_capabilities = vec![vec![String::new(), "leaf".into()]];
    assert_eq!(
        prepare(
            &frame("\"name\":\"ingest\"", r#"{"":{"leaf":false}}"#, ""),
            &context,
            &path_bound
        ),
        Err(Invalid)
    );
}
