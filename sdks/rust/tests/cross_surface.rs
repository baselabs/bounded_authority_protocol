use bounded_authority_protocol::{
    json::json_decode, query_projection as q, tool_call_artifact as tool, v2, Bounds,
    JsonValue as V,
};
fn field<'a>(v: &'a V, k: &str) -> &'a V {
    if let V::Object(o) = v {
        &o.iter().find(|(n, _)| n == k).unwrap().1
    } else {
        panic!("object")
    }
}
#[test]
fn cross_surface_corpus() {
    use sha2::{Digest, Sha256};
    assert_eq!(
        Sha256::digest(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/conformance/priv/conformance/application-profiles/cross-surface/index.json"
        )))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>(),
        "baa6781e998df339b4cdec5dee302e1719a7d6c5f2560254ccaced3e12783a57"
    );
    let cases: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/priv/conformance/application-profiles/cross-surface/cases.json"
    )))
    .unwrap();
    let b = Bounds::maximum();
    for c in cases.as_array().unwrap() {
        let body = json_decode(c["route"]["body_json"].as_str().unwrap().as_bytes(), &b).unwrap();
        let mut route = if let V::Object(o) = field(&body, "input") {
            o.clone()
        } else {
            panic!("input")
        };
        route.push(("document".into(), field(&body, "document").clone()));
        route.push(("selections".into(), field(&body, "fields").clone()));
        let route = V::Object(route);
        let context = tool::ToolCallContext {
            artifact_format: "io.bounded-authority/mcp-tool-call".into(),
            operation: c["operation"].as_str().unwrap().into(),
            required_capabilities: vec![],
            transit_metadata_keys: vec![],
        };
        let prepared = tool::prepare(
            c["tool_call"]["raw"].as_str().unwrap().as_bytes(),
            &context,
            &b,
        )
        .unwrap();
        let query = &c["registered_document"]["query"];
        let arguments = query["arguments"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let d = &p[1];
                let value = match d["kind"].as_str().unwrap() {
                    "integer" => q::SourceValue::Integer(d["value"].as_i64().unwrap()),
                    "float" => q::SourceValue::Float(d["value"].as_f64().unwrap()),
                    "string" => q::SourceValue::String(d["value"].as_str().unwrap().into()),
                    "enumeration" => {
                        q::SourceValue::Enumeration(d["value"].as_str().unwrap().into())
                    }
                    _ => panic!("kind"),
                };
                (p[0].as_str().unwrap().into(), value)
            })
            .collect();
        let selections = query["selections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                p.as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().into())
                    .collect()
            })
            .collect();
        let normalized = q::NormalizedQuery {
            resource: query["resource"].as_str().unwrap().into(),
            field: query["field"].as_str().unwrap().into(),
            arguments,
            filter: cross_filter(&query["filter"]),
            selections,
            sort: vec![],
            page: q::Page::default(),
        };
        let projected = q::project(&normalized, &b).unwrap();
        let argument = c["registered_document"]["argument"].as_str().unwrap();
        let registered = V::Object(vec![
            (
                argument.into(),
                field(field(&projected, "arguments"), argument).clone(),
            ),
            (
                "document".into(),
                V::String(
                    c["registered_document"]["identity"]
                        .as_str()
                        .unwrap()
                        .into(),
                ),
            ),
            ("selections".into(), field(&projected, "selections").clone()),
        ]);
        for value in [route, prepared.cast_arguments, registered] {
            assert_eq!(
                v2::request_digest(c["operation"].as_str().unwrap(), &value, &b).unwrap(),
                c["request_digest"].as_str().unwrap().as_bytes(),
                "{}",
                c["id"]
            );
        }
    }
    assert_eq!(
        cases[1]["registered_document"]["identity"],
        cases[5]["registered_document"]["identity"]
    );
    assert_ne!(cases[1]["request_digest"], cases[5]["request_digest"]);
}

fn cross_filter(node: &serde_json::Value) -> q::Filter {
    let op = node[0].as_str().unwrap();
    if op == "and" {
        return q::Filter::And(
            node[1]
                .as_array()
                .unwrap()
                .iter()
                .map(cross_filter)
                .collect(),
        );
    }
    let path = node[1]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().into())
        .collect();
    let d = &node[2];
    let value = match d["kind"].as_str().unwrap() {
        "integer" => q::SourceValue::Integer(d["value"].as_i64().unwrap()),
        "float" => q::SourceValue::Float(d["value"].as_f64().unwrap()),
        "enumeration" => q::SourceValue::Enumeration(d["value"].as_str().unwrap().into()),
        _ => panic!("kind"),
    };
    match op {
        "eq" => q::Filter::Eq(path, value),
        "gte" => q::Filter::Gte(path, value),
        _ => panic!("operator"),
    }
}
