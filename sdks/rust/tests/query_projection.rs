//! Public query projection, strict artifact, and inverse behavior.
//! These are pure table inputs, never an asserted result from a query engine.
use bap::query_projection::{
    artifact, decode, project, Direction, Filter, NormalizedQuery, Page, SourceValue as S,
};
use bap::{Bounds, Invalid, JsonValue as V};
use bounded_authority_protocol as bap;
fn query() -> NormalizedQuery {
    NormalizedQuery {
        resource: "R".into(),
        field: "F".into(),
        arguments: vec![],
        filter: Filter::True,
        selections: vec![],
        sort: vec![],
        page: Page::default(),
    }
}
fn path(s: &str) -> Vec<String> {
    vec![s.into()]
}
fn member<'a>(v: &'a V, key: &str) -> &'a V {
    let V::Object(m) = v else { panic!("object") };
    &m.iter().find(|(k, _)| k == key).unwrap().1
}
fn items(v: &V) -> &[V] {
    let V::Array(a) = v else { panic!("array") };
    a
}
fn set_member(v: &mut V, key: &str, value: V) {
    let V::Object(m) = v else { panic!("object") };
    m.iter_mut().find(|(k, _)| k == key).unwrap().1 = value;
}
fn bytes(q: &NormalizedQuery) -> Vec<u8> {
    artifact(&project(q, &Bounds::maximum()).unwrap(), &Bounds::maximum()).unwrap()
}
fn bound(name: &str, n: i64) -> Bounds {
    Bounds::new(Some(&V::Object(vec![(name.into(), V::Int(n))]))).unwrap()
}
fn permutations<T: Clone>(a: &[T]) -> Vec<Vec<T>> {
    if a.is_empty() {
        return vec![vec![]];
    }
    let mut out = vec![];
    for i in 0..a.len() {
        let mut rest = a.to_vec();
        let first = rest.remove(i);
        for mut p in permutations(&rest) {
            p.insert(0, first.clone());
            out.push(p);
        }
    }
    out
}
#[test]
fn seven_fields_golden_typed_artifact_and_inverse_float() {
    let mut q = query();
    q.arguments = vec![("n".into(), S::Float(3.0))];
    let value = project(&q, &Bounds::maximum()).unwrap();
    let expected=br#"["object",{"arguments":["object",{"n":["float",3]}],"field":["string","F"],"filter":["array",[["string","true"]]],"page":["object",{}],"resource":["string","R"],"selections":["array",[]],"sort":["array",[]]}]"#;
    assert_eq!(artifact(&value, &Bounds::maximum()).unwrap(), expected);
    let restored = decode(expected, &Bounds::maximum()).unwrap();
    assert_eq!(member(member(&restored, "arguments"), "n"), &V::Float(3.0));
    assert_eq!(restored, value);
    let operation = "configured-operation";
    assert_eq!(
        bap::v2::request_digest(operation, &value, &Bounds::maximum()),
        bap::v2::request_digest(operation, &restored, &Bounds::maximum())
    );
    q.arguments = vec![("n".into(), S::Integer(3))];
    let integer = project(&q, &Bounds::maximum()).unwrap();
    assert_ne!(
        bap::v2::request_digest(operation, &value, &Bounds::maximum()),
        bap::v2::request_digest(operation, &integer, &Bounds::maximum())
    );
}
#[test]
fn scalar_table_preserves_defaults_omission_null_enum_and_lists() {
    let mut q = query();
    q.arguments = vec![
        ("default".into(), S::Boolean(false)),
        ("null".into(), S::Null),
        ("enum".into(), S::Enumeration("PUBLIC_NAME".into())),
        ("id".into(), S::String(" 03\0é ".into())),
        (
            "nested".into(),
            S::Object(vec![(
                "list".into(),
                S::List(vec![S::Integer(3), S::Float(3.0), S::Null]),
            )]),
        ),
    ];
    let value = project(&q, &Bounds::maximum()).unwrap();
    let args = member(&value, "arguments");
    assert_eq!(member(args, "enum"), &V::String("PUBLIC_NAME".into()));
    assert_eq!(member(args, "id"), &V::String(" 03\0é ".into()));
    assert!(matches!(member(args, "null"), V::Null));
    let absent = bytes(&query());
    assert_ne!(bytes(&q), absent);
    let mut omitted = query();
    omitted.arguments = vec![("n".into(), S::Null)];
    assert_ne!(bytes(&omitted), absent);
    q.arguments = vec![
        ("duplicate".into(), S::Null),
        ("duplicate".into(), S::Integer(1)),
    ];
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    q.arguments = vec![(
        "nested".into(),
        S::Object(vec![("x".into(), S::Null), ("x".into(), S::Null)]),
    )];
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    q.arguments = vec![("enum".into(), S::Enumeration(String::new()))];
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
}
#[test]
fn unsigned_typed_byte_order_and_collection_duplicate_policies() {
    let values = vec![
        S::Float(3.0),
        S::Integer(3),
        S::String("\u{e000}".into()),
        S::String("😀".into()),
    ];
    let children = vec![
        Filter::Eq(path("😀"), S::Integer(1)),
        Filter::Eq(path("\u{e000}"), S::Integer(2)),
        Filter::True,
    ];
    let selections = vec![path("😀"), path("\u{e000}"), path("a")];
    let mut expected = None;
    for p in permutations(&values) {
        let mut q = query();
        q.filter = Filter::In(path("n"), p);
        let b = bytes(&q);
        assert_eq!(*expected.get_or_insert_with(|| b.clone()), b);
    }
    for disjunction in [false, true] {
        let mut expected = None;
        for p in permutations(&children) {
            let mut q = query();
            q.filter = if disjunction {
                Filter::Or(p)
            } else {
                Filter::And(p)
            };
            let b = bytes(&q);
            assert_eq!(*expected.get_or_insert_with(|| b.clone()), b);
        }
    }
    let mut expected = None;
    for mut p in permutations(&selections) {
        p.push(p[0].clone());
        let mut q = query();
        q.selections = p;
        let b = bytes(&q);
        assert_eq!(*expected.get_or_insert_with(|| b.clone()), b);
        let out = project(&q, &Bounds::maximum()).unwrap();
        assert_eq!(
            items(member(&out, "selections")),
            &[
                V::Array(vec![V::String("a".into())]),
                V::Array(vec![V::String("\u{e000}".into())]),
                V::Array(vec![V::String("😀".into())])
            ]
        );
    }
    let mut q = query();
    q.filter = Filter::And(vec![Filter::True, Filter::True]);
    let out = project(&q, &Bounds::maximum()).unwrap();
    assert_eq!(items(&items(member(&out, "filter"))[1]).len(), 2);
    q.filter = Filter::In(
        path("n"),
        vec![S::Integer(3), S::Float(3.0), S::Integer(3), S::Float(3.0)],
    );
    let out = project(&q, &Bounds::maximum()).unwrap();
    assert_eq!(items(&items(member(&out, "filter"))[2]).len(), 2);
}
#[test]
fn sort_precedence_page_and_filter_sensitivity() {
    let mut q = query();
    q.sort = vec![(path("a"), Direction::Asc), (path("b"), Direction::Desc)];
    let before = bytes(&q);
    q.sort.swap(0, 1);
    assert_ne!(before, bytes(&q));
    q.sort.push(q.sort[0].clone());
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    let mut q = query();
    q.page = Page {
        limit: Some(0),
        offset: Some(0),
    };
    let before = bytes(&q);
    q.page.limit = Some(1);
    assert_ne!(before, bytes(&q));
    q.page.offset = Some(1);
    assert_ne!(before, bytes(&q));
    q.page.limit = Some(-1);
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    let filters = vec![
        Filter::False,
        Filter::Not(Box::new(Filter::True)),
        Filter::IsNull(path("n")),
        Filter::Eq(path("n"), S::Integer(1)),
        Filter::Ne(path("n"), S::Integer(1)),
        Filter::Lt(path("n"), S::Integer(1)),
        Filter::Lte(path("n"), S::Integer(1)),
        Filter::Gt(path("n"), S::Integer(1)),
        Filter::Gte(path("n"), S::Integer(1)),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for f in filters {
        let mut q = query();
        q.filter = f;
        assert!(seen.insert(bytes(&q)));
    }
    for f in [
        Filter::Eq(path("n"), S::Null),
        Filter::Ne(path("n"), S::Null),
        Filter::And(vec![]),
        Filter::Or(vec![]),
        Filter::In(path("n"), vec![]),
    ] {
        let mut q = query();
        q.filter = f;
        assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    }
}
#[test]
fn string_value_bounds_are_distinct_from_object_member_name_bounds() {
    let mut q = query();
    q.resource = "opaque resource / \0 😀".into();
    q.field = "opaque field / \0 😀".into();
    q.selections = vec![path(&"x".repeat(40))];
    let b = bound("key_bytes", 16);
    assert!(project(&q, &b).is_ok());
    q.arguments = vec![("x".repeat(17), S::Null)];
    assert_eq!(project(&q, &b), Err(Invalid));
    q.arguments.clear();
    let b = bound("string_bytes", 32);
    assert_eq!(project(&q, &b), Err(Invalid));
    q.selections = vec![vec![]];
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    q.selections = vec![path("")];
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    q.selections = vec![vec!["x".into(); 33]];
    assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
}
#[test]
fn symmetric_scalar_bounds_and_nonfinite_refusals() {
    for n in [9_007_199_254_740_991i64, -9_007_199_254_740_991] {
        for value in [S::Integer(n), S::Float(n as f64)] {
            let mut q = query();
            q.arguments = vec![("n".into(), value)];
            assert!(project(&q, &Bounds::maximum()).is_ok());
        }
    }
    for n in [
        9_007_199_254_740_992i64,
        -9_007_199_254_740_992,
        i64::MIN,
        i64::MAX,
    ] {
        let mut q = query();
        q.arguments = vec![("n".into(), S::Integer(n))];
        assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    }
    for n in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        9_007_199_254_740_992.0,
        -9_007_199_254_740_992.0,
    ] {
        let mut q = query();
        q.arguments = vec![("n".into(), S::Float(n))];
        assert_eq!(project(&q, &Bounds::maximum()), Err(Invalid));
    }
    for n in [11, -11] {
        let mut q = query();
        q.arguments = vec![("n".into(), S::Integer(n))];
        assert_eq!(project(&q, &bound("integer_magnitude", 10)), Err(Invalid));
    }
    for n in [11.0, -11.0] {
        let mut q = query();
        q.arguments = vec![("n".into(), S::Float(n))];
        assert_eq!(project(&q, &bound("float_magnitude", 10)), Err(Invalid));
    }
}
#[test]
fn closed_output_and_exact_canonical_tag_decoder() {
    let good = bytes(&query());
    assert!(decode(&good, &Bounds::maximum()).is_ok());
    let mut whitespace = vec![b' '];
    whitespace.extend_from_slice(&good);
    assert_eq!(decode(&whitespace, &Bounds::maximum()), Err(Invalid));
    let mut extra = project(&query(), &Bounds::maximum()).unwrap();
    let V::Object(ref mut fields) = extra else {
        panic!()
    };
    fields.push(("unknown".into(), V::Null));
    assert_eq!(artifact(&extra, &Bounds::maximum()), Err(Invalid));
    let value = project(&query(), &Bounds::maximum()).unwrap();
    for (key, bad) in [
        ("resource", V::Int(1)),
        ("field", V::Null),
        ("arguments", V::Array(vec![])),
        ("page", V::Object(vec![("limit".into(), V::Float(1.0))])),
        ("page", V::Object(vec![("limit".into(), V::Bool(true))])),
        ("page", V::Object(vec![("cursor".into(), V::Null)])),
        ("filter", V::Array(vec![V::String("unknown".into())])),
        ("filter", V::Array(vec![V::String("true".into()), V::Null])),
    ] {
        let mut badvalue = value.clone();
        set_member(&mut badvalue, key, bad);
        assert_eq!(artifact(&badvalue, &Bounds::maximum()), Err(Invalid));
    }
    let mut q = query();
    q.arguments = vec![("n".into(), S::Float(3.0))];
    let float = bytes(&q);
    let text = String::from_utf8(float).unwrap();
    for replacement in [
        r#"["integer",3.0]"#,
        r#"["unknown",3]"#,
        r#"["float",3,null]"#,
        r#"["boolean",3]"#,
    ] {
        let bad = text.replacen(r#"["float",3]"#, replacement, 1);
        assert_ne!(bad, text);
        assert_eq!(decode(bad.as_bytes(), &Bounds::maximum()), Err(Invalid));
    }
}
#[test]
fn minimum_operation_preflight_does_not_prove_the_configured_operation() {
    let q = query();
    let v = project(&q, &Bounds::maximum()).unwrap();
    let raw = artifact(&v, &Bounds::maximum()).unwrap();
    let b = bound("jcs_bytes", (raw.len() + 6) as i64);
    assert!(project(&q, &b).is_ok());
    assert!(bap::v2::request_digest("x", &v, &b).is_ok());
    assert_eq!(
        bap::v2::request_digest(&"x".repeat(100), &v, &b),
        Err(Invalid)
    );
    // Project is profile-neutral and does not promise artifact admission.
    let mut q = query();
    q.arguments = vec![("n".into(), S::Float(3.0))];
    let b = bound("integer_magnitude", 1);
    let value = project(&q, &b).unwrap();
    assert_eq!(member(member(&value, "arguments"), "n"), &V::Float(3.0));
    assert_eq!(artifact(&value, &b), Err(Invalid));
    let raw = artifact(&value, &Bounds::maximum()).unwrap();
    assert_eq!(decode(&raw, &b), Err(Invalid));
    for b in [bound("artifact_bytes", 1), bound("json_bytes", 1)] {
        let value = project(&query(), &b).unwrap();
        assert_eq!(value, project(&query(), &Bounds::maximum()).unwrap());
        assert_eq!(artifact(&value, &b), Err(Invalid));
        let raw = artifact(&value, &Bounds::maximum()).unwrap();
        assert_eq!(decode(&raw, &b), Err(Invalid));
    }
    let mut q = query();
    q.arguments = vec![("n".into(), S::Float(1e15))];
    let b = bound("number_lexeme_bytes", 6);
    let value = project(&q, &b).unwrap();
    assert_eq!(artifact(&value, &b), Err(Invalid));
}
#[test]
fn roundtrip_negative_zero_and_bounded_grouping_laws() {
    let mut q = query();
    q.arguments = vec![("z".into(), S::Float(-0.0))];
    let value = project(&q, &Bounds::maximum()).unwrap();
    let raw = artifact(&value, &Bounds::maximum()).unwrap();
    let decoded = decode(&raw, &Bounds::maximum()).unwrap();
    let V::Float(z) = member(member(&decoded, "arguments"), "z") else {
        panic!()
    };
    assert_eq!(z.to_bits(), 0f64.to_bits());
    assert_eq!(artifact(&decoded, &Bounds::maximum()).unwrap(), raw);
    assert_eq!(
        bap::v2::request_digest("read", &value, &Bounds::maximum()),
        bap::v2::request_digest("read", &decoded, &Bounds::maximum())
    );
    let mut f = Filter::True;
    let mut first_refusal = None;
    for n in 0..40 {
        let mut q = query();
        q.filter = f.clone();
        let result = project(&q, &Bounds::maximum());
        if result.is_err() {
            first_refusal.get_or_insert(n);
        } else {
            assert!(first_refusal.is_none());
            let raw = bytes(&q);
            assert!(decode(&raw, &Bounds::maximum()).is_ok());
        }
        f = Filter::And(vec![f]);
    }
    assert!(
        first_refusal.is_some(),
        "real maximum remains to be measured on execution"
    );
    let mut a = query();
    a.filter = Filter::And(vec![Filter::True, Filter::False]);
    let mut b = query();
    b.filter = Filter::And(vec![Filter::And(vec![Filter::True]), Filter::False]);
    assert_ne!(bytes(&a), bytes(&b));
}
#[test]
fn artifact_refuses_missing_members_noncanonical_collections_and_extra_arity() {
    let b = Bounds::maximum();
    let base = project(&query(), &b).unwrap();
    let V::Object(m) = &base else { panic!() };
    for name in [
        "resource",
        "field",
        "arguments",
        "filter",
        "selections",
        "sort",
        "page",
    ] {
        let missing = V::Object(m.iter().filter(|(k, _)| k != name).cloned().collect());
        assert_eq!(artifact(&missing, &b), Err(Invalid), "missing {name}");
    }
    for filter in [
        V::Array(vec![
            V::String("and".into()),
            V::Array(vec![
                V::Array(vec![V::String("true".into())]),
                V::Array(vec![V::String("false".into())]),
            ]),
        ]),
        V::Array(vec![
            V::String("in".into()),
            V::Array(vec![V::String("n".into())]),
            V::Array(vec![V::Int(3), V::Int(3)]),
        ]),
        V::Array(vec![
            V::String("eq".into()),
            V::Array(vec![V::String("n".into())]),
            V::Null,
        ]),
        V::Array(vec![
            V::String("is_null".into()),
            V::Array(vec![V::String("n".into())]),
            V::Null,
        ]),
    ] {
        let mut value = base.clone();
        set_member(&mut value, "filter", filter);
        assert_eq!(artifact(&value, &b), Err(Invalid));
    }
    let path = V::Array(vec![V::String("a".into())]);
    let mut value = base.clone();
    set_member(
        &mut value,
        "selections",
        V::Array(vec![path.clone(), path.clone()]),
    );
    assert_eq!(artifact(&value, &b), Err(Invalid));
    let mut value = base;
    set_member(
        &mut value,
        "sort",
        V::Array(vec![
            V::Array(vec![path.clone(), V::String("asc".into())]),
            V::Array(vec![path, V::String("desc".into())]),
        ]),
    );
    assert_eq!(artifact(&value, &b), Err(Invalid));
}

#[test]
fn nonempty_resource_and_field_across_project_artifact_decode() {
    let bounds = Bounds::maximum();
    let baseline = project(&query(), &bounds).unwrap();
    let canonical = String::from_utf8(artifact(&baseline, &bounds).unwrap()).unwrap();
    for key in ["resource", "field"] {
        let mut source = query();
        if key == "resource" {
            source.resource.clear();
        } else {
            source.field.clear();
        }
        let mut output = baseline.clone();
        set_member(&mut output, key, V::String(String::new()));
        let old = format!(
            "\"{key}\":[\"string\",\"{}\"]",
            if key == "resource" { "R" } else { "F" }
        );
        let new = format!("\"{key}\":[\"string\",\"\"]");
        assert_eq!(canonical.matches(&old).count(), 1);
        let raw = canonical.replace(&old, &new).into_bytes();
        let parsed = bap::json_decode(&raw, &bounds).unwrap();
        assert_eq!(bap::jcs_encode(&parsed, &bounds).unwrap(), raw);
        assert_eq!(
            (
                project(&source, &bounds).is_ok(),
                artifact(&output, &bounds).is_ok(),
                decode(&raw, &bounds).is_ok()
            ),
            (false, false, false),
            "empty {key}"
        );
    }
    for value in [" ", "\0", "λ", "not a URI"] {
        let mut source = query();
        source.resource = value.into();
        source.field = value.into();
        let output = project(&source, &bounds).unwrap();
        assert_eq!(
            decode(&artifact(&output, &bounds).unwrap(), &bounds).unwrap(),
            output
        );
    }
}
#[test]
fn in_lists_refuse_null_alternatives_in_all_three_apis() {
    let bounds = Bounds::maximum();
    for alternatives in [
        vec![S::Null],
        vec![S::Null, S::Integer(1)],
        vec![S::Integer(1), S::Null],
    ] {
        let mut source = query();
        source.filter = Filter::In(path("n"), alternatives);
        assert_eq!(project(&source, &bounds), Err(Invalid));
    }
    for values in [vec![V::Null], vec![V::Int(1), V::Null]] {
        let mut output = project(&query(), &bounds).unwrap();
        set_member(
            &mut output,
            "filter",
            V::Array(vec![
                V::String("in".into()),
                V::Array(vec![V::String("n".into())]),
                V::Array(values),
            ]),
        );
        assert_eq!(artifact(&output, &bounds), Err(Invalid));
    }
    for (alternatives, needle) in [
        (vec![S::Integer(1)], "[\"integer\",1]"),
        (vec![S::Integer(1), S::Integer(2)], "[\"integer\",2]"),
    ] {
        let mut source = query();
        source.filter = Filter::In(path("n"), alternatives);
        let canonical = String::from_utf8(bytes(&source)).unwrap();
        assert_eq!(canonical.matches(needle).count(), 1);
        let raw = canonical.replace(needle, "[\"null\"]").into_bytes();
        let parsed = bap::json_decode(&raw, &bounds).unwrap();
        assert_eq!(bap::jcs_encode(&parsed, &bounds).unwrap(), raw);
        assert_eq!(decode(&raw, &bounds), Err(Invalid));
    }
    let mut source = query();
    source.filter = Filter::IsNull(path("n"));
    assert!(project(&source, &bounds).is_ok());
    source.filter = Filter::In(path("n"), vec![]);
    assert_eq!(project(&source, &bounds), Err(Invalid));
    source.filter = Filter::In(path("n"), vec![S::Object(vec![("nested".into(), S::Null)])]);
    assert!(
        project(&source, &bounds).is_ok(),
        "nonnull container literal stays distinct from null"
    );
}
