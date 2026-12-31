//! Independent table vectors. Static DTO obligations are enumerated separately
//! and executed by tools/query_projection_corpus_gate.py against Cargo's rlib.
use bap::query_projection::{
    artifact, decode, project, Direction, Filter, NormalizedQuery, Page, SourceValue as S,
};
use bap::{Bounds, Invalid, JsonValue as V};
use bounded_authority_protocol as bap;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
const PIN: &str = "c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec";
const FIELDS: [&str; 7] = [
    "resource",
    "field",
    "arguments",
    "filter",
    "selections",
    "sort",
    "page",
];
fn map(v: &Value) -> &Map<String, Value> {
    v.as_object().expect("pinned object")
}
fn list(v: &Value) -> &[Value] {
    v.as_array().expect("pinned array")
}
fn text(v: &Value) -> &str {
    v.as_str().expect("pinned string")
}
fn closed(v: &Value, fields: &[&str]) {
    assert_eq!(map(v).len(), fields.len());
    assert!(fields.iter().all(|k| map(v).contains_key(*k)));
}
fn sha(raw: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(raw) {
        use std::fmt::Write;
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}
fn read(path: &Path) -> Vec<u8> {
    let m = std::fs::metadata(path).expect("mandatory query corpus");
    assert!(m.is_file() && m.len() <= 65536);
    let b = std::fs::read(path).unwrap();
    assert_eq!(b.len() as u64, m.len());
    b
}
fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    s.as_bytes()
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn chunks(v: &Value) -> Vec<u8> {
    let mut out = vec![];
    for part in list(v) {
        out.extend(hex(text(part)));
        assert!(out.len() <= 1_048_576);
    }
    out
}
fn folder() -> PathBuf {
    std::env::var_os("BAP_QUERY_CORPUS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("conformance/priv/conformance/application-profiles/query-projection")
        })
}
fn object(mut m: Vec<(String, V)>) -> V {
    m.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    V::Object(m)
}
// Explicit tags belong to trusted expected metadata, not a production input parser.
fn expected(v: &Value) -> V {
    let a = list(v);
    let kind = text(&a[0]);
    if kind == "null" {
        assert_eq!(a.len(), 1);
        return V::Null;
    }
    assert_eq!(a.len(), 2);
    match kind {
        "boolean" => V::Bool(a[1].as_bool().unwrap()),
        "integer" => V::Int(a[1].as_i64().unwrap()),
        "float" => V::Float(a[1].as_f64().unwrap()),
        "string" => V::String(text(&a[1]).into()),
        "array" => V::Array(list(&a[1]).iter().map(expected).collect()),
        "object" => object(
            map(&a[1])
                .iter()
                .map(|(k, v)| (k.clone(), expected(v)))
                .collect(),
        ),
        _ => panic!("expected tag closure"),
    }
}
fn runtime(v: &Value) -> V {
    let a = list(v);
    if text(&a[0]) == "null" {
        assert_eq!(a.len(), 1);
        return V::Null;
    }
    assert_eq!(a.len(), 2);
    match text(&a[0]) {
        "boolean" => V::Bool(a[1].as_bool().unwrap()),
        "integer" => V::Int(a[1].as_i64().unwrap()),
        "float" => {
            assert!(a[1].is_f64());
            V::Float(a[1].as_f64().unwrap())
        }
        "string" => V::String(text(&a[1]).into()),
        "array" => V::Array(list(&a[1]).iter().map(runtime).collect()),
        "object" => V::Object(
            list(&a[1])
                .iter()
                .map(|p| {
                    let p = list(p);
                    assert_eq!(p.len(), 2);
                    (text(&p[0]).into(), runtime(&p[1]))
                })
                .collect(),
        ),
        _ => panic!("runtime metadata constructor kind"),
    }
}
fn bounds(v: &Value) -> bap::Result<Bounds> {
    Bounds::new(Some(&V::Object(
        map(v)
            .iter()
            .map(|(k, n)| (k.clone(), V::Int(n.as_i64().unwrap())))
            .collect(),
    )))
}
#[derive(Clone, PartialEq, Eq)]
enum Step {
    Key(String),
    Index(usize),
}
fn child(path: &[Step], step: Step) -> Vec<Step> {
    let mut p = path.to_vec();
    p.push(step);
    p
}
struct Inputs {
    floats: Vec<(Vec<Step>, f64)>,
}
impl Inputs {
    fn recipes(v: &Value) -> Self {
        let mut floats: Vec<(Vec<Step>, f64)> = vec![];
        for row in list(v) {
            closed(row, &["path", "kind", "value"]);
            assert_eq!(text(&row["kind"]), "float_lexeme");
            let p: Vec<Step> = list(&row["path"])
                .iter()
                .map(|v| {
                    if let Some(s) = v.as_str() {
                        Step::Key(s.into())
                    } else {
                        Step::Index(v.as_u64().unwrap().try_into().unwrap())
                    }
                })
                .collect();
            assert!(!p.is_empty() && p.len() <= 64);
            assert!(floats
                .iter()
                .all(|(q, _)| !p.starts_with(q) && !q.starts_with(&p)));
            let f = match text(&row["value"]) {
                "nan" => f64::NAN,
                "inf" => f64::INFINITY,
                "-inf" => f64::NEG_INFINITY,
                _ => panic!("finite restoration roster"),
            };
            floats.push((p, f));
        }
        Self { floats }
    }
    fn value(&self, v: &Value, p: &[Step]) -> Result<S, &'static str> {
        let m = v.as_object().ok_or("descriptor object")?;
        let kind = m
            .get("kind")
            .and_then(Value::as_str)
            .ok_or("descriptor kind")?;
        let exact =
            |keys: &[&str]| m.len() == keys.len() && keys.iter().all(|k| m.contains_key(*k));
        if kind == "null" {
            return if exact(&["kind"]) {
                Ok(S::Null)
            } else {
                Err("null payload")
            };
        }
        if kind == "list" {
            if !exact(&["kind", "items"]) {
                return Err("list shape");
            }
            let a = m["items"].as_array().ok_or("list payload")?;
            return a
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    self.value(
                        v,
                        &child(&child(p, Step::Key("items".into())), Step::Index(i)),
                    )
                })
                .collect::<Result<Vec<_>, _>>()
                .map(S::List);
        }
        if kind == "object" {
            if !exact(&["kind", "members"]) {
                return Err("object shape");
            }
            return self
                .members(&m["members"], &child(p, Step::Key("members".into())))
                .map(S::Object);
        }
        if !exact(&["kind", "value"]) {
            return Err("missing descriptor payload");
        }
        let value = &m["value"];
        Ok(match kind {
            "boolean" => S::Boolean(value.as_bool().ok_or("Boolean payload")?),
            "integer" => S::Integer(value.as_i64().ok_or("integer payload")?),
            "float" => {
                let path = child(p, Step::Key("value".into()));
                let f = if let Some((_, f)) = self.floats.iter().find(|(q, _)| q == &path) {
                    *f
                } else {
                    if !value.is_f64() {
                        return Err("native integer cannot enter Float");
                    }
                    value.as_f64().unwrap()
                };
                S::Float(f)
            }
            "string" => S::String(value.as_str().ok_or("string payload")?.into()),
            "enumeration" => S::Enumeration(value.as_str().ok_or("enum name")?.into()),
            _ => return Err("unknown SourceValue variant"),
        })
    }
    fn members(&self, v: &Value, p: &[Step]) -> Result<Vec<(String, S)>, &'static str> {
        v.as_array()
            .ok_or("member container")?
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let a = v.as_array().ok_or("member pair")?;
                if a.len() != 2 {
                    return Err("member arity");
                }
                Ok((
                    a[0].as_str().ok_or("member name")?.into(),
                    self.value(&a[1], &child(&child(p, Step::Index(i)), Step::Index(1)))?,
                ))
            })
            .collect()
    }
    fn path(v: &Value) -> Result<Vec<String>, &'static str> {
        v.as_array()
            .ok_or("path container")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("path member type"))
            .collect()
    }
    fn filter(&self, v: &Value, p: &[Step]) -> Result<Filter, &'static str> {
        let a = v.as_array().ok_or("filter container")?;
        let op = a.first().and_then(Value::as_str).ok_or("operator type")?;
        let arity = match op {
            "true" | "false" => 1,
            "and" | "or" | "not" | "is_null" => 2,
            "eq" | "ne" | "lt" | "lte" | "gt" | "gte" | "in" => 3,
            _ => return Err("unknown Filter variant"),
        };
        if a.len() != arity {
            return Err("Filter variant arity");
        }
        Ok(match op {
            "true" => Filter::True,
            "false" => Filter::False,
            "and" | "or" => {
                let base = child(p, Step::Index(1));
                let values = a[1]
                    .as_array()
                    .ok_or("children type")?
                    .iter()
                    .enumerate()
                    .map(|(i, v)| self.filter(v, &child(&base, Step::Index(i))))
                    .collect::<Result<Vec<_>, _>>()?;
                if op == "and" {
                    Filter::And(values)
                } else {
                    Filter::Or(values)
                }
            }
            "not" => Filter::Not(Box::new(self.filter(&a[1], &child(p, Step::Index(1)))?)),
            "is_null" => Filter::IsNull(Self::path(&a[1])?),
            "in" => {
                let base = child(p, Step::Index(2));
                let values = a[2]
                    .as_array()
                    .ok_or("in payload")?
                    .iter()
                    .enumerate()
                    .map(|(i, v)| self.value(v, &child(&base, Step::Index(i))))
                    .collect::<Result<Vec<_>, _>>()?;
                Filter::In(Self::path(&a[1])?, values)
            }
            _ => {
                let path = Self::path(&a[1])?;
                let value = self.value(&a[2], &child(p, Step::Index(2)))?;
                match op {
                    "eq" => Filter::Eq(path, value),
                    "ne" => Filter::Ne(path, value),
                    "lt" => Filter::Lt(path, value),
                    "lte" => Filter::Lte(path, value),
                    "gt" => Filter::Gt(path, value),
                    "gte" => Filter::Gte(path, value),
                    _ => unreachable!(),
                }
            }
        })
    }
    fn query(&self, v: &Value) -> Result<NormalizedQuery, &'static str> {
        let m = v.as_object().ok_or("query type")?;
        if m.len() != 7 || !FIELDS.iter().all(|k| m.contains_key(*k)) {
            return Err("NormalizedQuery closed fields");
        }
        let page = v["page"].as_object().ok_or("Page type")?;
        if !page
            .keys()
            .all(|k| matches!(k.as_str(), "limit" | "offset"))
        {
            return Err("unknown Page field");
        }
        let integer = |key: &str| {
            page.get(key)
                .map(|v| v.as_i64().ok_or("Page integer payload"))
                .transpose()
        };
        let sort = v["sort"]
            .as_array()
            .ok_or("sort type")?
            .iter()
            .map(|p| {
                let a = p.as_array().ok_or("sort pair")?;
                if a.len() != 2 {
                    return Err("sort tuple arity");
                }
                let d = match a[1].as_str() {
                    Some("asc") => Direction::Asc,
                    Some("desc") => Direction::Desc,
                    _ => return Err("Direction variant"),
                };
                Ok((Self::path(&a[0])?, d))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(NormalizedQuery {
            resource: v["resource"].as_str().ok_or("resource type")?.into(),
            field: v["field"].as_str().ok_or("field type")?.into(),
            arguments: self.members(&v["arguments"], &[Step::Key("arguments".into())])?,
            filter: self.filter(&v["filter"], &[Step::Key("filter".into())])?,
            selections: v["selections"]
                .as_array()
                .ok_or("selections type")?
                .iter()
                .map(Self::path)
                .collect::<Result<Vec<_>, _>>()?,
            sort,
            page: Page {
                limit: integer("limit")?,
                offset: integer("offset")?,
            },
        })
    }
}
fn expected_static() -> BTreeSet<String> {
    [
        "float-from-integer-refused",
        "integer-from-boolean-refused",
        "unknown-descriptor",
        "missing-enum-name",
        "unknown-direction",
        "unknown-operator",
        "bad-arity",
        "page-float",
        "page-boolean",
        "page-unknown",
        "missing-arguments",
        "missing-field",
        "missing-filter",
        "missing-page",
        "missing-resource",
        "missing-selections",
        "missing-sort",
        "unknown-query-member",
        "sample-float-payload-is-not-guessed",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}
#[test]
fn independent_query_corpus_runtime_and_constructor_partition() {
    let folder = folder();
    let raw = read(&folder.join("index.json"));
    assert_eq!(sha(&raw), PIN, "mandatory audited corpus pin");
    let index: Value = serde_json::from_slice(&raw).unwrap();
    closed(
        &index,
        &[
            "artifact_format",
            "reference_source_sha256",
            "independent_digest_reference_sha256",
            "input_schema_sha256",
            "files",
            "case_count",
            "counts",
            "relation_count",
            "engine_capture_receipt_sha256",
            "engine_origin_count",
        ],
    );
    assert_eq!(
        text(&index["artifact_format"]),
        "io.bounded-authority/query-projection"
    );
    assert_eq!(index["case_count"], 152);
    assert_eq!(index["counts"]["valid"], 69);
    assert_eq!(index["counts"]["invalid"], 80);
    assert_eq!(index["counts"]["construction_refusal"], 3);
    assert_eq!(index["relation_count"], 31);
    assert_eq!(index["engine_origin_count"], 8);
    assert_eq!(
        text(&index["engine_capture_receipt_sha256"]),
        "ed3d1a7b6f5e009750d39ea60e1a2884fd2d1de5460ddfb40746b99ff5550659"
    );
    let roster = [
        "projection-cases-a.json",
        "projection-cases-b.json",
        "projection-cases-c.json",
        "projection-cases-d.json",
        "projection-cases-e.json",
        "projection-cases-f.json",
        "relations.json",
    ];
    let mut files = BTreeMap::new();
    for row in list(&index["files"]) {
        closed(row, &["path", "bytes", "sha256"]);
        let name = text(&row["path"]);
        assert!(roster.contains(&name));
        let raw = read(&folder.join(name));
        assert_eq!(raw.len() as u64, row["bytes"].as_u64().unwrap());
        assert_eq!(sha(&raw), text(&row["sha256"]));
        assert!(files
            .insert(
                name.to_owned(),
                serde_json::from_slice::<Value>(&raw).unwrap()
            )
            .is_none());
    }
    assert_eq!(files.len(), 7);
    let mut rows = vec![];
    for name in &roster[..6] {
        closed(&files[*name], &["cases"]);
        rows.extend(list(&files[*name]["cases"]).iter());
    }
    assert_eq!(rows.len(), 152);
    let mut engine_ids = BTreeSet::new();
    let mut ids = BTreeSet::new();
    let mut statics = BTreeSet::new();
    let (
        mut calls,
        mut valid,
        mut invalid,
        mut constructors,
        mut artifacts,
        mut decodes,
        mut requests,
    ) = (0, 0, 0, 0, 0, 0, 0);
    let mut outputs = BTreeMap::new();
    let mut values = BTreeMap::new();
    assert!(
        Bounds::new(Some(&V::Object(vec![]))).is_ok(),
        "positive Bounds constructor"
    );
    for row in rows {
        closed(
            row,
            &[
                "id",
                "surface",
                "bounds",
                "configured_operation",
                "origin",
                "obligation_class",
                "input_json_hex_chunks",
                "runtime_recipes",
                "expected",
            ],
        );
        let id = text(&row["id"]);
        assert!(ids.insert(id.to_owned()));
        let want = text(&row["expected"]["verdict"]);
        match text(&row["origin"]["kind"]) {
            "constructed_table" => closed(&row["origin"], &["kind"]),
            "engine_capture" => {
                closed(&row["origin"], &["kind", "capture_id"]);
                assert!(engine_ids.insert(text(&row["origin"]["capture_id"]).to_owned()));
            }
            _ => panic!("origin closure"),
        }

        let source: Value = serde_json::from_slice(&chunks(&row["input_json_hex_chunks"])).unwrap();
        let b = match bounds(&row["bounds"]) {
            Ok(b) => b,
            Err(Invalid) => {
                assert_eq!(want, "construction_refusal", "{id}");
                assert_eq!(row["expected"]["api_executed"], false);
                constructors += 1;
                continue;
            }
        };
        let recipes = Inputs::recipes(&row["runtime_recipes"]);
        let result = match text(&row["surface"]) {
            "project" => match recipes.query(&source) {
                Ok(q) => {
                    calls += 1;
                    project(&q, &b)
                }
                Err(reason) => {
                    assert_eq!(
                        text(&row["obligation_class"]),
                        "runtime_or_static",
                        "{id}: {reason}"
                    );
                    assert_eq!(want, "invalid");
                    assert!(
                        expected_static().contains(id),
                        "unaccounted native boundary {id}"
                    );
                    statics.insert(id.to_owned());
                    continue;
                }
            },
            "artifact" => {
                closed(&source, &["runtime_algebra"]);
                calls += 1;
                artifact(&runtime(&source["runtime_algebra"]), &b).map(|bytes| {
                    assert_eq!(
                        want, "valid",
                        "{id}: primary Artifact unexpectedly accepted"
                    );
                    decodes += 1;
                    decode(&bytes, &b).expect("admitted artifact inverse")
                })
            }
            "decode" => {
                closed(&source, &["raw_hex"]);
                calls += 1;
                decode(&hex(text(&source["raw_hex"])), &b)
            }
            _ => panic!("surface closure"),
        };
        if id.starts_with("semantic-source-node-") {
            println!("BAP_QUERY_SOURCE_NODES {id} accepted={}", result.is_ok());
        }
        if want == "invalid" {
            assert_eq!(result, Err(Invalid), "{id}");
            invalid += 1;
            continue;
        }
        assert_eq!(want, "valid");
        let value = result.unwrap_or_else(|_| panic!("{id} expected valid native API"));
        valid += 1;
        let expected_value: Value =
            serde_json::from_slice(&chunks(&row["expected"]["projected_typed_json_hex_chunks"]))
                .unwrap();
        assert_eq!(
            value,
            expected(&expected_value),
            "{id}: exact tagged result"
        );
        values.insert(id.to_owned(), value.clone());
        artifacts += 1;
        let actual = artifact(&value, &b);
        if text(&row["expected"]["artifact"]["verdict"]) == "invalid" {
            assert_eq!(actual, Err(Invalid), "{id}: artifact-only refusal");
            assert_eq!(
                text(&row["expected"]["decode_artifact"]["verdict"]),
                "not_invoked"
            );
        } else {
            let actual = actual.unwrap_or_else(|_| panic!("{id}: artifact expected valid"));
            assert_eq!(
                actual,
                chunks(&row["expected"]["artifact_hex_chunks"]),
                "{id}: exact artifact"
            );
            let base64 = list(&row["expected"]["artifact_base64url_chunks"])
                .iter()
                .map(text)
                .collect::<String>();
            assert_eq!(bap::base64url_encode(&actual), base64.as_bytes());
            let digest = bap::detached_artifact::artifact_digest(&actual, &b).unwrap();
            assert_eq!(
                digest.as_slice(),
                hex(text(&row["expected"]["artifact_digest_hex"]))
            );
            assert_eq!(
                bap::base64url_encode(&digest),
                text(&row["expected"]["artifact_digest_base64url"]).as_bytes()
            );
            decodes += 1;
            assert_eq!(decode(&actual, &b).unwrap(), value, "{id}: inverse");
            outputs.insert(id.to_owned(), actual);
        }
        requests += 1;
        let digest = bap::v2::request_digest(text(&row["configured_operation"]), &value, &b);
        if text(&row["expected"]["configured_request"]["verdict"]) == "invalid" {
            assert_eq!(digest, Err(Invalid), "{id}: configured P refusal")
        } else {
            assert_eq!(
                digest.unwrap(),
                text(&row["expected"]["configured_request"]["digest_base64url"]).as_bytes(),
                "{id}: actual configured request digest"
            )
        }
    }
    assert_eq!((calls, valid, invalid, constructors), (130, 69, 61, 3));
    assert_eq!(statics, expected_static());
    assert_eq!(engine_ids.len(), 8);
    let relations = list(&files["relations.json"]);
    assert_eq!(relations.len(), 31);
    for row in relations {
        closed(row, &["kind", "left", "right"]);
        let left = text(&row["left"]);
        let right = text(&row["right"]);
        match text(&row["kind"]) {
            "projection_equal" => assert_eq!(values[left], values[right]),
            "equal" => assert_eq!(outputs[left], outputs[right]),
            "unequal" => assert_ne!(outputs[left], outputs[right]),
            _ => panic!("relation closure"),
        }
    }
    println!("BAP_QUERY_CORPUS primary={calls} valid={valid} invalid={invalid} bounds={constructors} compiler_obligations={} relations={} artifact_calls={artifacts} decode_calls={decodes} request_calls={requests}",statics.len(),relations.len());
    println!(
        "BAP_QUERY_STATIC_IDS {}",
        statics.into_iter().collect::<Vec<_>>().join(",")
    );
}
