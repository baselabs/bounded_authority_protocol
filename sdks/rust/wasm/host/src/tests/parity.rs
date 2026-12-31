use super::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn loose(v: &Value) -> JsonValue {
    match v {
        Value::Null => JsonValue::Null,
        Value::Bool(v) => JsonValue::Bool(*v),
        Value::String(v) => JsonValue::String(v.clone()),
        Value::Number(v) => v
            .as_i64()
            .map(JsonValue::Int)
            .unwrap_or_else(|| JsonValue::Float(v.as_f64().unwrap())),
        Value::Array(v) => JsonValue::Array(v.iter().map(loose).collect()),
        Value::Object(v) => {
            JsonValue::Object(v.iter().map(|(k, v)| (k.clone(), loose(v))).collect())
        }
    }
}
fn raw_value(w: &mut abi::Writer<'_>, value: &Value) -> bap::Result<()> {
    match value {
        Value::Null => w.byte(0)?,
        Value::Bool(false) => w.byte(1)?,
        Value::Bool(true) => w.byte(2)?,
        Value::String(s) => {
            w.byte(5)?;
            w.text(s, u64::MAX)?;
        }
        Value::Number(n) => {
            if let Some(n) = n.as_i64() {
                w.byte(3)?;
                w.i64(n)?;
            } else {
                w.byte(4)?;
                w.u64(n.as_f64().unwrap().to_bits())?;
            }
        }
        Value::Array(a) => {
            w.byte(6)?;
            w.u32(a.len() as u32)?;
            for v in a {
                raw_value(w, v)?;
            }
        }
        Value::Object(o) => {
            w.byte(7)?;
            w.u32(o.len() as u32)?;
            for (k, v) in o {
                w.text(k, u64::MAX)?;
                raw_value(w, v)?;
            }
        }
    }
    Ok(())
}
fn raw_bounds(w: &mut abi::Writer<'_>, value: Option<&Value>) -> bap::Result<()> {
    let empty = serde_json::Map::new();
    let m = value.and_then(Value::as_object).unwrap_or(&empty);
    w.u32(m.len() as u32)?;
    for (k, v) in m {
        w.text(k, u64::MAX)?;
        w.u64(
            v.as_u64()
                .expect("bounded corpus override is unsigned integer"),
        )?;
    }
    Ok(())
}
fn native_bounds(e: &Value) -> bap::Result<Bounds> {
    e.get("bounds")
        .map_or_else(|| Ok(Bounds::maximum()), |v| Bounds::new(Some(&loose(v))))
}
fn nonce(e: &Value) -> NonceMode {
    match e.get("nonce") {
        Some(Value::String(s)) => NonceMode::Required(s.clone()),
        Some(Value::Object(m)) => NonceMode::Required(m["required"].as_str().unwrap().into()),
        _ => NonceMode::NotRequired,
    }
}
fn expected_http(e: &Value) -> bap::Result<ExpectedEnvelope> {
    Ok(ExpectedEnvelope {
        trusted_issuer: PublicIssuer {
            key_id: e["trusted_issuer"]["key_id"].as_str().unwrap().into(),
            public_key: b64(&e["trusted_issuer"]["public_key"]),
        },
        issuer: e["issuer"].as_str().unwrap().into(),
        audience: e["audience"].as_str().unwrap().into(),
        method: e["method"].as_str().unwrap().into(),
        target_uri: e["target_uri"].as_str().unwrap().into(),
        invocation_id: e["invocation_id"].as_str().unwrap().into(),
        operation: e["operation"].as_str().unwrap().into(),
        cast_arguments: loose(&e["cast_arguments"]),
        evaluation_time: e["evaluation_time"].as_i64().unwrap(),
        clock_skew: e["clock_skew"].as_u64().unwrap(),
        proof_max_age: e["proof_max_age"].as_u64().unwrap(),
        nonce: nonce(e),
        bounds: native_bounds(e)?,
    })
}
fn native_http(route: abi::Route, creds: &Credentials, e: &Value) -> bap::Result<EnvelopeFacts> {
    let e = expected_http(e)?;
    if route == abi::Route::Http(3) {
        return bap::v3::check_envelope(
            creds,
            &bap::v3::ExpectedRequest {
                trusted_issuer: bap::v3::TrustedIssuer {
                    key_id: e.trusted_issuer.key_id,
                    public_key: e
                        .trusted_issuer
                        .public_key
                        .try_into()
                        .map_err(|_| Invalid)?,
                },
                issuer: e.issuer,
                audience: e.audience,
                method: e.method,
                target_uri: e.target_uri,
                invocation_id: e.invocation_id,
                operation: e.operation,
                cast_arguments: e.cast_arguments,
                evaluation_time: e.evaluation_time,
                skew: e.clock_skew,
                proof_max_age: e.proof_max_age,
                nonce_mode: e.nonce,
                bounds: e.bounds,
            },
        );
    }
    let e = bap::types::ExpectedRequest {
        trusted_issuer: bap::types::TrustedIssuer {
            key_id: e.trusted_issuer.key_id,
            public_key: e
                .trusted_issuer
                .public_key
                .try_into()
                .map_err(|_| Invalid)?,
        },
        issuer: e.issuer,
        audience: e.audience,
        method: e.method,
        target_uri: e.target_uri,
        invocation_id: e.invocation_id,
        operation: e.operation,
        cast_arguments: e.cast_arguments,
        evaluation_time: e.evaluation_time,
        skew: e.clock_skew,
        proof_max_age: e.proof_max_age,
        nonce_mode: e.nonce,
        bounds: e.bounds,
    };
    match route {
        abi::Route::Http(1) => bap::check_envelope(creds, &e),
        abi::Route::Http(2) => bap::v2::check_envelope(creds, &e),
        abi::Route::Loopback => bap::check_local_loopback_http_envelope(creds, &e),
        _ => Err(Invalid),
    }
}
fn frame_grant(i: &Value) -> Vec<u8> {
    let mut frame = vec![0; REQUEST_SLOT];
    let mut w = abi::Writer::new(&mut frame);
    for name in ["compact", "key_id"] {
        w.text(i[name].as_str().unwrap(), u64::MAX).unwrap();
    }
    w.field(&b64(&i["public_key"]), u64::MAX).unwrap();
    for name in ["issuer", "audience"] {
        w.text(i[name].as_str().unwrap(), u64::MAX).unwrap();
    }
    w.i64(i["evaluation_time"].as_i64().unwrap()).unwrap();
    w.u32(i["clock_skew"].as_u64().unwrap() as u32).unwrap();
    raw_bounds(&mut w, i.get("bounds")).unwrap();
    let len = w.at;
    frame.truncate(len);
    frame
}
fn frame_envelope(creds: &Credentials, e: &Value, artifact: bool) -> Vec<u8> {
    let mut args = vec![0; REQUEST_SLOT];
    let mut aw = abi::Writer::new(&mut args);
    raw_value(&mut aw, &e["cast_arguments"]).unwrap();
    let args_len = aw.at;
    let mut frame = vec![0; REQUEST_SLOT];
    let mut w = abi::Writer::new(&mut frame);
    w.field(&creds.grant, u64::MAX).unwrap();
    w.field(&creds.proof, u64::MAX).unwrap();
    w.text(e["trusted_issuer"]["key_id"].as_str().unwrap(), u64::MAX)
        .unwrap();
    w.field(&b64(&e["trusted_issuer"]["public_key"]), u64::MAX)
        .unwrap();
    for name in ["issuer", "audience"] {
        w.text(e[name].as_str().unwrap(), u64::MAX).unwrap();
    }
    if artifact {
        w.field(&b64(&e["artifact_digest"]), u64::MAX).unwrap();
        w.text(e["artifact_format"].as_str().unwrap(), u64::MAX)
            .unwrap();
    } else {
        for name in ["method", "target_uri"] {
            w.text(e[name].as_str().unwrap(), u64::MAX).unwrap();
        }
    }
    for name in ["invocation_id", "operation"] {
        w.text(e[name].as_str().unwrap(), u64::MAX).unwrap();
    }
    w.field(&args[..args_len], u64::MAX).unwrap();
    w.i64(e["evaluation_time"].as_i64().unwrap()).unwrap();
    w.u32(e["clock_skew"].as_u64().unwrap() as u32).unwrap();
    w.u32(e["proof_max_age"].as_u64().unwrap() as u32).unwrap();
    match nonce(e) {
        NonceMode::NotRequired => w.byte(0).unwrap(),
        NonceMode::Required(n) => {
            w.byte(1).unwrap();
            w.text(&n, u64::MAX).unwrap();
        }
    }
    raw_bounds(&mut w, e.get("bounds")).unwrap();
    let len = w.at;
    frame.truncate(len);
    frame
}
fn grant_native(major: u32, i: &Value) -> bap::Result<GrantFacts> {
    let e = ExpectedGrant {
        issuer: i["issuer"].as_str().unwrap().into(),
        audience: i["audience"].as_str().unwrap().into(),
        evaluation_time: i["evaluation_time"].as_i64().unwrap(),
        skew: i["clock_skew"].as_u64().unwrap(),
        bounds: native_bounds(i)?,
    };
    let public = b64(&i["public_key"]);
    let key_id = i["key_id"].as_str().unwrap().to_string();
    let bytes = i["compact"].as_str().unwrap().as_bytes();
    match major {
        1 => bap::verify_grant(
            bytes,
            &bap::types::TrustedIssuer {
                key_id,
                public_key: public.try_into().map_err(|_| Invalid)?,
            },
            &e,
        ),
        2 => bap::v2::verify_grant(
            bytes,
            &bap::types::TrustedIssuer {
                key_id,
                public_key: public.try_into().map_err(|_| Invalid)?,
            },
            &e,
        ),
        3 => bap::v3::verify_grant(
            bytes,
            &bap::v3::TrustedIssuer {
                key_id,
                public_key: public.try_into().map_err(|_| Invalid)?,
            },
            &e,
        ),
        _ => Err(Invalid),
    }
}
struct Measured {
    engine: Engine,
    module: Module,
    maximum: u64,
    count: usize,
    routes: BTreeMap<String, usize>,
}
impl Measured {
    fn new() -> Self {
        let engine = engine().unwrap();
        let module = Module::new(&engine, module_bytes()).unwrap();
        Self {
            engine,
            module,
            maximum: 0,
            count: 0,
            routes: BTreeMap::new(),
        }
    }
    fn call(&mut self, route: abi::Route, request: &[u8]) -> bap::Result<Vec<u8>> {
        let limiter = StoreLimitsBuilder::new()
            .memory_size(MEMORY_MAXIMUM)
            .instances(1)
            .memories(1)
            .tables(1)
            .table_elements(32768)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&self.engine, limiter);
        store.limiter(|s| s);
        store.set_fuel(2_000_000_000).unwrap();
        store.set_epoch_deadline(1);
        let instance = Instance::new(&mut store, &self.module, &[]).unwrap();
        let (status, bytes, consumed) =
            raw_call(&mut store, &instance, route, request, request.len() as u32);
        self.maximum = self.maximum.max(consumed);
        self.count += 1;
        *self
            .routes
            .entry(format!("{}:{}", route.name(), route.major().unwrap()))
            .or_default() += 1;
        assert!(matches!(status, 0 | 1), "only two protocol result codes");
        if status == 1 {
            Ok(bytes)
        } else {
            Err(Invalid)
        }
    }
}
fn files(root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            paths.extend(files(&path));
        } else if path.extension().is_some_and(|e| e == "json") {
            paths.push(path);
        }
    }
    paths.sort();
    paths
}
fn assert_indexes() {
    let expected: Value =
        serde_json::from_str(include_str!("../../tests/data/corpus-index-digests.json")).unwrap();
    for (name, want) in expected.as_object().unwrap() {
        let bytes = std::fs::read(root().join(name)).unwrap();
        assert_eq!(
            Sha256::digest(&bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            want.as_str().unwrap(),
            "index {name}"
        );
        let index: Value = serde_json::from_slice(&bytes).unwrap();
        let parent = root().join(name).parent().unwrap().to_path_buf();
        for entry in index["files"].as_array().unwrap() {
            let path = entry["path"].as_str().unwrap();
            let got = Sha256::digest(std::fs::read(parent.join(path)).unwrap());
            if let Some(want) = entry["sha256"].as_str() {
                assert_eq!(
                    got.iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>(),
                    want,
                    "{path}"
                );
            } else {
                assert_eq!(
                    bap::base64url_encode(&got),
                    entry["sha256_base64url"].as_str().unwrap().as_bytes(),
                    "{path}"
                );
            }
        }
    }
}
#[test]
fn certified_routes_agree_inside_engine_with_exact_facts_and_measured_fuel() {
    assert_indexes();
    let mut measured = Measured::new();
    for (index, default_major, expected_count) in [
        ("conformance/priv/conformance/v1/corpus/index.json", 1, 39),
        ("conformance/priv/conformance/v2/corpus/index.json", 2, 43),
        ("conformance/priv/conformance/v3/corpus/index.json", 3, 51),
        (
            "conformance/priv/conformance/strict-ed25519/index.json",
            0,
            226,
        ),
    ] {
        let mut count = 0;
        let cases_dir = root().join(index).parent().unwrap().join("cases");
        for path in files(&cases_dir) {
            let data = json(path);
            let Some(cases) = data.get("cases").and_then(Value::as_array) else {
                continue;
            };
            for case in cases {
                let surface = case["surface"].as_str().unwrap();
                if !matches!(surface, "verify_grant" | "check_envelope") {
                    continue;
                }
                let id = case["id"].as_str().unwrap();
                let major = case
                    .get("major")
                    .and_then(Value::as_u64)
                    .map(|m| m as u32)
                    .unwrap_or(default_major);
                let input = &case["input"];
                if surface == "verify_grant" {
                    let native = grant_native(major, input);
                    let frame = frame_grant(input);
                    let actual =
                        measured
                            .call(abi::Route::Grant(major), &frame)
                            .and_then(|bytes| {
                                let mut reader = abi::Reader::new(&bytes);
                                let facts = abi::read_grant(&mut reader, major)?;
                                reader.end()?;
                                Ok(facts)
                            });
                    assert_eq!(actual, native, "{id} facts");
                    assert_eq!(
                        actual.is_ok(),
                        case["expected"]["verdict"] == "valid",
                        "{id} verdict"
                    );
                } else {
                    let credentials = Credentials {
                        grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
                        proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
                    };
                    let e = &input["expected"];
                    let native = native_http(abi::Route::Http(major), &credentials, e);
                    let frame = frame_envelope(&credentials, e, false);
                    let actual = measured
                        .call(abi::Route::Http(major), &frame)
                        .and_then(|bytes| abi::read_envelope(&bytes, major));
                    assert_eq!(actual, native, "{id} facts");
                    assert_eq!(
                        actual.is_ok(),
                        case["expected"]["verdict"] == "valid",
                        "{id} verdict"
                    );
                }
                count += 1;
            }
        }
        assert_eq!(count, expected_count, "certified route count for {index}");
    }
    let dir =
        root().join("conformance/priv/conformance/application-profiles/local-loopback-http/v1");
    let profile = json(dir.join("profile.json"));
    let cases = json(dir.join("proof-cases.json"));
    let mut expected = profile["request"].clone();
    expected["issuer"] = profile["issuer"]["issuer"].clone();
    expected["audience"] = profile["issuer"]["audience"].clone();
    expected["trusted_issuer"] =
        json!({"key_id":profile["issuer"]["key_id"],"public_key":profile["issuer"]["public_key"]});
    expected["target_uri"] = profile["proofs"]["ipv4"]["target_uri"].clone();
    expected["nonce"] = json!({"required":profile["proofs"]["ipv4"]["nonce"]});
    for case in cases.as_array().unwrap() {
        let mut e = expected.clone();
        if let Some(overrides) = case["expected_overrides"].as_object() {
            for (name, value) in overrides {
                if name == "trusted_issuer_public_key" {
                    e["trusted_issuer"]["public_key"] = value.clone();
                } else {
                    e[name] = value.clone();
                }
            }
        }
        let credentials = Credentials {
            grant: profile["grant_compact"]
                .as_str()
                .unwrap()
                .as_bytes()
                .to_vec(),
            proof: case["compact"].as_str().unwrap().as_bytes().to_vec(),
        };
        let native = native_http(abi::Route::Loopback, &credentials, &e);
        let frame = frame_envelope(&credentials, &e, false);
        let actual = measured
            .call(abi::Route::Loopback, &frame)
            .and_then(|bytes| abi::read_envelope(&bytes, 1));
        assert_eq!(actual, native, "{} loopback facts", case["id"]);
        assert_eq!(
            actual.is_ok(),
            case["envelope_local"].as_bool().unwrap(),
            "{} loopback verdict",
            case["id"]
        );
    }
    let dir = root().join("conformance/priv/conformance/application-profiles/detached-artifact");
    let profile = json(dir.join("profile.json"));
    let mut count = 0;
    for name in ["proof-cases.json", "proof-edge-cases.json"] {
        for case in json(dir.join(name)).as_array().unwrap() {
            let mut e = profile["expected"].clone();
            if let Some(overrides) = case["expected_overrides"].as_object() {
                for (k, v) in overrides {
                    e[k] = v.clone();
                }
            }
            e["trusted_issuer"] = profile["issuer"].clone();
            if let Some(bounds) = case.get("bounds") {
                e["bounds"] = bounds.clone();
            }
            let credentials = Credentials {
                grant: case
                    .get("grant_compact")
                    .unwrap_or(&profile["grant_compact"])
                    .as_str()
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
                proof: case["compact"].as_str().unwrap().as_bytes().to_vec(),
            };
            let raw = frame_envelope(&credentials, &e, true);
            let actual = measured
                .call(abi::Route::Artifact, &raw)
                .and_then(|bytes| abi::read_artifact(&bytes));
            let native = native_artifact(&credentials, &e);
            assert_eq!(actual, native, "{} artifact facts", case["id"]);
            assert_eq!(
                actual.is_ok(),
                case["expected"]["verify"] == "valid",
                "{} artifact verdict",
                case["id"]
            );
            count += 1;
        }
    }
    assert_eq!(count, 112);
    assert_eq!(measured.count, 479);
    let generated =
        json(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/maximum-workloads.json"));
    let generated = generated.as_array().unwrap();
    assert_eq!(generated.len(), 9);
    for case in generated {
        let major = case["major"].as_u64().unwrap() as u32;
        let input = &case["input"];
        match case["route"].as_str().unwrap() {
            "grant" => {
                let native = grant_native(major, input);
                assert!(native.is_ok(), "{} native maximum grant", case["id"]);
                let raw = frame_grant(input);
                let actual = measured
                    .call(abi::Route::Grant(major), &raw)
                    .and_then(|bytes| {
                        let mut reader = abi::Reader::new(&bytes);
                        let facts = abi::read_grant(&mut reader, major)?;
                        reader.end()?;
                        Ok(facts)
                    });
                assert_eq!(actual, native, "{} maximum grant", case["id"]);
            }
            name => {
                let credentials = Credentials {
                    grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
                    proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
                };
                let e = &input["expected"];
                let route = match name {
                    "http" => abi::Route::Http(major),
                    "loopback" => abi::Route::Loopback,
                    "artifact" => abi::Route::Artifact,
                    _ => panic!("unknown generated route"),
                };
                let raw = frame_envelope(&credentials, e, name == "artifact");
                if name == "artifact" {
                    let native = native_artifact(&credentials, e);
                    assert!(native.is_ok(), "{} native maximum artifact", case["id"]);
                    let actual = measured
                        .call(route, &raw)
                        .and_then(|bytes| abi::read_artifact(&bytes));
                    assert_eq!(actual, native, "{} maximum artifact", case["id"]);
                } else {
                    let native = native_http(route, &credentials, e);
                    assert!(native.is_ok(), "{} native maximum envelope", case["id"]);
                    let actual = measured
                        .call(route, &raw)
                        .and_then(|bytes| abi::read_envelope(&bytes, major));
                    assert_eq!(actual, native, "{} maximum envelope", case["id"]);
                }
            }
        }
    }
    assert_eq!(measured.count, 488);
    let identifiers: Vec<_> = generated
        .iter()
        .map(|case| case["id"].as_str().unwrap())
        .collect();
    let (archive_maximum, archive_count, archive_peak) =
        super::archive_tests::measure(&module_bytes());
    let mut routes = measured.routes;
    routes.insert("bap_verify_offline_anchored_export:1".into(), archive_count);
    let mut identifiers = identifiers;
    identifiers.extend(["maximum-minimal-rows", "maximum-slot-rows"]);
    let metrics = json!({"maximum_consumed":measured.maximum,"budget":395669028u64,"archive_maximum_consumed":archive_maximum,"archive_budget":archive_maximum.checked_mul(4).unwrap(),"case_count":measured.count+archive_count,"routes":routes,"generated_cases":identifiers});
    assert!(archive_peak <= MEMORY_MAXIMUM && measured.maximum <= 395669028u64);

    if let Some(path) = std::env::var_os("BAP_WASM_METRICS") {
        std::fs::write(path, serde_json::to_vec(&metrics).unwrap()).unwrap();
    }
    println!("real-engine parity and fuel: {metrics}");
}

fn native_artifact(credentials: &Credentials, e: &Value) -> bap::Result<ArtifactFacts> {
    bap::detached_artifact::check_detached_artifact_envelope(credentials, &expected_artifact(e)?)
}
fn expected_artifact(e: &Value) -> bap::Result<ExpectedArtifact> {
    let digest = b64(&e["artifact_digest"]).try_into().map_err(|_| Invalid)?;
    let expected = ExpectedArtifact {
        trusted_issuer: bap::types::TrustedIssuer {
            key_id: e["trusted_issuer"]["key_id"].as_str().unwrap().into(),
            public_key: b64(&e["trusted_issuer"]["public_key"])
                .try_into()
                .map_err(|_| Invalid)?,
        },
        issuer: e["issuer"].as_str().unwrap().into(),
        audience: e["audience"].as_str().unwrap().into(),
        invocation_id: e["invocation_id"].as_str().unwrap().into(),
        operation: e["operation"].as_str().unwrap().into(),
        cast_arguments: loose(&e["cast_arguments"]),
        artifact_digest: digest,
        artifact_format: e["artifact_format"].as_str().unwrap().into(),
        evaluation_time: e["evaluation_time"].as_i64().unwrap(),
        clock_skew: e["clock_skew"].as_u64().unwrap(),
        proof_max_age: e["proof_max_age"].as_u64().unwrap(),
        nonce: e["nonce"].as_str().map(str::to_string),
        bounds: native_bounds(e)?,
    };
    Ok(expected)
}

#[path = "raw_abi.rs"]
mod raw_abi;
