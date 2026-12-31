//! Invoke every real export directly, bypassing the reference serializer.
use super::*;
fn replace(raw: &[u8], field: &[u8], value: &[u8]) -> Vec<u8> {
    let at = field.as_ptr() as usize - raw.as_ptr() as usize;
    let mut result = raw[..at - 4].to_vec();
    result.extend_from_slice(&(value.len() as u32).to_be_bytes());
    result.extend_from_slice(value);
    result.extend_from_slice(&raw[at + field.len()..]);
    result
}
fn overrides(raw: &[u8], entries: &[(&str, u64)]) -> Vec<u8> {
    let mut result = raw[..raw.len() - 4].to_vec();
    result.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for (name, value) in entries {
        result.extend_from_slice(&(name.len() as u32).to_be_bytes());
        result.extend_from_slice(name.as_bytes());
        result.extend_from_slice(&value.to_be_bytes());
    }
    result
}
#[test]
fn raw_widths_tightened_limits_and_unknown_majors_refuse_before_allocation() {
    let release = module_bytes();
    let instrumented = control_bytes("BAP_WASM_INSTRUMENTED", "instrumented");
    let initial = inventory(&release).unwrap()["memory"]["initial_pages"]
        .as_u64()
        .unwrap() as usize
        * 65536;
    let generated =
        json(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/maximum-workloads.json"));
    let engines = [engine().unwrap(), engine().unwrap()];
    let modules = [
        Module::new(&engines[0], &release).unwrap(),
        Module::new(&engines[1], &instrumented).unwrap(),
    ];
    let mut count = 0;
    for case in generated.as_array().unwrap() {
        let major = case["major"].as_u64().unwrap() as u32;
        let input = &case["input"];
        let name = case["route"].as_str().unwrap();
        let route = match name {
            "grant" => abi::Route::Grant(major),
            "http" => abi::Route::Http(major),
            "loopback" => abi::Route::Loopback,
            "artifact" => abi::Route::Artifact,
            _ => panic!("route"),
        };
        let raw = if name == "grant" {
            frame_grant(input)
        } else {
            frame_envelope(
                &Credentials {
                    grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
                    proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
                },
                &input["expected"],
                name == "artifact",
            )
        };
        let parsed = abi::preflight(route, &raw).unwrap();
        let mut cases: Vec<(String, Vec<u8>, abi::Route)> = Vec::new();
        for width in [0, 31, 33, 64, 66] {
            cases.push((
                format!("key width {width}"),
                replace(&raw, parsed.public_key, &vec![4; width]),
                route,
            ));
        }
        if major == 3 {
            let mut key = parsed.public_key.to_vec();
            key[0] = 3;
            cases.push((
                "SEC1 prefix".into(),
                replace(&raw, parsed.public_key, &key),
                route,
            ));
        }
        if let abi::Target::Artifact { digest, .. } = parsed.target {
            for width in [0, 31, 33] {
                cases.push((
                    format!("digest width {width}"),
                    replace(&raw, digest, &vec![1; width]),
                    route,
                ));
            }
            cases.push(("zero digest".into(), replace(&raw, digest, &[0; 32]), route));
        }
        for bound in [
            "artifact_bytes",
            "compact_bytes",
            "decoded_segment_bytes",
            "json_bytes",
            "total_nodes",
            "string_bytes",
            "array_items",
            "key_bytes",
            "depth",
        ] {
            cases.push((bound.into(), overrides(&raw, &[(bound, 1)]), route));
        }
        for entries in [
            vec![("compact_bytes", 65536), ("compact_bytes", 65536)],
            vec![("uri_bytes", 8192), ("compact_bytes", 65536)],
            vec![("total_nodes", u64::MAX)],
        ] {
            cases.push((
                "invalid bound ordering/count/value".into(),
                overrides(&raw, &entries),
                route,
            ));
        }
        if matches!(route, abi::Route::Grant(_) | abi::Route::Http(_)) {
            for unknown in [0, 4, u32::MAX] {
                let bad = if name == "grant" {
                    abi::Route::Grant(unknown)
                } else {
                    abi::Route::Http(unknown)
                };
                cases.push(("unknown major".into(), raw.clone(), bad));
            }
        }
        if name != "grant" {
            for n in [i64::MAX, i64::MIN] {
                let mut value = vec![3];
                value.extend_from_slice(&n.to_be_bytes());
                cases.push((
                    "integer magnitude both signs".into(),
                    replace(&raw, parsed.arguments, &value),
                    route,
                ));
            }
            for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1e30, -1e30] {
                let mut value = vec![4];
                value.extend_from_slice(&n.to_bits().to_be_bytes());
                cases.push((
                    "float finite/magnitude both signs".into(),
                    replace(&raw, parsed.arguments, &value),
                    route,
                ));
            }
        }
        for (engine, module) in engines.iter().zip(&modules) {
            // Positive control executes the exact route on the actual module.
            let (mut store, instance) =
                compiled_instance(engine, module, MEMORY_MAXIMUM, 2_000_000_000);
            assert_eq!(
                raw_call(&mut store, &instance, route, &raw, raw.len() as u32).0,
                1,
                "{} real route positive",
                case["id"]
            );
            let (mut store, instance) = compiled_instance(engine, module, initial, 2_000_000_000);
            let reset = instance
                .get_typed_func::<(), ()>(&mut store, "bap_reset_allocation_calls")
                .ok();
            let counter = instance
                .get_typed_func::<(), u32>(&mut store, "bap_allocation_calls")
                .ok();
            for (label, request, target) in &cases {
                if let Some(reset) = &reset {
                    reset.call(&mut store, ()).unwrap();
                }
                assert_eq!(
                    raw_call(
                        &mut store,
                        &instance,
                        *target,
                        request,
                        request.len() as u32
                    )
                    .0,
                    0,
                    "{} {label}",
                    case["id"]
                );
                if let Some(counter) = &counter {
                    assert_eq!(
                        counter.call(&mut store, ()).unwrap(),
                        0,
                        "{} {label} real allocator",
                        case["id"]
                    );
                }
            }
        }
        count += cases.len();
    }
    allocation_receipt("route-allocations.json", count);
}

fn response_valid(route: abi::Route, bytes: &[u8]) -> bool {
    match route {
        abi::Route::Grant(major) => {
            let mut reader = abi::Reader::new(bytes);
            abi::read_grant(&mut reader, major)
                .and_then(|_| reader.end())
                .is_ok()
        }
        abi::Route::Artifact => abi::read_artifact(bytes).is_ok(),
        _ => abi::read_envelope(bytes, route.major().unwrap()).is_ok(),
    }
}
#[test]
fn real_responses_have_closed_markers_widths_and_exact_eof() {
    let bytes = module_bytes();
    let engine = engine().unwrap();
    let module = Module::new(&engine, &bytes).unwrap();
    let generated =
        json(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/maximum-workloads.json"));
    for case in generated.as_array().unwrap() {
        let major = case["major"].as_u64().unwrap() as u32;
        let input = &case["input"];
        let name = case["route"].as_str().unwrap();
        let route = match name {
            "grant" => abi::Route::Grant(major),
            "http" => abi::Route::Http(major),
            "loopback" => abi::Route::Loopback,
            "artifact" => abi::Route::Artifact,
            _ => panic!("route"),
        };
        let raw = if name == "grant" {
            frame_grant(input)
        } else {
            frame_envelope(
                &Credentials {
                    grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
                    proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
                },
                &input["expected"],
                name == "artifact",
            )
        };
        let (mut store, instance) =
            compiled_instance(&engine, &module, MEMORY_MAXIMUM, 2_000_000_000);
        let (status, response, _) = raw_call(&mut store, &instance, route, &raw, raw.len() as u32);
        assert_eq!(status, 1);
        assert!(response_valid(route, &response));
        let mut reader = abi::Reader::new(&response);
        abi::read_grant(&mut reader, major).unwrap();
        let marker = reader.at - 1;
        for kind in [
            "major",
            "grant marker",
            "oversized length",
            "trailing byte",
            "truncation",
        ] {
            let mut bad = response.clone();
            match kind {
                "major" => bad[..8].copy_from_slice(&i64::MIN.to_be_bytes()),
                "grant marker" => bad[marker] = 1,
                "oversized length" => bad[8..12].copy_from_slice(&u32::MAX.to_be_bytes()),
                "trailing byte" => bad.push(0),
                "truncation" => {
                    bad.pop();
                }
                _ => unreachable!(),
            }
            assert!(!response_valid(route, &bad), "{} {kind}", case["id"]);
        }
        if matches!(route, abi::Route::Http(_) | abi::Route::Loopback) {
            let mut bad = response.clone();
            *bad.last_mut().unwrap() = 1;
            assert!(
                !response_valid(route, &bad),
                "{} envelope marker",
                case["id"]
            );
        }
    }
}

fn case_valid(route: abi::Route, input: &Value) -> bool {
    if let abi::Route::Grant(major) = route {
        return grant_native(major, input).is_ok();
    }
    let credentials = Credentials {
        grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
        proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
    };
    if route == abi::Route::Artifact {
        native_artifact(&credentials, &input["expected"]).is_ok()
    } else {
        native_http(route, &credentials, &input["expected"]).is_ok()
    }
}
fn host_case_valid(sandbox: &Sandbox, route: abi::Route, input: &Value) -> bool {
    if let abi::Route::Grant(major) = route {
        let expected = ExpectedGrant {
            issuer: input["issuer"].as_str().unwrap().into(),
            audience: input["audience"].as_str().unwrap().into(),
            evaluation_time: input["evaluation_time"].as_i64().unwrap(),
            skew: input["clock_skew"].as_u64().unwrap(),
            bounds: native_bounds(input).unwrap(),
        };
        return sandbox
            .verify_grant(
                major,
                input["compact"].as_str().unwrap().as_bytes(),
                &PublicIssuer {
                    key_id: input["key_id"].as_str().unwrap().into(),
                    public_key: b64(&input["public_key"]),
                },
                &expected,
            )
            .expect("actual engine")
            .is_ok();
    }
    let credentials = Credentials {
        grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
        proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
    };
    let e = &input["expected"];
    match route {
        abi::Route::Artifact => sandbox
            .check_artifact_envelope(&credentials, &expected_artifact(e).unwrap())
            .expect("actual engine")
            .is_ok(),
        abi::Route::Loopback => sandbox
            .check_loopback_envelope(&credentials, &expected_http(e).unwrap())
            .expect("actual engine")
            .is_ok(),
        abi::Route::Http(major) => sandbox
            .check_http_envelope(major, &credentials, &expected_http(e).unwrap())
            .expect("actual engine")
            .is_ok(),
        _ => unreachable!(),
    }
}
#[test]
fn reviewed_byte_bounds_have_exact_and_tightened_real_route_controls() {
    let bytes = module_bytes();
    let engine = engine().unwrap();
    let module = Module::new(&engine, &bytes).unwrap();
    let sandbox = Sandbox::from_bytes(
        &bytes,
        Sha256::digest(&bytes).into(),
        HostLimits::measured(2_000_000_000),
    )
    .unwrap();
    let cases = super::super::generate::generated_with_nonce(true);
    let mut count = 0;
    let mut nonce_routes = std::collections::BTreeSet::new();
    for case in cases {
        let input = &case["input"];
        let name = case["route"].as_str().unwrap();
        let major = case["major"].as_u64().unwrap() as u32;
        let route = match name {
            "grant" => abi::Route::Grant(major),
            "http" => abi::Route::Http(major),
            "loopback" => abi::Route::Loopback,
            "artifact" => abi::Route::Artifact,
            _ => unreachable!(),
        };
        assert!(
            case_valid(route, input),
            "{} actual signed native positive",
            case["id"]
        );
        assert!(host_case_valid(&sandbox, route, input));
        let raw = if name == "grant" {
            frame_grant(input)
        } else {
            frame_envelope(
                &Credentials {
                    grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
                    proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
                },
                &input["expected"],
                name == "artifact",
            )
        };
        let parsed = abi::preflight(route, &raw).unwrap();
        let mut limits = vec![
            ("kid_bytes", parsed.key_id.len() as u64),
            ("identifier_bytes", 512),
            ("operation_bytes", 128),
        ];
        if let abi::Target::Http { method, uri } = parsed.target {
            limits.push(("method_bytes", method.len() as u64));
            limits.push(("uri_bytes", uri.len() as u64));
        }
        if let Some(nonce) = parsed.nonce {
            limits.push(("nonce_bytes", nonce.len() as u64));
            nonce_routes.insert(format!("{name}:{major}"));
        }
        for (bound, exact) in limits {
            assert!(exact > 1);
            for (limit, valid) in [(exact, true), (exact - 1, false)] {
                let mut context = input.clone();
                let expected = if name == "grant" {
                    &mut context
                } else {
                    &mut context["expected"]
                };
                expected["bounds"] = serde_json::json!({});
                expected["bounds"][bound] = serde_json::json!(limit);
                assert_eq!(
                    case_valid(route, &context),
                    valid,
                    "{name}:{major} {bound} native limit{limit}"
                );
                assert_eq!(
                    host_case_valid(&sandbox, route, &context),
                    valid,
                    "{name}:{major} {bound} host limit{limit}"
                );
                let request = overrides(&raw, &[(bound, limit)]);
                let (mut store, instance) =
                    compiled_instance(&engine, &module, MEMORY_MAXIMUM, 2_000_000_000);
                assert_eq!(
                    raw_call(&mut store, &instance, route, &request, request.len() as u32).0,
                    u32::from(valid),
                    "{name}:{major} {bound} raw limit{limit}"
                );
            }
            println!("byte bound controls {name}:{major} {bound} exact={exact} accepted; one-below refused");
            count += 1;
        }
    }
    assert_eq!(
        nonce_routes,
        ["http:1", "http:2", "http:3", "loopback:1", "artifact:2"]
            .into_iter()
            .map(str::to_string)
            .collect()
    );
    assert_eq!(count, 37);
    println!(
        "BYTE_BOUND_CONTROLS properties={count} native+host+raw exact/refusal; nonce_routes=5"
    );
}
#[test]
fn binary_arguments_are_bounded_by_the_frame_on_every_envelope_route() {
    let bytes = module_bytes();
    let engine = engine().unwrap();
    let module = Module::new(&engine, &bytes).unwrap();
    let sandbox = Sandbox::from_bytes(
        &bytes,
        Sha256::digest(&bytes).into(),
        HostLimits::measured(2_000_000_000),
    )
    .unwrap();
    let cases =
        json(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/maximum-workloads.json"));
    let mut count = 0;
    for case in cases.as_array().unwrap() {
        let name = case["route"].as_str().unwrap();
        if name == "grant" {
            continue;
        }
        let major = case["major"].as_u64().unwrap() as u32;
        let route = match name {
            "http" => abi::Route::Http(major),
            "loopback" => abi::Route::Loopback,
            "artifact" => abi::Route::Artifact,
            _ => unreachable!(),
        };
        let mut input = case["input"].clone();
        let payload_len = |name: &str| {
            let parts: Vec<_> = input[name].as_str().unwrap().split('.').collect();
            bap::base64url_decode(parts[1].as_bytes()).unwrap().len()
        };
        let json_limit = payload_len("grant").max(payload_len("proof"));
        input["expected"]["bounds"] = serde_json::json!({"json_bytes":json_limit});
        assert!(
            case_valid(route, &input),
            "{name}:{major} real native JSON boundary"
        );
        let raw = frame_envelope(
            &Credentials {
                grant: input["grant"].as_str().unwrap().as_bytes().to_vec(),
                proof: input["proof"].as_str().unwrap().as_bytes().to_vec(),
            },
            &input["expected"],
            name == "artifact",
        );
        assert!(abi::preflight(route, &raw).unwrap().arguments.len() > json_limit);
        assert!(
            host_case_valid(&sandbox, route, &input),
            "{name}:{major} host must preserve native JSON meaning"
        );
        let (mut store, instance) =
            compiled_instance(&engine, &module, MEMORY_MAXIMUM, 2_000_000_000);
        assert_eq!(
            raw_call(&mut store, &instance, route, &raw, raw.len() as u32).0,
            1,
            "{name}:{major} raw must preserve native JSON meaning"
        );
        println!("binary argument JSON semantics {name}:{major} json_bound={json_limit} accepted");
        count += 1;
    }
    assert_eq!(count, 5);
}
