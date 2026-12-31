use super::*;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn module_bytes() -> Vec<u8> {
    std::fs::read(
        std::env::var_os("BAP_WASM_MODULE").expect("actual compiled module path required"),
    )
    .expect("real release module")
}
fn control_bytes(variable: &str, folder: &str) -> Vec<u8> {
    std::fs::read(std::env::var_os(variable).map(PathBuf::from).unwrap_or_else(||PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!("../guest/target/{folder}/wasm32-unknown-unknown/release/bounded_authority_verifier_wasm.wasm")))).expect("real compiled control module")
}
fn json(path: impl AsRef<Path>) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn tagged(value: &serde_json::Value) -> JsonValue {
    bap::json_decode(&serde_json::to_vec(value).unwrap(), &Bounds::maximum()).unwrap()
}
fn b64(value: &serde_json::Value) -> Vec<u8> {
    bap::base64url_decode(value.as_str().unwrap().as_bytes()).unwrap()
}
fn artifact_context() -> (Credentials, ExpectedArtifact) {
    let dir = root().join("conformance/priv/conformance/application-profiles/detached-artifact");
    let p = json(dir.join("profile.json"));
    let cases = json(dir.join("proof-cases.json"));
    let valid = cases
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "valid")
        .unwrap();
    let e = &p["expected"];
    (
        Credentials {
            grant: p["grant_compact"].as_str().unwrap().as_bytes().to_vec(),
            proof: valid["compact"].as_str().unwrap().as_bytes().to_vec(),
        },
        ExpectedArtifact {
            trusted_issuer: bap::types::TrustedIssuer {
                key_id: p["issuer"]["key_id"].as_str().unwrap().into(),
                public_key: b64(&p["issuer"]["public_key"]).try_into().unwrap(),
            },
            issuer: e["issuer"].as_str().unwrap().into(),
            audience: e["audience"].as_str().unwrap().into(),
            invocation_id: e["invocation_id"].as_str().unwrap().into(),
            operation: e["operation"].as_str().unwrap().into(),
            cast_arguments: tagged(&e["cast_arguments"]),
            artifact_digest: b64(&e["artifact_digest"]).try_into().unwrap(),
            artifact_format: e["artifact_format"].as_str().unwrap().into(),
            evaluation_time: e["evaluation_time"].as_i64().unwrap(),
            clock_skew: e["clock_skew"].as_u64().unwrap(),
            proof_max_age: e["proof_max_age"].as_u64().unwrap(),
            nonce: e["nonce"].as_str().map(str::to_string),
            bounds: Bounds::maximum(),
        },
    )
}
fn sandbox(limits: HostLimits) -> Sandbox {
    let bytes = module_bytes();
    Sandbox::from_bytes(&bytes, Sha256::digest(&bytes).into(), limits)
        .expect("release inventory and engine")
}
fn raw_instance(bytes: &[u8], limit: usize, fuel: u64) -> (Store<StoreLimits>, Instance) {
    let engine = engine().expect("pinned feature configuration");
    let module = Module::new(&engine, bytes).unwrap();
    compiled_instance(&engine, &module, limit, fuel)
}
fn compiled_instance(
    engine: &Engine,
    module: &Module,
    limit: usize,
    fuel: u64,
) -> (Store<StoreLimits>, Instance) {
    let limiter = StoreLimitsBuilder::new()
        .memory_size(limit)
        .instances(1)
        .memories(1)
        .tables(1)
        .table_elements(32768)
        .trap_on_grow_failure(true)
        .build();
    let mut store = Store::new(engine, limiter);
    store.limiter(|s| s);
    store.set_fuel(fuel).unwrap();
    store.set_epoch_deadline(1);
    let instance =
        Instance::new(&mut store, module, &[]).expect("zero-import module instantiation");
    (store, instance)
}
fn raw_call(
    store: &mut Store<StoreLimits>,
    instance: &Instance,
    route: abi::Route,
    bytes: &[u8],
    length: u32,
) -> (u32, Vec<u8>, u64) {
    let fuel = store.get_fuel().unwrap();
    let memory = instance.get_memory(&mut *store, "memory").unwrap();
    let request = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_request_ptr")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    if !bytes.is_empty() {
        memory.write(&mut *store, request, bytes).unwrap();
    }
    let status = match route {
        abi::Route::Grant(m) | abi::Route::Http(m) => instance
            .get_typed_func::<(u32, u32), u32>(&mut *store, route.name())
            .unwrap()
            .call(&mut *store, (m, length))
            .unwrap(),
        _ => instance
            .get_typed_func::<u32, u32>(&mut *store, route.name())
            .unwrap()
            .call(&mut *store, length)
            .unwrap(),
    };
    let response = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_response_ptr")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    let len = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_response_len")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    let consumed = fuel - store.get_fuel().unwrap();
    if status == 0 {
        assert_eq!(len, 0);
        assert!(memory.data(&*store)[response..response + RESPONSE_SLOT]
            .iter()
            .all(|b| *b == 0));
    }
    (
        status,
        memory.data(&*store)[response..response + len].to_vec(),
        consumed,
    )
}
fn allocation_receipt(name: &str, count: usize) {
    if let Some(folder) = std::env::var_os("BAP_WASM_ALLOCATION_METRICS") {
        let value = serde_json::json!({"case_count":count});
        std::fs::write(
            PathBuf::from(folder).join(name),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
    }
}
fn frame() -> Vec<u8> {
    let (credentials, expected) = artifact_context();
    let mut bytes = [0; REQUEST_SLOT];
    let len = encode_artifact(&mut bytes, &credentials, &expected).unwrap();
    bytes[..len].to_vec()
}
#[test]
fn strict_inventory_and_hash_identity_use_the_actual_release_module() {
    let bytes = module_bytes();
    let inspected = inventory(&bytes).expect("exact release inventory");
    assert!(inspected["imports"].as_array().unwrap().is_empty());
    assert_eq!(inspected["memory"]["maximum_pages"], 1024);
    println!("release inventory: {inspected}");
    let mut wrong: [u8; 32] = Sha256::digest(&bytes).into();
    wrong[7] ^= 1;
    assert!(matches!(
        Sandbox::from_bytes(&bytes, wrong, HostLimits::measured(2_000_000_000)),
        Err(EngineFailure::Identity)
    ));
}
#[test]
fn real_artifact_route_preserves_exact_facts_and_refuses_stale_outputs() {
    let sandbox = sandbox(HostLimits::measured(2_000_000_000));
    let (credentials, mut expected) = artifact_context();
    let native = bap::detached_artifact::check_detached_artifact_envelope(&credentials, &expected);
    assert!(native.is_ok());
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Ok(native)
    );
    expected.artifact_digest[0] ^= 1;
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Ok(Err(Invalid))
    );
    let bytes = module_bytes();
    let (mut store, instance) = raw_instance(&bytes, MEMORY_MAXIMUM, 2_000_000_000);
    let valid = frame();
    assert_eq!(
        raw_call(
            &mut store,
            &instance,
            abi::Route::Artifact,
            &valid,
            valid.len() as u32
        )
        .0,
        1
    );
    assert_eq!(
        raw_call(&mut store, &instance, abi::Route::Artifact, &[], 0).0,
        0
    );
    let (mut store2, instance2) = raw_instance(&bytes, MEMORY_MAXIMUM, 2_000_000_000);
    let memory = instance2.get_memory(&mut store2, "memory").unwrap();
    let request = instance2
        .get_typed_func::<(), u32>(&mut store2, "bap_request_ptr")
        .unwrap()
        .call(&mut store2, ())
        .unwrap() as usize;
    assert!(
        memory.data(&store2)[request..request + valid.len()]
            .iter()
            .all(|b| *b == 0),
        "separate instance has a separate request slot"
    );
}
#[test]
fn fuel_startup_and_deadline_failures_are_outer_errors_without_native_fallback() {
    let (credentials, expected) = artifact_context();
    assert!(
        bap::detached_artifact::check_detached_artifact_envelope(&credentials, &expected).is_ok()
    );
    let exhausted = sandbox(HostLimits::measured(1));
    assert!(matches!(
        exhausted.check_artifact_envelope(&credentials, &expected),
        Err(EngineFailure::Trap)
    ));
    let startup = sandbox(HostLimits {
        memory_bytes: 0,
        ..HostLimits::measured(2_000_000_000)
    });
    assert!(matches!(
        startup.check_artifact_envelope(&credentials, &expected),
        Err(EngineFailure::Startup)
    ));
    let canceled = sandbox(HostLimits {
        deadline: Duration::ZERO,
        ..HostLimits::measured(2_000_000_000)
    });
    assert!(matches!(
        canceled.check_artifact_envelope(&credentials, &expected),
        Err(EngineFailure::Canceled) | Err(EngineFailure::Trap)
    ));
    assert_eq!(
        sandbox(HostLimits::measured(2_000_000_000))
            .check_artifact_envelope(&credentials, &expected),
        Ok(bap::detached_artifact::check_detached_artifact_envelope(
            &credentials,
            &expected
        ))
    );
}
#[test]
fn every_raw_route_repeats_the_length_gate_before_allocation() {
    let instrumented = control_bytes("BAP_WASM_INSTRUMENTED", "instrumented");
    let release = module_bytes();
    let initial = inventory(&release).unwrap()["memory"]["initial_pages"]
        .as_u64()
        .unwrap() as usize
        * 65_536;
    for bytes in [&instrumented, &release] {
        let (mut store, instance) = raw_instance(bytes, initial, 2_000_000_000);
        let reset = instance
            .get_typed_func::<(), ()>(&mut store, "bap_reset_allocation_calls")
            .ok();
        let counter = instance
            .get_typed_func::<(), u32>(&mut store, "bap_allocation_calls")
            .ok();
        for route in [
            abi::Route::Grant(1),
            abi::Route::Grant(2),
            abi::Route::Grant(3),
            abi::Route::Http(1),
            abi::Route::Http(2),
            abi::Route::Http(3),
            abi::Route::Loopback,
            abi::Route::Artifact,
        ] {
            for len in [0, REQUEST_SLOT as u32 + 1, u32::MAX] {
                if let Some(reset) = &reset {
                    reset.call(&mut store, ()).unwrap();
                }
                assert_eq!(raw_call(&mut store, &instance, route, &[], len).0, 0);
                if let Some(counter) = &counter {
                    assert_eq!(
                        counter.call(&mut store, ()).unwrap(),
                        0,
                        "actual allocator calls for {route:?} len {len}"
                    );
                }
            }
        }
    }
    let archive_cases = archive_tests::length_controls(&instrumented, &release);
    allocation_receipt("length-allocations.json", 24 + archive_cases);
}
#[test]
fn invalid_nested_frames_and_refused_bounds_have_zero_real_allocator_calls() {
    let instrumented = control_bytes("BAP_WASM_INSTRUMENTED", "instrumented");
    let release = module_bytes();
    let valid = frame();
    let parsed = abi::preflight(abi::Route::Artifact, &valid).unwrap();
    let args_offset = parsed.arguments.as_ptr() as usize - valid.as_ptr() as usize;
    let args_len = parsed.arguments.len();
    let mut malformed = Vec::new();
    let mut huge = valid.clone();
    huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    malformed.push(("huge compact", huge));
    for (name, args) in [
        ("unknown tag", vec![8]),
        ("huge array", vec![6, 255, 255, 255, 255]),
        ("bad UTF-8", vec![5, 0, 0, 0, 1, 255]),
        ("argument trailing bytes", vec![0, 0]),
        (
            "duplicate object",
            vec![7, 0, 0, 0, 2, 0, 0, 0, 1, b'x', 0, 0, 0, 0, 1, b'x', 0],
        ),
    ] {
        let mut bytes = valid[..args_offset - 4].to_vec();
        bytes.extend_from_slice(&(args.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&args);
        bytes.extend_from_slice(&valid[args_offset + args_len..]);
        malformed.push((name, bytes));
    }
    let mut nested_cases = Vec::new();
    let mut array = vec![6];
    array.extend_from_slice(&257u32.to_be_bytes());
    array.extend(std::iter::repeat_n(0, 257));
    nested_cases.push(("array count above maximum", array));
    let mut object = vec![7];
    object.extend_from_slice(&65u32.to_be_bytes());
    for index in 0..65 {
        let key = format!("member{index}");
        object.extend_from_slice(&(key.len() as u32).to_be_bytes());
        object.extend_from_slice(key.as_bytes());
        object.push(0);
    }
    nested_cases.push(("object count above maximum", object));
    let mut long_string = vec![5];
    long_string.extend_from_slice(&8193u32.to_be_bytes());
    long_string.extend(std::iter::repeat_n(b'x', 8193));
    nested_cases.push(("string length above maximum", long_string));
    let mut long_key = vec![7, 0, 0, 0, 1];
    long_key.extend_from_slice(&129u32.to_be_bytes());
    long_key.extend(std::iter::repeat_n(b'k', 129));
    long_key.push(0);
    nested_cases.push(("key length above maximum", long_key));
    let mut nodes = vec![6];
    nodes.extend_from_slice(&256u32.to_be_bytes());
    for _ in 0..256 {
        nodes.extend_from_slice(&[6, 0, 0, 0, 16]);
        nodes.extend_from_slice(&[0; 16]);
    }
    nested_cases.push(("total nodes above maximum", nodes));
    for (name, args) in nested_cases {
        let mut bytes = valid[..args_offset - 4].to_vec();
        bytes.extend_from_slice(&(args.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&args);
        bytes.extend_from_slice(&valid[args_offset + args_len..]);
        malformed.push((name, bytes));
    }
    let mut deep = Vec::new();
    for _ in 0..33 {
        deep.extend_from_slice(&[6, 0, 0, 0, 1]);
    }
    deep.push(0);
    let mut bytes = valid[..args_offset - 4].to_vec();
    bytes.extend_from_slice(&(deep.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&deep);
    bytes.extend_from_slice(&valid[args_offset + args_len..]);
    malformed.push(("depth", bytes));
    let mut trailing = valid.clone();
    trailing.push(0);
    malformed.push(("frame trailing byte", trailing));
    for (name, value) in [
        ("artifact_bytes", 1),
        ("unknown_bound", 1),
        ("compact_bytes", 0),
        ("compact_bytes", 65_537),
        ("digest_bytes", 31),
    ] {
        let mut bytes = valid[..valid.len() - 4].to_vec();
        bytes.extend_from_slice(&1u32.to_be_bytes());
        bytes.extend_from_slice(&(name.len() as u32).to_be_bytes());
        bytes.extend_from_slice(name.as_bytes());
        bytes.extend_from_slice(&u64::to_be_bytes(value));
        malformed.push((name, bytes));
    }
    let initial = inventory(&release).unwrap()["memory"]["initial_pages"]
        .as_u64()
        .unwrap() as usize
        * 65_536;
    {
        let (mut store, instance) = raw_instance(&instrumented, MEMORY_MAXIMUM, 2_000_000_000);
        let reset = instance
            .get_typed_func::<(), ()>(&mut store, "bap_reset_allocation_calls")
            .unwrap();
        let counter = instance
            .get_typed_func::<(), u32>(&mut store, "bap_allocation_calls")
            .unwrap();
        reset.call(&mut store, ()).unwrap();
        assert_eq!(
            raw_call(
                &mut store,
                &instance,
                abi::Route::Artifact,
                &valid,
                valid.len() as u32
            )
            .0,
            1
        );
        assert!(
            counter.call(&mut store, ()).unwrap() > 0,
            "real allocator positive control"
        );
    }
    for bytes in [&instrumented, &release] {
        let (mut store, instance) = raw_instance(bytes, initial, 2_000_000_000);
        let reset = instance
            .get_typed_func::<(), ()>(&mut store, "bap_reset_allocation_calls")
            .ok();
        let counter = instance
            .get_typed_func::<(), u32>(&mut store, "bap_allocation_calls")
            .ok();
        for (name, request) in &malformed {
            if let Some(reset) = &reset {
                reset.call(&mut store, ()).unwrap();
            }
            assert_eq!(
                raw_call(
                    &mut store,
                    &instance,
                    abi::Route::Artifact,
                    request,
                    request.len() as u32
                )
                .0,
                0,
                "{name}"
            );
            if let Some(counter) = &counter {
                assert_eq!(
                    counter.call(&mut store, ()).unwrap(),
                    0,
                    "{name} actual allocator calls"
                );
            }
        }
    }
    allocation_receipt("nested-allocations.json", malformed.len());
}
#[test]
fn actual_called_import_is_observed_then_refused() {
    let bytes = control_bytes("BAP_WASM_IMPORT_CONTROL", "import-control");
    let mut names = Vec::new();
    for section in Parser::new(0).parse_all(&bytes) {
        if let Payload::ImportSection(imports) = section.unwrap() {
            for import in imports.into_imports() {
                let import = import.unwrap();
                names.push((import.module.to_string(), import.name.to_string()));
            }
        }
    }
    assert_eq!(
        names,
        vec![("env".into(), "bap_inventory_control".into())],
        "real called import survives linking"
    );
    assert_eq!(inventory(&bytes), Err(EngineFailure::Inventory));
    let expected = Sha256::digest(module_bytes()).into();
    assert!(matches!(
        Sandbox::from_bytes(&bytes, expected, HostLimits::measured(2_000_000_000)),
        Err(EngineFailure::Identity)
    ));
}

#[path = "parity.rs"]
mod parity;

#[path = "generate.rs"]
mod generate;

#[test]
fn unrelated_epoch_ticks_do_not_cancel_another_calls_deadline() {
    let sandbox = sandbox(HostLimits::measured(2_000_000_000));
    let (credentials, expected) = artifact_context();
    let active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let ticking = active.clone();
    let engine = sandbox.engine.clone();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let ready = barrier.clone();
    let ticker = std::thread::spawn(move || {
        ready.wait();
        let mut count = 0;
        while ticking.load(std::sync::atomic::Ordering::SeqCst) {
            engine.increment_epoch();
            count += 1;
            std::thread::yield_now();
        }
        count
    });
    barrier.wait();
    let actual = sandbox.check_artifact_envelope(&credentials, &expected);
    active.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(
        ticker.join().unwrap() > 0,
        "real engine epoch ticks occurred"
    );
    assert_eq!(
        actual,
        Ok(bap::detached_artifact::check_detached_artifact_envelope(
            &credentials,
            &expected
        ))
    );
}

#[test]
fn one_wrapper_never_returns_previous_facts_after_real_engine_failures() {
    let mut sandbox = sandbox(HostLimits::measured(2_000_000_000));
    let (credentials, expected) = artifact_context();
    let native = bap::detached_artifact::check_detached_artifact_envelope(&credentials, &expected);
    assert!(native.is_ok());
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Ok(native.clone())
    );
    sandbox.limits.fuel = 1;
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Err(EngineFailure::Trap)
    );
    sandbox.limits = HostLimits {
        memory_bytes: 0,
        ..HostLimits::measured(2_000_000_000)
    };
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Err(EngineFailure::Startup)
    );
    sandbox.limits = HostLimits {
        deadline: Duration::ZERO,
        ..HostLimits::measured(2_000_000_000)
    };
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Err(EngineFailure::Canceled)
    );
    sandbox.limits = HostLimits::measured(2_000_000_000);
    assert_eq!(
        sandbox.check_artifact_envelope(&credentials, &expected),
        Ok(native)
    );
}

#[test]
fn actual_linker_inventory_variants_are_observed_then_refused() {
    let release = module_bytes();
    for (variable, folder) in [
        ("BAP_WASM_MEMORY_CONTROL", "memory-control"),
        ("BAP_WASM_TABLE_CONTROL", "table-control"),
        ("BAP_WASM_EXPORT_CONTROL", "export-control"),
        ("BAP_WASM_FEATURE_CONTROL", "feature-control"),
    ] {
        let bytes = control_bytes(variable, folder);
        assert_ne!(Sha256::digest(&release), Sha256::digest(&bytes));
        let mut observed = folder == "feature-control"
            && Validator::new_with_features(target_features())
                .validate_all(&bytes)
                .is_err()
            && Validator::new_with_features(target_features() | WasmFeatures::SIMD)
                .validate_all(&bytes)
                .is_ok();
        for payload in Parser::new(0).parse_all(&bytes) {
            match payload.unwrap() {
                Payload::MemorySection(section) if folder == "memory-control" => {
                    for memory in section {
                        observed |= memory.unwrap().maximum == Some(2048);
                    }
                }
                Payload::TableSection(section) if folder == "table-control" => {
                    for table in section {
                        observed |= table.unwrap().ty.maximum.is_none();
                    }
                }
                Payload::ExportSection(section) if folder == "export-control" => {
                    for export in section {
                        let export = export.unwrap();
                        observed |= export.name == "__indirect_function_table"
                            && export.kind == wasmtime::wasmparser::ExternalKind::Table;
                    }
                }
                _ => {}
            }
        }
        assert!(observed, "actual compiler/linker emitted {folder}");
        assert_eq!(inventory(&bytes), Err(EngineFailure::Inventory), "{folder}");
    }
}

#[test]
fn reported_features_follow_the_validator_bitset() {
    let expected = [
        "bulk-memory",
        "multivalue",
        "mutable-globals",
        "nontrapping-fptoint",
        "reference-types",
        "sign-ext",
    ];
    let features = target_features();
    assert_eq!(feature_names(features).unwrap(), expected);
    assert_eq!(
        feature_names(WasmFeatures::FLOATS).unwrap(),
        Vec::<&str>::new()
    );
    for (bit, name) in [
        (WasmFeatures::BULK_MEMORY, "bulk-memory"),
        (WasmFeatures::MULTI_VALUE, "multivalue"),
        (WasmFeatures::MUTABLE_GLOBAL, "mutable-globals"),
        (WasmFeatures::SATURATING_FLOAT_TO_INT, "nontrapping-fptoint"),
        (WasmFeatures::REFERENCE_TYPES, "reference-types"),
        (WasmFeatures::SIGN_EXTENSION, "sign-ext"),
    ] {
        let want: Vec<_> = expected.iter().copied().filter(|n| *n != name).collect();
        assert_eq!(feature_names(features & !bit).unwrap(), want);
    }
    assert_eq!(
        feature_names(features | WasmFeatures::SIMD),
        Err(EngineFailure::Inventory)
    );
    assert_eq!(
        inventory(&module_bytes()).unwrap()["features"],
        serde_json::json!(expected)
    );
}

#[path = "archive.rs"]
mod archive_tests;
