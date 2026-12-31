//! Actual engine archive parity, bounded raw ABI and maximum-memory witnesses.
use super::*;
use bap::types::{
    ArchivedObject, ExpectedAnchor, ExpectedAnchoredExport, ExpectedChain, ExpectedKeyTransition,
    HistoricalKeyChain, HistoricalPublicKey, ValidityUpperBound,
};
use serde_json::{json, Value};
fn digest(v: &Value) -> bap::Result<[u8; 32]> {
    bap::base64url_decode(v.as_str().ok_or(Invalid)?.as_bytes())?
        .try_into()
        .map_err(|_| Invalid)
}
fn anchor(v: &Value) -> bap::Result<ExpectedAnchor> {
    Ok(ExpectedAnchor {
        anchor_id: v["anchor_id"].as_str().ok_or(Invalid)?.into(),
        anchored_at: v["anchored_at"].as_i64().ok_or(Invalid)?,
        chain_hash: digest(&v["chain_hash"])?,
        chain_id: v["chain_id"].as_str().ok_or(Invalid)?.into(),
        key_fingerprint: digest(&v["key_fingerprint"])?,
        key_id: v["key_id"].as_str().ok_or(Invalid)?.into(),
        sequence: v["sequence"].as_i64().ok_or(Invalid)?,
        bounds: None,
    })
}
fn expected(v: &Value) -> bap::Result<ExpectedAnchoredExport> {
    let c = &v["chain"];
    let transitions = v["transitions"]
        .as_array()
        .ok_or(Invalid)?
        .iter()
        .map(|t| {
            Ok(ExpectedKeyTransition {
                transition_id: t["transition_id"].as_str().ok_or(Invalid)?.into(),
                chain_id: t["chain_id"].as_str().ok_or(Invalid)?.into(),
                effective_at: t["effective_at"].as_i64().ok_or(Invalid)?,
                current_key_id: t["current_key_id"].as_str().ok_or(Invalid)?.into(),
                current_key_fingerprint: digest(&t["current_key_fingerprint"])?,
                next_key_id: t["next_key_id"].as_str().ok_or(Invalid)?.into(),
                next_key_fingerprint: digest(&t["next_key_fingerprint"])?,
                bounds: None,
            })
        })
        .collect::<bap::Result<Vec<_>>>()?;
    Ok(ExpectedAnchoredExport {
        chain: ExpectedChain {
            chain_id: c["chain_id"].as_str().ok_or(Invalid)?.into(),
            first_sequence: c["first_sequence"].as_i64().ok_or(Invalid)?,
            last_sequence: c["last_sequence"].as_i64().ok_or(Invalid)?,
            row_count: c["row_count"].as_i64().ok_or(Invalid)?,
            previous_hash: digest(&c["previous_hash"])?,
            head_hash: digest(&c["last_hash"])?,
            bounds: None,
        },
        digest: digest(&v["digest"])?,
        start_anchor: anchor(&v["start_anchor"])?,
        end_anchor: anchor(&v["end_anchor"])?,
        transitions,
        object_version: v["object_version"].as_str().ok_or(Invalid)?.into(),
        bounds: None,
    })
}
fn keys(v: &Value) -> bap::Result<HistoricalKeyChain> {
    Ok(HistoricalKeyChain {
        keys: v
            .as_array()
            .ok_or(Invalid)?
            .iter()
            .map(|k| {
                Ok(HistoricalPublicKey {
                    key_id: k["key_id"].as_str().ok_or(Invalid)?.into(),
                    public_key: digest(&k["public_key"])?,
                    valid_from: k["valid_from"].as_i64().ok_or(Invalid)?,
                    valid_before: k["valid_before"]
                        .as_i64()
                        .map_or(ValidityUpperBound::Unbounded, ValidityUpperBound::Bounded),
                })
            })
            .collect::<bap::Result<Vec<_>>>()?,
    })
}
fn object(v: &Value) -> bap::Result<ArchivedObject> {
    Ok(ArchivedObject {
        chunks: v["chunks"]
            .as_array()
            .ok_or(Invalid)?
            .iter()
            .map(|s| bap::base64url_decode(s.as_str().ok_or(Invalid)?.as_bytes()))
            .collect::<bap::Result<Vec<_>>>()?,
        version: v["version"].as_str().ok_or(Invalid)?.into(),
    })
}
fn frame(
    object: &ArchivedObject,
    keys: &HistoricalKeyChain,
    e: &ExpectedAnchoredExport,
) -> bap::Result<Vec<u8>> {
    let mut buffer = vec![0u8; REQUEST_SLOT];
    let n = archive::encode(&object.version, keys, e, &Bounds::maximum(), &mut buffer)?;
    buffer.truncate(n);
    Ok(buffer)
}
fn bytes(object: &ArchivedObject) -> Vec<u8> {
    object.chunks.concat()
}
fn raw_archive(
    store: &mut Store<StoreLimits>,
    instance: &Instance,
    request: &[u8],
    bytes: &[u8],
    archive_len: u32,
    request_len: u32,
) -> (u32, Vec<u8>, u64, usize) {
    let before = store.get_fuel().unwrap();
    let memory = instance.get_memory(&mut *store, "memory").unwrap();
    let req = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_request_ptr")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    let arc = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_archive_ptr")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    if !request.is_empty() {
        memory.write(&mut *store, req, request).unwrap()
    }
    if !bytes.is_empty() {
        memory.write(&mut *store, arc, bytes).unwrap()
    }
    let status = instance
        .get_typed_func::<(u32, u32), u32>(&mut *store, "bap_verify_offline_anchored_export")
        .unwrap()
        .call(&mut *store, (archive_len, request_len))
        .expect("actual archive route must stay inside memory and fuel");
    let len = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_response_len")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    let response = instance
        .get_typed_func::<(), u32>(&mut *store, "bap_response_ptr")
        .unwrap()
        .call(&mut *store, ())
        .unwrap() as usize;
    assert!(len <= RESPONSE_SLOT);
    if status == 0 {
        assert_eq!(len, 0);
        assert!(memory.data(&*store)[response..response + RESPONSE_SLOT]
            .iter()
            .all(|b| *b == 0))
    }
    (
        status,
        memory.data(&*store)[response..response + len].to_vec(),
        before - store.get_fuel().unwrap(),
        memory.data_size(&*store),
    )
}
fn maximum(v: &Value) -> ArchivedObject {
    let mut previous = [0u8; 32];
    let chain = v["chain_id"].as_str().unwrap();
    let mut rows = Vec::new();
    for sequence in 1..=v["row_count"].as_i64().unwrap() {
        let commitment: [u8; 32] = Sha256::digest(sequence.to_string().as_bytes()).into();
        let row = json!({"v":1,"chain_id":chain,"sequence":sequence,"previous":String::from_utf8(bap::base64url_encode(&previous)).unwrap(),"commitment":String::from_utf8(bap::base64url_encode(&commitment)).unwrap(),"offline":true});
        let raw = serde_json::to_vec(&row).unwrap();
        let mut h = Sha256::new();
        h.update(b"BAP1-CHAIN\0");
        h.update(&raw);
        previous = h.finalize().into();
        rows.push(raw)
    }
    let mut raw = b"BAP1-ARCHIVE\0EXPORT\0".to_vec();
    let mut add = |data: &[u8]| {
        raw.extend_from_slice(&(data.len() as u32).to_be_bytes());
        raw.extend_from_slice(data)
    };
    add(&serde_json::to_vec(&v["header"]).unwrap());
    add(v["start_anchor"].as_str().unwrap().as_bytes());
    for row in rows {
        add(&row)
    }
    add(v["end_anchor"].as_str().unwrap().as_bytes());
    assert_eq!(raw.len() as u64, v["archive_bytes"].as_u64().unwrap());
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&raw)),
        digest(&v["expected"]["digest"]).unwrap()
    );
    ArchivedObject {
        chunks: vec![raw],
        version: "object".into(),
    }
}
pub(super) fn measure(module: &[u8]) -> (u64, usize, usize) {
    let engine = engine().unwrap();
    let compiled = Module::new(&engine, module).unwrap();
    let mut maximum_fuel = 0;
    let mut count = 0;
    let mut peak = 0;
    let normal = json(
        root().join("conformance/priv/conformance/v1/corpus/cases/anchored-export/verify.json"),
    );
    let offline = json(
        root().join("conformance/priv/conformance/application-profiles/offline-chain/cases.json"),
    );
    for case in normal["cases"]
        .as_array()
        .unwrap()
        .iter()
        .chain(offline.as_array().unwrap())
    {
        let input = &case["input"];
        let represented = (|| -> bap::Result<_> {
            Ok((
                object(input)?,
                keys(&input["keys"])?,
                expected(&input["expected"])?,
            ))
        })();
        let (obj, keys, e) = match represented {
            Ok(v) => v,
            Err(_) => {
                assert_eq!(case["expected"]["verdict"], "invalid");
                println!("ARCHIVE_CONSTRUCTION_REFUSAL {}", case["id"]);
                continue;
            }
        };
        let native = bap::v1::verify_offline_anchored_export(&obj, &keys, &e);
        assert_eq!(
            native.is_ok(),
            case["expected"]["verdict"] == "valid",
            "{} independent verdict",
            case["id"]
        );
        if let Ok((_, count)) = &native {
            assert_eq!(
                *count,
                case["expected"]["offline_count"].as_i64().unwrap_or(0),
                "{} independent count",
                case["id"]
            );
        }
        let raw = frame(&obj, &keys, &e);
        // Zero chunks cannot be represented by the archive slot and refuse before a call.
        if obj.chunks.iter().any(Vec::is_empty) || obj.chunks.is_empty() {
            assert!(native.is_err());
            let sandbox = Sandbox::from_bytes(
                module,
                Sha256::digest(module).into(),
                HostLimits {
                    fuel: 395669028,
                    memory_bytes: MEMORY_MAXIMUM,
                    deadline: Duration::from_secs(120),
                },
            )
            .unwrap()
            .with_archive_budget(20_000_000_000)
            .unwrap();
            assert_eq!(
                sandbox
                    .verify_offline_anchored_export(&obj, &keys, &e, &Bounds::maximum())
                    .unwrap(),
                native
            );
            println!("ARCHIVE_CONSTRUCTION_REFUSAL {}", case["id"]);
            continue;
        }
        let raw = match raw {
            Ok(v) => v,
            Err(_) => {
                assert!(native.is_err());
                println!("ARCHIVE_CONSTRUCTION_REFUSAL {}", case["id"]);
                continue;
            }
        };
        let archive = bytes(&obj);
        let (mut store, instance) =
            compiled_instance(&engine, &compiled, MEMORY_MAXIMUM, 20_000_000_000);
        let (status, response, fuel, memory) = raw_archive(
            &mut store,
            &instance,
            &raw,
            &archive,
            archive.len() as u32,
            raw.len() as u32,
        );
        maximum_fuel = maximum_fuel.max(fuel);
        peak = peak.max(memory);
        count += 1;
        let actual = if status == 1 {
            archive::read_response(&response, &e)
        } else {
            Err(Invalid)
        };
        assert_eq!(actual, native, "{}", case["id"]);
    }
    let generated = json(root().join("wasm/host/tests/data/maximum-archive.json"));
    for case in generated["cases"].as_array().unwrap() {
        let obj = maximum(case);
        let keys = keys(&case["keys"]).unwrap();
        let e = expected(&case["expected"]).unwrap();
        let native = bap::v1::verify_offline_anchored_export(&obj, &keys, &e).unwrap();
        assert_eq!(native.1, 65536);
        let raw = frame(&obj, &keys, &e).unwrap();
        let archive = &obj.chunks[0];
        assert!(archive.len() <= ARCHIVE_SLOT);
        let (mut store, instance) =
            compiled_instance(&engine, &compiled, MEMORY_MAXIMUM, 20_000_000_000);
        let (status, response, fuel, memory) = raw_archive(
            &mut store,
            &instance,
            &raw,
            archive,
            archive.len() as u32,
            raw.len() as u32,
        );
        assert_eq!(status, 1, "{}", case["id"]);
        assert_eq!(archive::read_response(&response, &e).unwrap(), native);
        maximum_fuel = maximum_fuel.max(fuel);
        peak = peak.max(memory);
        count += 1;
        println!(
            "ARCHIVE_MAXIMUM id={} bytes={} fuel={} memory={}",
            case["id"],
            archive.len(),
            fuel,
            memory
        );
    }
    println!("ARCHIVE_MEASUREMENT cases={count} maximum_fuel={maximum_fuel} peak_memory={peak}");
    (maximum_fuel, count, peak)
}
pub(super) fn length_controls(instrumented: &[u8], release: &[u8]) -> usize {
    for bytes in [instrumented, release] {
        let engine = engine().unwrap();
        let module = Module::new(&engine, bytes).unwrap();
        let (mut store, instance) =
            compiled_instance(&engine, &module, MEMORY_MAXIMUM, 20_000_000_000);
        let reset = instance
            .get_typed_func::<(), ()>(&mut store, "bap_reset_allocation_calls")
            .ok();
        let counter = instance
            .get_typed_func::<(), u32>(&mut store, "bap_allocation_calls")
            .ok();
        for (archive_len, request_len) in [
            (0, 1),
            (ARCHIVE_SLOT as u32 + 1, 1),
            (1, 0),
            (1, REQUEST_SLOT as u32 + 1),
            (0, 0),
        ] {
            if let Some(reset) = &reset {
                reset.call(&mut store, ()).unwrap()
            }
            let (status, _, _, _) =
                raw_archive(&mut store, &instance, &[], &[], archive_len, request_len);
            assert_eq!(status, 0);
            if let Some(counter) = &counter {
                assert_eq!(counter.call(&mut store, ()).unwrap(), 0)
            }
        }
    }
    5
}
#[test]
fn archive_preflight_refuses_malformed_and_tightened_frames_before_allocation() {
    let instrumented = control_bytes("BAP_WASM_INSTRUMENTED", "instrumented");
    let engine = engine().unwrap();
    let module = Module::new(&engine, &instrumented).unwrap();
    let cases = json(
        root().join("conformance/priv/conformance/application-profiles/offline-chain/cases.json"),
    );
    let input = &cases[0]["input"];
    let obj = object(input).unwrap();
    let keys = keys(&input["keys"]).unwrap();
    let e = expected(&input["expected"]).unwrap();
    let raw = frame(&obj, &keys, &e).unwrap();
    let bytes = bytes(&obj);
    let mut controls = vec![
        raw[..raw.len() - 1].to_vec(),
        [raw.clone(), vec![0]].concat(),
    ];
    let mut huge = raw.clone();
    huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    controls.push(huge);
    let keys_at = 4 + obj.version.len();
    let mut huge = raw.clone();
    huge[keys_at..keys_at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    controls.push(huge);
    for (name, value) in [("unknown", 1u64), ("archive_bytes", 1u64)] {
        let mut bad = raw[..raw.len() - 4].to_vec();
        bad.extend_from_slice(&1u32.to_be_bytes());
        bad.extend_from_slice(&(name.len() as u32).to_be_bytes());
        bad.extend_from_slice(name.as_bytes());
        bad.extend_from_slice(&value.to_be_bytes());
        controls.push(bad);
    }
    for request in controls {
        let (mut store, instance) =
            compiled_instance(&engine, &module, MEMORY_MAXIMUM, 20_000_000_000);
        instance
            .get_typed_func::<(), ()>(&mut store, "bap_reset_allocation_calls")
            .unwrap()
            .call(&mut store, ())
            .unwrap();
        let (status, _, _, _) = raw_archive(
            &mut store,
            &instance,
            &request,
            &bytes,
            bytes.len() as u32,
            request.len() as u32,
        );
        assert_eq!(status, 0);
        assert_eq!(
            instance
                .get_typed_func::<(), u32>(&mut store, "bap_allocation_calls")
                .unwrap()
                .call(&mut store, ())
                .unwrap(),
            0
        );
    }
}
#[test]
fn real_archive_host_preserves_facts_and_refuses_stale_response() {
    let release = module_bytes();
    let cases = json(
        root().join("conformance/priv/conformance/application-profiles/offline-chain/cases.json"),
    );
    let input = &cases[0]["input"];
    let obj = object(input).unwrap();
    let keys = keys(&input["keys"]).unwrap();
    let expected = expected(&input["expected"]).unwrap();
    let native = bap::v1::verify_offline_anchored_export(&obj, &keys, &expected).unwrap();
    let limits = HostLimits {
        fuel: 395669028,
        memory_bytes: MEMORY_MAXIMUM,
        deadline: Duration::from_secs(120),
    };
    let sandbox = Sandbox::from_bytes(&release, Sha256::digest(&release).into(), limits)
        .unwrap()
        .with_archive_budget(20_000_000_000)
        .unwrap();
    assert_eq!(
        sandbox
            .verify_offline_anchored_export(&obj, &keys, &expected, &Bounds::maximum())
            .unwrap()
            .unwrap(),
        native
    );
    let raw = frame(&obj, &keys, &expected).unwrap();
    let archive = bytes(&obj);
    let engine = engine().unwrap();
    let module = Module::new(&engine, &release).unwrap();
    let (mut store, instance) = compiled_instance(&engine, &module, MEMORY_MAXIMUM, 20_000_000_000);
    let (status, _, _, _) = raw_archive(
        &mut store,
        &instance,
        &raw,
        &archive,
        archive.len() as u32,
        raw.len() as u32,
    );
    assert_eq!(status, 1);
    let (status, _, _, _) = raw_archive(&mut store, &instance, &[], &[], 0, raw.len() as u32);
    assert_eq!(status, 0);
}
#[test]
fn maximum_archive_workloads_fit_real_memory_and_measured_fuel() {
    let (fuel, count, peak) = measure(&module_bytes());
    assert!(fuel > 0 && count >= 20 && peak <= MEMORY_MAXIMUM);
}
