use std::collections::BTreeSet;
use std::path::PathBuf;
use wasmtime::{Engine, Module};

fn module_path() -> PathBuf {
    std::env::var_os("BAP_WASM_MODULE")
        .map(PathBuf::from)
        .expect("actual compiled module path required")
}
#[test]
fn real_module_exposes_every_ruled_route_and_no_imports() {
    let engine = Engine::default();
    let module = Module::from_file(&engine, module_path()).expect("actual compiled guest module");
    assert_eq!(module.imports().count(), 0, "zero ambient imports");
    let exports: BTreeSet<_> = module.exports().map(|e| e.name().to_string()).collect();
    for name in [
        "memory",
        "bap_request_ptr",
        "bap_response_ptr",
        "bap_response_len",
        "bap_verify_grant",
        "bap_check_http_envelope",
        "bap_check_loopback_envelope",
        "bap_check_artifact_envelope",
        "bap_archive_ptr",
        "bap_verify_offline_anchored_export",
    ] {
        assert!(exports.contains(name), "required export {name}");
    }
    assert!(
        exports.iter().all(|name| matches!(
            name.as_str(),
            "memory"
                | "bap_request_ptr"
                | "bap_response_ptr"
                | "bap_response_len"
                | "bap_verify_grant"
                | "bap_check_http_envelope"
                | "bap_check_loopback_envelope"
                | "bap_check_artifact_envelope"
                | "bap_archive_ptr"
                | "bap_verify_offline_anchored_export"
                | "__data_end"
                | "__heap_base"
        )),
        "closed export set"
    );
}
