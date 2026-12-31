//! Hash-pinned, zero-import reference embedding. Every call owns a fresh store and instance.
#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../guest/src/abi.rs"]
mod abi;
#[allow(dead_code)]
#[path = "../../guest/src/archive.rs"]
mod archive;
pub use abi::{MEMORY_MAXIMUM, REQUEST_SLOT, RESPONSE_SLOT};
pub use archive::ARCHIVE_SLOT;
use bap::detached_artifact::{ArtifactFacts, ExpectedArtifact};
use bap::facts::{EnvelopeFacts, GrantFacts};
use bap::types::{Credentials, ExpectedGrant, NonceMode};
use bap::{Bounds, Invalid, JsonValue};
use bounded_authority_protocol as bap;
use sha2::{Digest, Sha256};
use std::time::Duration;
use wasmtime::wasmparser::{Parser, Payload, Validator, WasmFeatures};
use wasmtime::{
    Config, Engine, ExternType, Instance, Module, Mutability, Store, StoreLimits,
    StoreLimitsBuilder, ValType,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineFailure {
    Identity,
    Inventory,
    Startup,
    Trap,
    Response,
    Canceled,
}
pub type Execution<T> = std::result::Result<bap::Result<T>, EngineFailure>;
#[derive(Debug, Clone)]
pub struct PublicIssuer {
    pub key_id: String,
    pub public_key: Vec<u8>,
}
#[derive(Debug, Clone)]
pub struct ExpectedEnvelope {
    pub trusted_issuer: PublicIssuer,
    pub issuer: String,
    pub audience: String,
    pub method: String,
    pub target_uri: String,
    pub invocation_id: String,
    pub operation: String,
    pub cast_arguments: JsonValue,
    pub evaluation_time: i64,
    pub clock_skew: u64,
    pub proof_max_age: u64,
    pub nonce: NonceMode,
    pub bounds: Bounds,
}
#[derive(Debug, Clone, Copy)]
pub struct HostLimits {
    pub fuel: u64,
    pub memory_bytes: usize,
    pub deadline: Duration,
}
impl HostLimits {
    pub fn measured(fuel: u64) -> Self {
        Self {
            fuel,
            memory_bytes: MEMORY_MAXIMUM,
            deadline: Duration::from_secs(10),
        }
    }
}

pub fn target_features() -> WasmFeatures {
    WasmFeatures::FLOATS
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::REFERENCE_TYPES
        | WasmFeatures::SIGN_EXTENSION
}
fn feature_names(features: WasmFeatures) -> std::result::Result<Vec<&'static str>, EngineFailure> {
    let mut known = WasmFeatures::FLOATS;
    let mut names = Vec::new();
    for (bit, name) in [
        (WasmFeatures::BULK_MEMORY, "bulk-memory"),
        (WasmFeatures::MULTI_VALUE, "multivalue"),
        (WasmFeatures::MUTABLE_GLOBAL, "mutable-globals"),
        (WasmFeatures::SATURATING_FLOAT_TO_INT, "nontrapping-fptoint"),
        (WasmFeatures::REFERENCE_TYPES, "reference-types"),
        (WasmFeatures::SIGN_EXTENSION, "sign-ext"),
    ] {
        known |= bit;
        if features.contains(bit) {
            names.push(name);
        }
    }
    if !(features & !known).is_empty() {
        return Err(EngineFailure::Inventory);
    }
    Ok(names)
}

pub fn engine() -> std::result::Result<Engine, EngineFailure> {
    let mut config = Config::new();
    config
        .wasm_features(WasmFeatures::all(), false)
        .wasm_features(target_features(), true)
        .consume_fuel(true)
        .epoch_interruption(true)
        .max_wasm_stack(1_048_576)
        .wasm_backtrace_max_frames(Some(std::num::NonZeroUsize::MIN));
    Engine::new(&config).map_err(|error| {
        #[cfg(test)]
        eprintln!("constant engine configuration: {error}");
        let _ = error;
        EngineFailure::Startup
    })
}
/// Validates the exact release inventory; instrumented and imported controls are refused.
pub fn inventory(bytes: &[u8]) -> std::result::Result<serde_json::Value, EngineFailure> {
    Validator::new_with_features(target_features())
        .validate_all(bytes)
        .map_err(|_| EngineFailure::Inventory)?;
    let mut tables = Vec::new();
    let mut memories = Vec::new();
    for section in Parser::new(0).parse_all(bytes) {
        match section.map_err(|_| EngineFailure::Inventory)? {
            Payload::ImportSection(imports) => {
                if imports.into_imports().next().is_some() {
                    return Err(EngineFailure::Inventory);
                }
            }
            Payload::StartSection { .. } => return Err(EngineFailure::Inventory),
            Payload::MemorySection(section) => {
                for memory in section {
                    let memory = memory.map_err(|_| EngineFailure::Inventory)?;
                    if memory.memory64
                        || memory.shared
                        || memory.maximum != Some(1024)
                        || memory.initial > 1024
                        || memory.page_size_log2.is_some()
                    {
                        return Err(EngineFailure::Inventory);
                    }
                    memories.push(serde_json::json!({"initial_pages":memory.initial,"maximum_pages":memory.maximum,"shared":memory.shared,"memory64":memory.memory64}));
                }
            }
            Payload::TableSection(section) => {
                for table in section {
                    let table = table.map_err(|_| EngineFailure::Inventory)?;
                    if table.ty.table64
                        || table.ty.element_type != wasmtime::wasmparser::RefType::FUNCREF
                        || table.ty.shared
                        || table.ty.initial > 32768
                        || table.ty.maximum != Some(table.ty.initial)
                    {
                        return Err(EngineFailure::Inventory);
                    }
                    tables.push(serde_json::json!({"initial":table.ty.initial,"maximum":table.ty.maximum,"element":format!("{}",table.ty.element_type)}));
                }
            }
            _ => {}
        }
    }
    if memories.len() != 1 || tables.len() > 1 {
        return Err(EngineFailure::Inventory);
    }
    let engine = engine()?;
    let module = Module::new(&engine, bytes).map_err(|_| EngineFailure::Inventory)?;
    let required = [
        "bap_request_ptr",
        "bap_response_ptr",
        "bap_response_len",
        "bap_verify_grant",
        "bap_check_http_envelope",
        "bap_check_loopback_envelope",
        "bap_check_artifact_envelope",
        "bap_archive_ptr",
        "bap_verify_offline_anchored_export",
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut exports = Vec::new();
    for export in module.exports() {
        let name = export.name();
        if !seen.insert(name.to_string()) {
            return Err(EngineFailure::Inventory);
        }
        let kind = match export.ty() {
            ExternType::Func(t) if required.contains(&name) => {
                let arity = if matches!(
                    name,
                    "bap_verify_grant"
                        | "bap_check_http_envelope"
                        | "bap_verify_offline_anchored_export"
                ) {
                    2
                } else if matches!(
                    name,
                    "bap_check_loopback_envelope" | "bap_check_artifact_envelope"
                ) {
                    1
                } else {
                    0
                };
                if t.params().len() != arity
                    || t.results().len() != 1
                    || !t
                        .params()
                        .chain(t.results())
                        .all(|v| matches!(v, ValType::I32))
                {
                    return Err(EngineFailure::Inventory);
                }
                serde_json::json!({"kind":"function","parameters":arity,"results":["i32"]})
            }
            ExternType::Memory(m)
                if name == "memory"
                    && !m.is_64()
                    && !m.is_shared()
                    && m.maximum() == Some(1024) =>
            {
                serde_json::json!({"kind":"memory"})
            }
            ExternType::Global(g)
                if matches!(name, "__data_end" | "__heap_base")
                    && matches!(g.content(), ValType::I32)
                    && g.mutability() == Mutability::Const =>
            {
                serde_json::json!({"kind":"global","type":"i32","mutable":false})
            }
            _ => return Err(EngineFailure::Inventory),
        };
        exports.push(serde_json::json!({"name":name,"type":kind}));
    }
    if !seen.contains("memory") || required.iter().any(|name| !seen.contains(*name)) {
        return Err(EngineFailure::Inventory);
    }
    exports.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(
        serde_json::json!({"imports":[],"exports":exports,"memory":memories[0],"tables":tables,"features":feature_names(target_features())?}),
    )
}

pub struct Sandbox {
    engine: Engine,
    module: Module,
    limits: HostLimits,
    archive_fuel: u64,
    interrupts: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
struct State {
    limits: StoreLimits,
}
impl Sandbox {
    pub fn from_bytes(
        bytes: &[u8],
        expected_sha256: [u8; 32],
        limits: HostLimits,
    ) -> std::result::Result<Self, EngineFailure> {
        if <[u8; 32]>::from(Sha256::digest(bytes)) != expected_sha256 {
            return Err(EngineFailure::Identity);
        }
        if limits.fuel == 0 || limits.memory_bytes > MEMORY_MAXIMUM {
            return Err(EngineFailure::Startup);
        }
        inventory(bytes)?;
        let engine = engine()?;
        let module = Module::new(&engine, bytes).map_err(|_| EngineFailure::Startup)?;
        Ok(Self {
            engine,
            module,
            limits,
            archive_fuel: limits.fuel,
            interrupts: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }
    /// Interrupts currently executing stores. Completed and future calls own separate instances.
    pub fn interrupt(&self) {
        self.interrupts
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.engine.increment_epoch();
    }
    fn execute(
        &self,
        route: abi::Route,
        input: &[u8],
    ) -> std::result::Result<bap::Result<Vec<u8>>, EngineFailure> {
        self.execute_with_archive(route, input, None)
    }
    fn execute_with_archive(
        &self,
        route: abi::Route,
        input: &[u8],
        archive: Option<&[u8]>,
    ) -> std::result::Result<bap::Result<Vec<u8>>, EngineFailure> {
        if matches!(route, abi::Route::Archive) != archive.is_some()
            || archive.is_some_and(|v| v.is_empty() || v.len() > ARCHIVE_SLOT)
        {
            return Ok(Err(Invalid));
        }
        if input.is_empty() || input.len() > REQUEST_SLOT {
            return Ok(Err(Invalid));
        }
        let limiter = StoreLimitsBuilder::new()
            .memory_size(self.limits.memory_bytes)
            .instances(1)
            .memories(1)
            .tables(1)
            .table_elements(32768)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(&self.engine, State { limits: limiter });
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(if archive.is_some() {
                self.archive_fuel
            } else {
                self.limits.fuel
            })
            .map_err(|_| EngineFailure::Startup)?;
        let canceled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let epoch_canceled = canceled.clone();
        let interrupts = self.interrupts.clone();
        let generation = interrupts.load(std::sync::atomic::Ordering::SeqCst);
        store.epoch_deadline_callback(move |_| {
            if epoch_canceled.load(std::sync::atomic::Ordering::SeqCst)
                || interrupts.load(std::sync::atomic::Ordering::SeqCst) != generation
            {
                Ok(wasmtime::UpdateDeadline::Interrupt)
            } else {
                Ok(wasmtime::UpdateDeadline::Continue(1))
            }
        });
        store.set_epoch_deadline(1);
        let instance =
            Instance::new(&mut store, &self.module, &[]).map_err(|_| EngineFailure::Startup)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(EngineFailure::Startup)?;
        let request = instance
            .get_typed_func::<(), u32>(&mut store, "bap_request_ptr")
            .map_err(|_| EngineFailure::Startup)?
            .call(&mut store, ())
            .map_err(|_| EngineFailure::Trap)? as usize;
        let response = instance
            .get_typed_func::<(), u32>(&mut store, "bap_response_ptr")
            .map_err(|_| EngineFailure::Startup)?
            .call(&mut store, ())
            .map_err(|_| EngineFailure::Trap)? as usize;
        if request
            .checked_add(REQUEST_SLOT)
            .is_none_or(|end| end > memory.data_size(&store))
            || response
                .checked_add(RESPONSE_SLOT)
                .is_none_or(|end| end > memory.data_size(&store))
            || !(request + REQUEST_SLOT <= response || response + RESPONSE_SLOT <= request)
        {
            return Err(EngineFailure::Response);
        }
        memory
            .write(&mut store, request, input)
            .map_err(|_| EngineFailure::Response)?;
        if let Some(bytes) = archive {
            let pointer = instance
                .get_typed_func::<(), u32>(&mut store, "bap_archive_ptr")
                .map_err(|_| EngineFailure::Startup)?
                .call(&mut store, ())
                .map_err(|_| EngineFailure::Trap)? as usize;
            let end = pointer
                .checked_add(ARCHIVE_SLOT)
                .ok_or(EngineFailure::Response)?;
            if end > memory.data_size(&store)
                || !(end <= request || request + REQUEST_SLOT <= pointer)
                || !(end <= response || response + RESPONSE_SLOT <= pointer)
            {
                return Err(EngineFailure::Response);
            }
            memory
                .write(&mut store, pointer, bytes)
                .map_err(|_| EngineFailure::Response)?;
        }
        let (done, wait) = std::sync::mpsc::channel();
        let engine = self.engine.clone();
        let deadline = self.limits.deadline;
        let started = std::time::Instant::now();
        let timer = std::thread::Builder::new()
            .spawn(move || {
                if matches!(
                    wait.recv_timeout(deadline.saturating_sub(started.elapsed())),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                ) {
                    canceled.store(true, std::sync::atomic::Ordering::SeqCst);
                    engine.increment_epoch();
                    true
                } else {
                    false
                }
            })
            .map_err(|_| EngineFailure::Startup)?;
        let result: std::result::Result<u32, EngineFailure> = (|| match route {
            abi::Route::Archive => instance
                .get_typed_func::<(u32, u32), u32>(&mut store, route.name())
                .map_err(|_| EngineFailure::Startup)?
                .call(
                    &mut store,
                    (
                        archive.ok_or(EngineFailure::Startup)?.len() as u32,
                        input.len() as u32,
                    ),
                )
                .map_err(|_| EngineFailure::Trap),
            abi::Route::Grant(m) | abi::Route::Http(m) => instance
                .get_typed_func::<(u32, u32), u32>(&mut store, route.name())
                .map_err(|_| EngineFailure::Startup)?
                .call(&mut store, (m, input.len() as u32))
                .map_err(|_| EngineFailure::Trap),
            _ => instance
                .get_typed_func::<u32, u32>(&mut store, route.name())
                .map_err(|_| EngineFailure::Startup)?
                .call(&mut store, input.len() as u32)
                .map_err(|_| EngineFailure::Trap),
        })();
        let elapsed = started.elapsed();
        let _ = done.send(());
        let canceled = timer.join().map_err(|_| EngineFailure::Canceled)?;
        if canceled || elapsed >= deadline {
            return Err(EngineFailure::Canceled);
        }
        let status = result?;
        let len = instance
            .get_typed_func::<(), u32>(&mut store, "bap_response_len")
            .map_err(|_| EngineFailure::Response)?
            .call(&mut store, ())
            .map_err(|_| EngineFailure::Trap)? as usize;
        match status {
            0 => {
                if len != 0
                    || memory
                        .data(&store)
                        .get(response..response + RESPONSE_SLOT)
                        .ok_or(EngineFailure::Response)?
                        .iter()
                        .any(|b| *b != 0)
                {
                    return Err(EngineFailure::Response);
                }
                Ok(Err(Invalid))
            }
            1 if len > 0 && len <= RESPONSE_SLOT => {
                let bytes = memory
                    .data(&store)
                    .get(response..response + len)
                    .ok_or(EngineFailure::Response)?
                    .to_vec();
                Ok(Ok(bytes))
            }
            _ => Err(EngineFailure::Response),
        }
    }
    /// Sets only the archive-route fuel ceiling; existing routes retain HostLimits.fuel.
    pub fn with_archive_budget(mut self, fuel: u64) -> std::result::Result<Self, EngineFailure> {
        if fuel == 0 {
            return Err(EngineFailure::Startup);
        }
        self.archive_fuel = fuel;
        Ok(self)
    }
    /// Verifies a bounded archive against separately supplied trust and every expected boundary.
    pub fn verify_offline_anchored_export(
        &self,
        object: &bap::types::ArchivedObject,
        keys: &bap::types::HistoricalKeyChain,
        expected: &bap::types::ExpectedAnchoredExport,
        bounds: &Bounds,
    ) -> Execution<(bap::facts::AnchoredExportFacts, i64)> {
        if object.chunks.is_empty() || object.chunks.len() as u64 > bounds.archive_chunks() {
            return Ok(Err(Invalid));
        }
        let mut total = 0usize;
        for chunk in &object.chunks {
            if chunk.is_empty() {
                return Ok(Err(Invalid));
            }
            total = match total.checked_add(chunk.len()) {
                Some(n) if n <= ARCHIVE_SLOT && n as u64 <= bounds.archive_bytes() => n,
                _ => return Ok(Err(Invalid)),
            };
        }
        let mut frame = [0u8; REQUEST_SLOT];
        let n = match archive::encode(&object.version, keys, expected, bounds, &mut frame) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        let mut bytes = Vec::with_capacity(total);
        for chunk in &object.chunks {
            bytes.extend_from_slice(chunk)
        }
        match self.execute_with_archive(abi::Route::Archive, &frame[..n], Some(&bytes))? {
            Ok(response) => {
                Ok(Ok(archive::read_response(&response, expected)
                    .map_err(|_| EngineFailure::Response)?))
            }
            Err(e) => Ok(Err(e)),
        }
    }

    pub fn verify_grant(
        &self,
        major: u32,
        grant: &[u8],
        trusted: &PublicIssuer,
        expected: &ExpectedGrant,
    ) -> Execution<GrantFacts> {
        let mut frame = [0u8; REQUEST_SLOT];
        let length = match encode_grant(&mut frame, grant, trusted, expected) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        match self.execute(abi::Route::Grant(major), &frame[..length])? {
            Ok(bytes) => {
                let mut reader = abi::Reader::new(&bytes);
                let facts =
                    abi::read_grant(&mut reader, major).map_err(|_| EngineFailure::Response)?;
                reader.end().map_err(|_| EngineFailure::Response)?;
                Ok(Ok(facts))
            }
            Err(e) => Ok(Err(e)),
        }
    }
    pub fn check_http_envelope(
        &self,
        major: u32,
        credentials: &Credentials,
        expected: &ExpectedEnvelope,
    ) -> Execution<EnvelopeFacts> {
        self.envelope(abi::Route::Http(major), credentials, expected)
    }
    pub fn check_loopback_envelope(
        &self,
        credentials: &Credentials,
        expected: &ExpectedEnvelope,
    ) -> Execution<EnvelopeFacts> {
        self.envelope(abi::Route::Loopback, credentials, expected)
    }
    fn envelope(
        &self,
        route: abi::Route,
        credentials: &Credentials,
        expected: &ExpectedEnvelope,
    ) -> Execution<EnvelopeFacts> {
        let mut frame = [0u8; REQUEST_SLOT];
        let length = match encode_envelope(&mut frame, credentials, expected, None) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        match self.execute(route, &frame[..length])? {
            Ok(bytes) => Ok(Ok(abi::read_envelope(
                &bytes,
                route.major().map_err(|_| EngineFailure::Response)?,
            )
            .map_err(|_| EngineFailure::Response)?)),
            Err(e) => Ok(Err(e)),
        }
    }
    pub fn check_artifact_envelope(
        &self,
        credentials: &Credentials,
        expected: &ExpectedArtifact,
    ) -> Execution<ArtifactFacts> {
        let mut frame = [0u8; REQUEST_SLOT];
        let length = match encode_artifact(&mut frame, credentials, expected) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        match self.execute(abi::Route::Artifact, &frame[..length])? {
            Ok(bytes) => Ok(Ok(
                abi::read_artifact(&bytes).map_err(|_| EngineFailure::Response)?
            )),
            Err(e) => Ok(Err(e)),
        }
    }
}
fn encode_grant(
    out: &mut [u8],
    grant: &[u8],
    trusted: &PublicIssuer,
    expected: &ExpectedGrant,
) -> bap::Result<usize> {
    let b = &expected.bounds;
    let mut w = abi::Writer::new(out);
    w.field(grant, b.compact_bytes())?;
    w.text(&trusted.key_id, b.kid_bytes())?;
    w.field(&trusted.public_key, 65)?;
    w.text(&expected.issuer, b.identifier_bytes())?;
    w.text(&expected.audience, b.identifier_bytes())?;
    w.i64(expected.evaluation_time)?;
    w.u32(u32::try_from(expected.skew).map_err(|_| Invalid)?)?;
    w.bounds(b)?;
    Ok(w.at)
}
fn encode_envelope(
    out: &mut [u8],
    credentials: &Credentials,
    e: &ExpectedEnvelope,
    artifact: Option<(&[u8; 32], &str)>,
) -> bap::Result<usize> {
    let b = &e.bounds;
    let mut args = [0u8; REQUEST_SLOT];
    let mut aw = abi::Writer::new(&mut args);
    aw.value(&e.cast_arguments, 1, &mut 0, b)?;
    let args_len = aw.at;
    let mut w = abi::Writer::new(out);
    w.field(&credentials.grant, b.compact_bytes())?;
    w.field(&credentials.proof, b.compact_bytes())?;
    w.text(&e.trusted_issuer.key_id, b.kid_bytes())?;
    w.field(&e.trusted_issuer.public_key, 65)?;
    w.text(&e.issuer, b.identifier_bytes())?;
    w.text(&e.audience, b.identifier_bytes())?;
    if let Some((digest, format)) = artifact {
        w.field(digest, 32)?;
        w.text(format, b.operation_bytes())?;
    } else {
        w.text(&e.method, b.method_bytes())?;
        w.text(&e.target_uri, b.uri_bytes())?;
    }
    w.text(&e.invocation_id, 36)?;
    w.text(&e.operation, b.operation_bytes())?;
    w.field(&args[..args_len], REQUEST_SLOT as u64)?;
    w.i64(e.evaluation_time)?;
    w.u32(u32::try_from(e.clock_skew).map_err(|_| Invalid)?)?;
    w.u32(u32::try_from(e.proof_max_age).map_err(|_| Invalid)?)?;
    match &e.nonce {
        NonceMode::NotRequired => w.byte(0)?,
        NonceMode::Required(n) => {
            w.byte(1)?;
            w.text(n, b.nonce_bytes())?;
        }
    }
    w.bounds(b)?;
    Ok(w.at)
}

fn encode_artifact(
    out: &mut [u8],
    credentials: &Credentials,
    e: &ExpectedArtifact,
) -> bap::Result<usize> {
    let b = &e.bounds;
    let mut args = [0u8; REQUEST_SLOT];
    let mut aw = abi::Writer::new(&mut args);
    aw.value(&e.cast_arguments, 1, &mut 0, b)?;
    let args_len = aw.at;
    let mut w = abi::Writer::new(out);
    w.field(&credentials.grant, b.compact_bytes())?;
    w.field(&credentials.proof, b.compact_bytes())?;
    w.text(&e.trusted_issuer.key_id, b.kid_bytes())?;
    w.field(&e.trusted_issuer.public_key, 32)?;
    w.text(&e.issuer, b.identifier_bytes())?;
    w.text(&e.audience, b.identifier_bytes())?;
    w.field(&e.artifact_digest, 32)?;
    w.text(&e.artifact_format, b.operation_bytes())?;
    w.text(&e.invocation_id, 36)?;
    w.text(&e.operation, b.operation_bytes())?;
    w.field(&args[..args_len], REQUEST_SLOT as u64)?;
    w.i64(e.evaluation_time)?;
    w.u32(u32::try_from(e.clock_skew).map_err(|_| Invalid)?)?;
    w.u32(u32::try_from(e.proof_max_age).map_err(|_| Invalid)?)?;
    match &e.nonce {
        None => w.byte(0)?,
        Some(n) => {
            w.byte(1)?;
            w.text(n, b.nonce_bytes())?;
        }
    }
    w.bounds(b)?;
    Ok(w.at)
}

#[cfg(test)]
#[path = "tests/behavior.rs"]
mod behavior;
