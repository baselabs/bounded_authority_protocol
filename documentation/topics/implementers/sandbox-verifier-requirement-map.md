# Sandboxed verifier requirements

This page lists what the WebAssembly verifier and its reference host must do, and how each rule is
checked. Read it if you write a host for the module. To use the module, start with the
[sandboxed verifier guide](../../how-to/sandboxed-verifier.md).

| Requirement | Contract and source owner | Required execution evidence |
|---|---|---|
| REQ-SV-OWNERSHIP | Library owns guest, byte ABI, reference host and build identity; the host application owns its engine, trusted keys, live state, replay and effects | The host application tests its own integration |
| REQ-SV-ROUTES | Nine route/major combinations, including the fixed-major-1 offline archive route; trusted major 1/2/3 selection, fixed loopback 1 and artifact 2; guest/src/abi.rs Route/verify and host/src/lib.rs Sandbox methods | Every named wrapper and direct raw route; unknown/cross-major/profile refusals; no fallback |
| REQ-SV-IMPORTS | Zero emitted imports and no start section; host inventory | Observe the called real inventory-negative-control import, then reject it; import-admission mutant fails |
| REQ-SV-EXPORTS | Nine exact function signatures plus one bounded memory; only optional immutable linker globals; no exported table/allocator | Actual module inventory; real extra-table-export, memory/table maximum and feature controls refused |
| REQ-SV-REQUEST | Fixed 262144-byte request slot and separate 12582912-byte archive slot, 0<len<=slot before length-driven work, no caller pointers; guest/src/lib.rs call and host execute | Oversized/zero/raw lengths refused on every route before allocation; move/remove preflight mutants fail |
| REQ-SV-FRAMING | uint32BE lengths/counts, signed-i64 times, u32 age/skew, exact EOF, route key widths, nonzero 32-byte artifact digest | Raw malformed/truncated/trailing/width/overflow/tag/UTF8 cases with real exports; no compiler-error-as-kill |
| REQ-SV-VALUES | Closed eight-tag algebra, finite symmetric magnitudes, retained Integer/Float identity, duplicate-name refusal | raw_abi tests, signedzero/duplicate/depth/node/count cases, tightened bounds |
| REQ-SV-BOUNDS | Current SDK bound-name roster, positive tightening only, sorted unique overrides, uint64BE values; fixed crypto widths; artifact_bytes refused | Generated current roster plus raw bound/width tests; removal/widening/admission mutants fail |
| REQ-SV-PREALLOCATION | No-allocation input preflight; only then owned core inputs | Real allocator-delegating instrumentation with allocating positive control; every paired case; release cases under initial-memory limiter; both digests retained |
| REQ-SV-FACTS | Purpose-specific closed layouts, raw 32-byte hashes, fixed marker 0, response <= 16384; no raw credentials in facts | Exact facts parity and raw response EOF/marker/width tests; stale-output and marker-admission mutants fail |
| REQ-SV-ERRORS | Protocol0/1 only; six outer EngineFailure variants; no native fallback | Real fuel/trap/startup/cancel/response failures and valid-then-failure lifecycle; no prior facts returned |
| REQ-SV-LIFECYCLE | Response clearing plus fresh store/instance per call; dispose after every result; no cross-caller instance pooling | one_wrapper_never_returns_previous_facts_after_real_engine_failures; unrelated epoch ticks; disposal source inspection |
| REQ-SV-WORK | 64 MiB maximum unshared memory; finite fuel/deadline and bounded store/table/stack | Real limiter/fuel/deadline failures; all required corpus/generated workloads; existing budget unchanged; archive budget exactly 4*measured archive maximum |
| REQ-SV-CORE | Existing pure verifier, strict Ed25519/ES256, canonical/request/selector/time/nonce semantics | all certified and generated engine parity cases across nine routes and independent signed vectors; binding/crypto guard-family mutations |
| REQ-SV-TOOLS | Exact Rust 1.99.1 wasm subtree, existing native 1.88 floor, Wasmtime 50.0.5 requested minimal features | Actual version/tool/image identities; guest/core lock parity and normal guest/host feature closures; no post-link tool |
| REQ-SV-IDENTITY | 40-hex source_commit, clean build source roots and committed manifest equality; noncircular source manifest, whole release module and wrapper/schema identity | Change each source root/artifact while fixed record is retained; identity gate rejects; module pin before compilation/instantiation |
| REQ-SV-REPEAT | Two clean same-commit release builds at independent checkout paths, separate Cargo homes/targets, original flags/remaps | Complete record bytes AND release module bytes equal; both real outputs retained; mismatches stay RED |
| REQ-SV-RECEIPTS | Complete 13-key deterministic record; separate immutable binary/source/harness-bound execution/mutation evidence | Swapped/stale/omitted/count-altered receipt controls fail; real restored baseline and primary bytes remain stable |
| REQ-SV-SUPPLY | Separate guest normal-closure SBOM, locked archive/text hashes, local unpublished identity, exact retained notices | Actual bundle generation/validation; archive/text/component/module/stale-record refusals; deterministic bundle bytes |
| REQ-SV-PACKAGE | Ship only release bundle+docs; exact independent archive census, source/archive/installed-resource hash tie-out | Root package and unpacked consumer checks; explicit package mode validates data, not absent sources or engine execution |
| REQ-SV-CI | Offline WASM artifact validator in `mix quality.checks`, also run by `mix quality`. The native SDK has its own Linux job. | Exact-tree root gate and Linux quality checks. WASM engine behavior and reproducibility have separate checks. |
| REQ-SV-AUTHORITY | Facts remain authorization:NotEvaluated; raw credentials and independently supplied context at boundary | No authority field/callback/fallback; external host must prove each path to effects passes its own authority boundary |

Paths are relative to `sdks/rust/wasm`. Behavior tests are in `host/src/tests/`, and `mutations.py`
removes one guard at a time and requires a failure.
