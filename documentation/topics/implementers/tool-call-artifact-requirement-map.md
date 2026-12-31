# Tool-call artifact requirement map

Normative contract: [canonical MCP tool-call artifact](../../../spec/bap-tool-call-artifact.md).
All rows apply to the package-defined format `io.bounded-authority/mcp-tool-call`.

| Requirement | Contract | Evidence surface |
|---|---|---|
| REQ-TC-context | Exact host-owned context, fixed format/revision, operation equality, capability paths | Context/unit refusals; shared corpus |
| REQ-TC-frame | Closed request and params, tools/call, lexical string/integer ID, bounded whole frame | Original raw sidecar; duplicate/UTF-8/shape corpus cases |
| REQ-TC-ijson | Whole-frame I-JSON and every-plane noncharacter refusal before canonicalization/hash | Positive-controlled actual hash trace; raw/escaped value/key/excluded-metadata cases |
| REQ-TC-schema | All 29 pinned definitions, open objects, anyOf overlap, exact known-field types | Independent structural cases; native schema owners and compiler controls |
| REQ-TC-carriage | Exact raw grant/proof pair, existing bounded compact scanner, no preparation trust | Carriage/refusal cases; real detached combined verification |
| REQ-TC-metadata | Fixed table plus at most 16 exact configured transit keys; no effect/control overrides | Prefix/case/namespace matrix; metadata-invariance property |
| REQ-TC-canonical | Only top-level metadata removed; canonical bytes own dispatch and argument tags | Exact independent bytes/digests/tags; nested metadata and numeric pair |
| REQ-TC-request | Shared typed request preflight precedes artifact hash; no discarded request hash | Typed-depth/expanded-readback bounds; real call observation |
| REQ-TC-bounds | Frame 65,536; carried strings/request state 8,192; canonical/JCS/artifact/typed ceilings | Exact/one-over corpus controls and real guard mutations |
| REQ-TC-round | Input responses/state change artifact; identical resend is deterministic | Round byte/digest contrasts; adopting host owns invocation/replay/dispatch state |
| REQ-TC-result | Exact prepared fields, redacted inspection, no generic encoder, not_evaluated | Closed result assertions; real signed OS-pipe acceptance |
| REQ-TC-parity | Full Elixir/Python/Go/Rust preparation of the same original raw slices | Pinned 745-case corpus, 111 accepted/634 refused |

The pure helper does not verify prior MCP round association, operational replay,
revocation, or execution authority. Those are adopting-host checks, never inferred
from successful preparation or this requirement map.
