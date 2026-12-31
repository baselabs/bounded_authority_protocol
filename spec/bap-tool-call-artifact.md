# Canonical MCP tool-call artifact

This binding defines `io.bounded-authority/mcp-tool-call` for the MCP revision
`2026-07-28`. The format name fixes this construction permanently. Unknown formats
and metadata revisions are invalid; there is no negotiation or latest-version rule.
This is a package-defined binding, with no claim of external MCP extension acceptance.

## Preparation boundary

`BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.prepare/3`
accepts raw JSON-RPC bytes, a host-configured `ToolCallContext`, and tighten-only
`V1.Bounds`. It returns `{:ok, PreparedToolCall}` or the value-free
`{:error, :invalid}`. Preparation verifies no signature, issuer, audience, replay,
revocation, operational authority, or earlier input-round association.

The context has exactly `artifact_format`, `operation`, `required_capabilities`,
and `transit_metadata_keys`. The format is the name above and shares the inherited `operation_bytes` limit;
a tightened limit shorter than that fixed name is invalid before hashing. The operation is bounded
printable ASCII and comes from the configured tool. Required capabilities are
nonempty object-key paths in a bounded list: `array_items` bounds the list,
`path_segments` each path, and `key_bytes` each UTF-8 segment. Paths are nonempty;
an empty string segment names an empty JSON object key. Raw-frame `total_nodes`
is not an additional aggregate budget for this independently bounded host list.
A terminal must exist; its value need not be truthy or an object. The pinned schema
independently constrains known capability shapes. Availability never grants authority.

The prepared value has exactly `artifact`, `artifact_digest`, `artifact_format`,
`operation`, `cast_arguments`, `credentials`, `dispatch_parameters`, and
`verification: :not_evaluated`. Its inspection is redacted; it has no generic JSON
encoder. It must never replace raw credentials at an operational verification boundary.

## Raw frame and I-JSON

The request object has exactly `jsonrpc`, `id`, `method`, and `params`. `jsonrpc`
is `2.0`, `method` is `tools/call`, and `id` is a bounded string or integer. Null,
Boolean, and lexically floating IDs are invalid, including `1.0` and `1e0`.
Notifications, responses, batches, extra outer members, and trailing input are invalid.

The existing bounded decoder runs on the entire received frame, preserving numeric
tags and rejecting duplicate decoded member names, malformed UTF-8, lone surrogates,
overlong numeric lexemes, nonfinite spellings, and over-magnitude numbers. Limits
apply to all nodes, including metadata that will be excluded from the artifact.
A binding-local scan then rejects Unicode U+FDD0 through U+FDEF and every plane's
U+xFFFE/U+xFFFF in all strings and member names. Frozen shared decoder verdicts
are unchanged. This scan precedes canonicalization and artifact hashing.

## Parameters and pinned schema

`params` has exactly the allowed names `_meta`, `name`, `arguments`,
`inputResponses`, and `requestState`; the first two are required. The name equals
configured `operation`. Present arguments are an object; omitted arguments remain
omitted in artifact bytes and project to the empty object.

Known fields follow the 29-definition `CallToolRequestParams` closure of the pinned
MCP schema, SHA-256
`ef70b61f99b6d2e5e3b46863822eab08dff6a45bedc7a08914e0e5b133f40203`.
Schema objects remain open except the explicitly closed binding objects above.
`anyOf` permits every matching alternative, including overlapping alternatives.
Schema integers include mathematically integral floating spellings; this differs
from the explicit lexical RPC-ID rule. `JSONObject` and recursive `JSONValue`
exclude null and fractional numbers, while arbitrary tool arguments, tool-use
input, open extra fields, and unconstrained structured content retain those values.

`Root.uri` has its explicit `file://` requirement. Draft 2020-12 `format` annotations
do not add generic URI, base64, date, MIME, or resource-fetching validators. Form,
sampling, and tool-result associations with earlier requests remain host obligations;
the pure context contains no history or requested form/tool schema.

## Closed metadata and raw credentials

The fixed metadata table is:

| Key | Rule |
|---|---|
| `io.bounded-authority/capability-authorization` | Required exact object with nonempty string `grant` and `proof`; no other members |
| `io.modelcontextprotocol/protocolVersion` | Required exact `2026-07-28` |
| `io.modelcontextprotocol/clientCapabilities` | Required pinned ClientCapabilities object |
| `io.modelcontextprotocol/clientInfo` | Optional pinned Implementation shape, telemetry only |
| `progressToken` | Optional pinned string or mathematical integer, transit only |
| `io.modelcontextprotocol/logLevel` | Optional pinned LoggingLevel enum, transit only |

Each carried compact passes the existing bounded three-nonempty-segment scanner.
There is no second credential decoder or signature verification during preparation.
The raw pair becomes `V1.Credentials`; combined detached-artifact verification still
validates its exact bytes against independently configured trusted inputs.

The host may configure at most 16 additional exact transit keys, also bounded by
`array_items` and `key_bytes`. Keys obey the pinned metadata grammar. This BAP
construction restricts prefix labels to ASCII
`[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?`, separated by dots before `/`.
Names are empty or begin/end with ASCII alphanumeric characters, with ASCII
alphanumeric, hyphen, underscore, and dot interiors. Accepted key bytes are not case-folded,
normalized, or converted with IDNA. Reserved-prefix classification alone compares ASCII labels
case-insensitively. This ASCII prefix restriction is local to BAP;
the upstream prefix prose does not explicitly name an alphabet.

Transit configuration refuses fixed-table keys, the `io.bounded-authority/` prefix under
ASCII case-insensitive label comparison, and prefixes whose second label is `mcp` or
`modelcontextprotocol` under that same comparison. Thus mixed-case spellings cannot be used to
reclassify reserved metadata as transit metadata.
It also refuses the exact effect/control override names `name`, `arguments`,
`projection`, `format`, `artifact_format`, `authority`, and `skip-check`.
Other unlisted metadata is invalid. Configured transit values remain bounded
I-JSON and cannot change any check. They never reach dispatch parameters.
Schema-defined nested MetaObject and extension names obey their own grammar;
transit's reserved-prefix prohibition is not recursively imposed on them.

## Canonical bytes and projection

Remove only top-level `params._meta`. Nested `_meta` in tool arguments is signed
ordinary tool data. Canonicalize the remaining parameters with RFC 8785 JCS, then
decode those exact canonical bytes for both dispatch and projected arguments:

```text
artifact = JCS(params without top-level _meta)
dispatch_parameters = bounded_decode(artifact)
cast_arguments = dispatch_parameters.arguments or the empty object
artifact_digest = DetachedArtifact.artifact_digest(artifact, resolved_bounds)
```

The readback uses the same resolved decoder bounds. An exponent spelling may
expand past a tightened numeric-lexeme or JSON-byte limit after canonicalization;
such a construction is invalid. Canonical output is additionally bounded by
`jcs_bytes` and `artifact_bytes`. The existing typed request preimage owner validates
operation and projected arguments before any artifact hash; it computes no discarded
request digest. Input responses and request state are artifact-covered only, not
request-digest inputs or selector roots.

Integral-valued `3.0` and `3e0` become canonical `3` and project with the integer
tag. `3.5` retains the float tag. A float `gte 3.25` grant selector refuses the
former and accepts the latter. Integral float grant bounds themselves canonicalize
to integer bounds; grant authors must account for that frozen v2 rule. Tools needing
fractional comparisons can use integer-scaled arguments or the separately named
schema-coerced query construction, never silently replace these projected tags.

## Bounds and host use

The entire raw frame is bounded by `json_bytes` (maximum 65,536). Every JSON string,
including each grant, proof, and request state, is bounded by `string_bytes`
(maximum 8,192), below the HTTP compact ceiling of 65,536. Metadata, both compacts,
and effect inputs share the aggregate frame budget; independent maxima are not a
promise that their sum fits. No frozen maximum is widened.

The receiver prepares received bytes, performs detached combined verification with
host-derived trusted keys, issuer, audience, operation, invocation, time, nonce,
and the prepared digest/arguments, then applies live host policy and replay state.
Only digest-covered prepared parameters may reach dispatch. A host whose effect
depends on excluded metadata cannot use this construction for that behavior.

A changed input round changes input responses or request state, changes artifact
bytes, and requires a fresh invocation ID. An identical resend uses verified-duplicate
handling. Only the final verified round reaches the handler. The adopting host owns
these stateful obligations and JSON-RPC error mapping; the library's real local pipe
drill proves preparation/cryptographic transport composition only.

Work is bounded scanning, bounded-tree traversal, canonical member sorting, and
linear hashing. Memory is bounded by the frame, parsed trees, and canonical output.
The production helper has no filesystem, network, clock, environment, key custody,
signing callback, or framework dependency.

## Conformance

The additive corpus is `priv/conformance/application-profiles/tool-call-artifact`.
Its indexed binary sidecar supplies original raw frame slices, including malformed
bytes, directly to each public preparation entry point. Independent Node JCS and
schema evaluation certify exact artifact bytes, digest, dispatch, and typed argument
tags. The `canonical-number-3.0` and `canonical-number-3.5` rows carry the numeric
projection pair above; real signed grant tests exercise its selector consequence.
The corpus has 745 cases: 111 accepted and 634 refused. Constructor preparation
vectors do not claim signature validity for their raw compact-shaped carriers.

`mix tool_call_artifact.verify` runs the shared corpus and real signed OS-pipe drill;
`mix tool_call_artifact.mutations` proves the named guard families through real
public calls and actual hash observation. Both belong to `mix quality`.
