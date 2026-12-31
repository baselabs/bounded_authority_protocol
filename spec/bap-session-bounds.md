# Session bounds and enforcement acknowledgment

Available in package 2.1.0.

The words MUST and MUST NOT are normative. This profile describes bounded bytes and
pure checks. A successful check supplies facts; it never authorizes execution or proves
that an operating-system sandbox was installed.

## REQ-SB-IDENTITY: scope and identities

`BoundedAuthorityProtocol.SessionBounds` exposes two standalone, grant-unbound
attestation artifacts and a composition helper for an ordinary major-2 holder proof.

| Artifact | Identity | Protected `typ` | Media type |
|---|---|---|---|
| Bounds statement | `bap-session-bounds` | `ba+session-bounds` | `application/ba-session-bounds+jwt` |
| Enforcement acknowledgment | `bap-enforcement-acknowledgment` | `ba+enforcement-acknowledgment` | `application/ba-enforcement-acknowledgment+jwt` |

Both artifacts require Ed25519, `alg: EdDSA`, and payload integer `v: 1`. That value
binds the attestation to contract-major-1 mechanics; it does not select a schema or
activate another signature suite. The corresponding identities, types, and media types
with the suffix `-es256` are reserved inactive and MUST be refused. No input chooses a
suite. Unknown types, versions, algorithms, headers, and claims MUST be refused.

The session proof remains `dpop+jwt`, `v: 2`, Ed25519, with operation
`ba.acp.session.create`. The existing major-2 verifier accepts it under its matching
expected request. The session wrapper additionally verifies the raw bounds statement,
checks containment, and binds both digests. There is no new session-proof wire type.

Policy derivation, issuance, trusted-key selection, replay reservation, sandbox compilation,
installation, and work release belong to the adopting authority service and agent host.
Build identity is opaque; this package imports no blueprint schema.

The binding makes these explicit choices beyond a list of network restrictions: local tool
servers must match command patterns and a readable filesystem root; an acknowledgment
binds the statement digest, invocation, returned session ID, and its own issuance time;
command patterns admit one terminal `{rest: true}` token; publication, when allowed,
names a broker. These are profile rules, not assertions about the outer ACP schema.

## REQ-SB-API: closed native values

Every nonboolean failure is `{:error, :invalid}`; corresponding SDK failures carry no
input values. `within_bounds?/2` returns `false` for malformed input and failed containment.
No operation performs I/O, reads a clock, generates randomness, or resolves trust.

| Function | Successful result |
|---|---|
| `canonical_bounds(policy, limits)` | Canonical policy bytes |
| `bounds_digest(policy, limits)` | Raw 32-byte policy digest |
| `bounds_statement_signing_input(statement, limits)` | `SigningInput`, kind `:session_bounds` |
| `assemble_bounds_statement(input, signature, limits)` | Compact statement |
| `decode_bounds_statement(compact, limits)` | Untrusted decoded statement |
| `check_bounds_statement(compact, expected)` | `BoundsStatementFacts` |
| `within_bounds?(policy, session_context)` | Boolean |
| `session_arguments(intent, limits)` | Complete typed major-2 arguments |
| `session_proof_signing_input(proof, limits)` | Ordinary major-2 `SigningInput`, kind `:proof` |
| `check_session_proof(credentials, expected)` | Existing major-2 `EnvelopeFacts` |
| `enforcement_acknowledgment_signing_input(acknowledgment, limits)` | `SigningInput`, kind `:enforcement_acknowledgment` |
| `assemble_enforcement_acknowledgment(input, signature, limits)` | Compact acknowledgment |
| `decode_enforcement_acknowledgment(compact, limits)` | Untrusted decoded acknowledgment |
| `check_enforcement_acknowledgment(compact, expected)` | `EnforcementAcknowledgmentFacts` |

Assemblers also provide maximum-bounds two-argument forms. The named input records are
closed: an unknown or missing field is invalid; a generic map does not stand in for a
required native record. Nested wire objects use the exact member names below.

- `SandboxBounds`: `file_system_roots`, `command_patterns`, `network_destinations`, optional `publication`.
- `BoundsStatement`: `issuer_key_id`, `issuer`, `audience`, `build_identity`, `nonce`, `issued_at`, `not_before`, `expires_at`, `decision_id`, `sandbox_bounds`.
- `ExpectedBoundsStatement`: `trusted_issuer`, `issuer`, `audience`, `build_identity`, `nonce`, `decision_id`, `evaluation_time`, `clock_skew`, `seen_nonces`, `bounds`.
- `SessionContext`: `working_directory`, `roots`, `tool_servers`, `bounds`.
- `SessionIntent`: `working_directory`, `roots`, `tool_servers`, `bounds_digest`, `statement_digest`.
- `SessionProof`: `holder_public_key`, `grant_compact`, `proof_id`, `invocation_id`, `issued_at`, `nonce`, `target_uri`, `intent`.
- `ExpectedSession`: `trusted_issuer`, `issuer`, `audience`, `target_uri`, `invocation_id`, `proof_max_age`, `intent`, raw `bounds_statement`, complete `statement_context`.
- `EnforcementAcknowledgment`: `host_key_id`, `bounds_digest`, `statement_digest`, `invocation_id`, `session_id`, `issued_at`, `mechanisms`.
- `ExpectedAcknowledgment`: `trusted_host`, `invocation_id`, `session_id`, raw `bounds_statement`, complete `statement_context`, complete `session_context`.

Statement and acknowledgment trusted keys are `V1.HistoricalPublicKey` values with
`key_id`, `public_key`, `valid_from`, and `valid_before`. A session's grant key is a
`V1.TrustedIssuer`, following the existing grant contract. The caller independently
associates the host key with the expected host and build. Credentials never select trust.

## REQ-SB-PATHS: filesystem roots

A path is `/`, or `/` followed by nonempty slash-separated UTF-8 segments. Refuse relative
paths, empty segments, `.` or `..` segments, trailing slash except `/`, backslash, NUL,
ASCII controls, and DEL. Bound the complete path by `string_bytes` and the number of
segments by `path_segments`. Case and Unicode bytes are preserved. Percent escapes are
ordinary filename bytes. No Unicode, symlink, mount, drive, home, or platform normalization
is performed. Windows drive and UNC spellings are not admitted.

A root is exactly `{path, mode}` with mode `read` or `write`. Write includes read; read
never includes write. An ancestor contains a candidate only at a full segment boundary:
`/work` contains `/work/a` but not `/workspace`; `/` contains every valid absolute path.
Duplicate paths are invalid, including the same path with different modes. Distinct
nested roots form a union, without order-dependent override or an implicit deny rule.

## REQ-SB-COMMANDS: command patterns

A pattern is exactly `{executable, arguments}`. The executable is an absolute path under
the preceding grammar. Arguments are exact UTF-8 strings, optionally followed by one
terminal object exactly `{rest: true}`. Empty string arguments are valid; NUL is invalid.
All string and array resource limits apply. Duplicate canonical patterns are invalid.

Match executable and string tokens by exact bytes. Without the terminal token, arity must
match exactly. With the token, zero or more trailing string arguments are allowed. No other
wildcard, regex, shell expansion, environment interpolation, or executable-prefix match is
provided. The host executes without an implicit shell. A permitted shell executable still
requires mediation of its effects.

## REQ-SB-DESTINATIONS and REQ-SB-PUBLICATION: exact endpoints

A destination is a canonical absolute HTTPS endpoint within `uri_bytes`. It is valid iff
`V1.Uri.normalize(destination, limits) == {:ok, destination}`, with three additional
refusals: IPvFuture literals, IPv6 zone identifiers, and wildcards. The normalizer already
rejects or changes query strings, fragments, userinfo, uppercase hosts,
noncanonical authorities, and explicit default port 443. RFC reg-name spellings preserved
by the normalizer, including trailing-dot hosts and permitted sub-delimiters, remain valid;
this profile adds no DNS-label-only restriction. Nondefault ports are decimal
1–65535 without leading zeroes. Matching is exact endpoint equality, never host suffix or
path prefix. Distinct IPv6 spellings preserved by the normalizer remain distinct members.
No DNS lookup or redirect following occurs.

Absent publication means no publication right. Present publication is exactly
`{broker: canonical_https_endpoint}`. Null, empty objects, direct-publication booleans,
wildcards, and unknown members are invalid on the wire. A broker does not add a network
destination; the host mediates the broker connection separately.

## REQ-SB-TOOLS: complete tool-server configuration

Use the ACP member names and discriminator without a rename layer:

- Remote: exactly `{type, name, url, headers}`; type is `http` or `sse`, URL is a canonical HTTPS endpoint, and headers is exactly `[]`.
- Local process: exactly `{name, command, args, env}`, without a type member; command is an absolute path, args is an exact list of strings, and env is exactly `[]`.

Names are nonempty opaque UTF-8 identifiers within `identifier_bytes`; C0 controls,
DEL, and C1 controls are refused. Duplicate names, other transport variants, extra members,
nonempty header/environment arrays, and malformed configurations are invalid. The host
supplies a trusted fixed environment and any trusted credentials. It MUST refuse an ACP
configuration it cannot represent completely; it MUST NOT silently omit effective fields.

The POSIX path and empty header/environment restrictions are this binding's scope. They
do not imply that ACP forbids broader configurations. A local tool server inside a
Streamable HTTP ACP session does not activate an ACP stdio binding.

## REQ-SB-CANONICAL and REQ-SB-LIMITS: canonical bounds and identities

The bounds wire object has exactly `file_system_roots`, `command_patterns`, and
`network_destinations`, with `publication` only when present. Empty arrays mean deny that
category. Sort roots by UTF-8 path bytes, commands by their complete JCS bytes, and endpoints
by UTF-8 bytes; refuse duplicates before sorting. Producer order is immaterial. Wire
parsing requires the canonical array order and JCS bytes; it never repairs an input.

Each policy array has at most `min(64, array_items)` entries. The constant 64 is specific
to this profile. Shared `V1.Bounds` remains unchanged and tighten-only. All raw, serialized,
JSON-tree, depth, node, string, and segment limits apply. A policy MUST also fit a complete
acknowledgment under the same `array_items` bound: four categories, one entry per root,
command, and endpoint, plus a broker entry when present. The maximum is 197; a tightened
bound can make an otherwise valid policy invalid.

Let `C` be JCS of the canonical closed bounds object, bounded by `jcs_bytes`:

```text
B = SHA-256("BAP-SESSION-BOUNDS" || 0x00 || "BOUNDS" || 0x00 ||
           uint64be(byte_length(C)) || C)
S = SHA-256(exact_bounds_statement_compact_bytes)
```

Lengths are checked before framing and hashing. Digests are nonzero raw 32-byte native
values and canonical unpadded base64url strings on the wire. `B` identifies policy content;
it intentionally excludes nonce, build, audience, decision, and time. `S` binds the exact
signed statement containing those values. Neither digest is a credential.

## REQ-SB-STATEMENT: statement wire and verification

Header: exactly `alg`, `kid`, `typ`, with `EdDSA` and `ba+session-bounds`. Payload: exactly
`v`, `iss`, `aud`, `build_identity`, `nonce`, `iat`, `nbf`, `exp`, `decision_id`, `bounds`,
`bounds_digest`. The producer computes the digest from its policy, never from a separate
caller-supplied digest. Header and payload MUST be JCS. Sign the exact standard JWS signing
input; do not add a signature-domain prefix or rewrite accepted signature bytes.

Issuer, audience, and decision use the existing StringOrURI grammar. Audience is one
string, never an array. Build identity is nonempty opaque UTF-8 within `identifier_bytes`.
Nonce follows the existing nonce grammar within `nonce_bytes`. Times are integers within `integer_magnitude`, with `iat < exp`
and `nbf < exp`; no ordering between issuance and not-before is imposed.

The checker validates exact expected shape, tightened limits, and the historical key;
parses canonical bytes; checks issuer/key ID, audience, build, nonce, and decision equality;
recomputes `B`; applies every time comparison below; and verifies the strict Ed25519
signature under the caller's key. With evaluation time `t` and skew `s`:

```text
iat <= t + s
nbf <= t + s
exp >  t - s
iat >= key.valid_from
key.valid_before == unbounded OR iat < key.valid_before
```

The caller's `seen_nonces` is a duplicate-free list of valid nonce bytes with at most
`array_items` members. The expected nonce MUST be absent. A nonempty list containing only
other nonces is valid. The list is an explicit snapshot for the issuer/key/audience/build
scope, not a replay store discovered by the verifier. The checker does not update it.
Concurrent checks of the same unseen nonce can both succeed.

## REQ-SB-CONTAINMENT: session set computation

After validating complete policy and context, containment is true only if:

1. The working directory is contained in a readable policy root.
2. Every requested root has a containing policy root with sufficient mode. Requested roots are closed and duplicate-free. The working directory also lies in the effective requested-root set.
3. Every remote tool endpoint is an exact policy destination. Every local executable/argv matches a command pattern, and that executable lies in a readable policy root.

The caller supplies the full effective roots, including a readable root for the working
directory if needed. No root is silently added or elevated. Empty requested roots cannot
cover a working directory. A malformed value, prefix collision, mode escalation, uncovered
directory, or unlisted server returns false. Publication and all other restrictions still
apply to the resulting processes.

This is lexical containment. The host MUST mediate symlink, mount, case-folding, redirect,
and address-rebinding behavior at use time, and refuse backends that cannot enforce the
meaning. No filesystem query or general policy-intersection engine is provided.

## REQ-SB-SESSION: ordinary major-2 session proof

Session arguments are exactly the typed object `{working_directory, roots, tool_servers,
bounds_digest, statement_digest}`. Roots are sorted by path and servers by unique name.
The digests are base64url strings of `B` and `S`. All members are required, and the producer
refuses zero or wrong-width digests and a working directory outside the requested roots.
There is no arbitrary `cast_arguments` replacement.

The producer fixes method `POST`, operation `ba.acp.session.create`, the caller's configured
ACP HTTPS endpoint, and the complete typed arguments. Its nonce is required. The wrapper
requires that nonce to equal the verified statement nonce. Existing major-2 grant selectors,
request hashing, holder binding, invocation checks, and proof freshness remain unchanged.

`check_session_proof/2` rechecks the raw statement against complete `statement_context`,
recomputes `B` and `S`, validates/canonicalizes the intent, compares both digests, and checks
containment. It then constructs the `V1.ExpectedRequest` and calls `V2.check_envelope/2`
with the raw grant and proof. Evaluation time, skew, and resource bounds come from
`statement_context`; the caller does not supply another expected request or decoded facts.

A genuine ordinary proof omitting a digest may pass the generic verifier against its own
matching arguments. It MUST fail the session wrapper. An adopting host uses the wrapper;
it MUST NOT treat generic major-2 verification as proof that the required session binding
was checked. Other grant majors are refused by the producer and wrapper.

## REQ-SB-COVERAGE: acknowledgment grammar

Header: exactly `alg`, `kid`, `typ`, with `EdDSA` and `ba+enforcement-acknowledgment`.
Payload: exactly `v`, `bounds_digest`, `statement_digest`, `ba_inv`, `session_id`, `iat`,
`mechanisms`. Invocation uses the existing UUID grammar. Returned session ID uses the
permission-answer opaque identifier grammar. Issuance time is integral and bounded.
Header and payload MUST be JCS. Both digests are carried even though `B` is derivable from
the statement; both are compared.

Mechanisms is a list of objects exactly `{member, mechanism}`. Always require category
entries `/file_system_roots`, `/command_patterns`, `/network_destinations`, and `/publication`.
Require each root, command, and endpoint at its canonical zero-based index, and
`/publication/broker` when publication exists. No member may be omitted, duplicated, or
added. Sort by UTF-8 member bytes, not numeric index: `/file_system_roots/10` precedes
`/file_system_roots/2`.

| Mechanism | Permitted coverage |
|---|---|
| `filesystem-mediation` | Filesystem category and each root |
| `process-mediation` | Command category and each pattern |
| `network-mediation` | Network category and each endpoint |
| `publication-broker` | Present publication category and broker |
| `deny-all` | An empty filesystem/command/network category, or absent publication |

`deny-all` on a leaf or nonempty category is invalid. Wrong-category mechanisms, arbitrary
backend names, `none`, and `best-effort` are invalid. Category entries commit to deny by
default and mediate every listed member. These are enforcement classes, not hardware or
operating-system attestations.

## REQ-SB-ACKNOWLEDGMENT: complete acknowledgment verification

The checker rechecks the raw statement with its complete expected context, validates the
session context and containment, then checks acknowledgment closure, host key ID and strict
signature, both digests, invocation, returned session ID, and exact coverage. The host's
`iat` must lie in the independently trusted historical key window. There is no additional
acknowledgment freshness window.

Statement facts cannot replace raw signed bytes. A new nonce/build statement with identical
bounds has another `S`, so it cannot accept an acknowledgment of the old statement. Check
before marking the statement nonce consumed. Later archival checks require the original
explicit evaluation context and make no live-freshness claim.

## REQ-SB-FACTS and REQ-SB-ERRORS: results

Statement facts contain exactly `version` (1), `issuer_key_id`, `issuer_key_fingerprint`,
`issuer`, `audience`, `build_identity`, `nonce`, `issued_at`, `not_before`, `expires_at`,
`decision_id`, `sandbox_bounds`, `bounds_digest`, `statement_digest`,
`verification: :signature_and_binding`, and `trust: :not_evaluated`.

Acknowledgment facts contain exactly `version` (1), `host_key_id`, `host_key_fingerprint`,
`bounds_digest`, `statement_digest`, `invocation_id`, `session_id`, `issued_at`, `mechanisms`,
`verification: :signature_and_binding`, and `trust: :not_evaluated`.

Both render as fixed redacted values. No raw key, signature, compact, authorization marker,
or operational verdict is returned. Statement nonce is present as the host's reservation
identity and remains redacted on rendering. Decoders expose bounded untrusted fields with
`verification: :not_evaluated`; they establish no signature or trust. The session wrapper
returns existing major-2 facts with `authorization: :not_evaluated`.

All refusals are value-free, with no partial facts. Assemblers validate signing kind,
message/segment consistency, canonical structure, strict keyless signature encoding, and
limits. Assembly does not verify possession of the signing key.

## REQ-SB-CARRIAGE: ACP Streamable HTTP ordering

The [permission-answer specification](bap-permission-answer.md#req-pa-carriage-acp-carriage)
owns the extension key and closed per-message object. Session creation carries
`params._meta["io.bounded-authority/agent-client-binding"].session = {bounds_statement, grant, proof}`,
with raw compact strings. It is the only binding member on that message. The host derives
working directory, complete effective roots (including supported additional directories),
and tool-server configuration from the actual ACP request. No new root field is added to
ACP. Conflicting or unrepresentable configuration is refused.

The result carries the raw acknowledgment at
`result._meta[extension_key].enforcement_acknowledgment`, alongside the actual ACP
`sessionId`. Compare that returned ID with the acknowledgment. The creation response uses
the connection-scoped return stream; the session-scoped stream is available afterward.
No initial session ID is invented for the holder proof.

The host validates the pending creation, checks statement and proof, atomically reserves
invocation/challenge, installs the restrictions, signs an acknowledgment for the created
session, and releases work only under its own gate. Cancellation, failed installation,
missing acknowledgment, and mismatches do not release work. Peers own separate reservation
state. Resume, changed roots/tools/build, and refreshed statements require a separately
specified revalidation workflow; this profile activates creation only. No ACP stdio or
WebSocket binding is activated.

## REQ-SB-CONFORMANCE: independent agreement

The indexed corpus is `priv/conformance/attestation-profiles/session-bounds/`. Its generator
uses independent grammar/canonicalization and real ephemeral Ed25519/P-256 signing, imports
no BAP implementation, and retains only public verification material. Consumers check the
index, every file hash, inventory, unique case IDs, family counts, and public-key census.

Families cover canonical bounds, valid/refused statements, containment, session proofs,
valid/refused acknowledgments, crypto and bounds controls, and relations. Signed negative
cases isolate the intended refusal. Positive controls accompany malformed containment,
seen-set membership, widened policies, and generic major-2 acceptance. Runtime recipes
construct oversized inputs under tightened bounds.

Elixir, Python, Go, and Rust implement canonical bounds, both signed artifacts, session
construction, and session verification. There is no new TypeScript surface or WASM ABI
route. The [requirement map](../documentation/topics/implementers/session-bounds-requirement-map.md) identifies
executable obligations. `mix session_bounds.verify` and `mix session_bounds.mutations`
are part of `mix quality`; independent SDK execution is also required.

Upstream basis: ACP [session setup](https://agentclientprotocol.com/protocol/v1/session-setup),
[schema](https://agentclientprotocol.com/protocol/v1/schema),
[metadata extensions](https://agentclientprotocol.com/protocol/v1/extensibility), and the
[Streamable HTTP proposal](https://agentclientprotocol.com/rfds/streamable-http-websocket-transport),
fetched October 31, 2026, RFD revision 2026-10-30. The RFD is a proposal, not an accepted
standard. No live-peer interoperability is claimed.
