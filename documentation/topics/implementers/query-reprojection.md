# Query re-projection

This page defines how a client query becomes typed arguments and canonical bytes. Read it if you
implement query projection or write an adapter for a query engine. To use the Elixir functions,
start with the [query projection guide](../../how-to/query-projection.md).

`BoundedAuthorityProtocol.QueryProjection` projects an already coerced, schema-defaulted client
query into the existing typed argument algebra. It does not coerce inputs, execute a query, select
an operation, or grant authority.

- `project(normalized_query, limits)` returns the complete tagged query or `{:error, :invalid}`.
- `artifact(tagged_query, limits)` returns canonical typed bytes or `{:error, :invalid}`.
- `decode(artifact_bytes, limits)` returns the complete tagged query or `{:error, :invalid}`.

`NormalizedQuery` has exactly `resource`, `field`, `arguments`, `filter`, `selections`, `sort`,
and `page`. Source descriptors are typed data from the accepted engine/schema contract. A generic
helper never guesses a schema type from a numeric value. The Elixir source DTO uses existing
tagged JSON values plus `{:enumeration, name}`. Lists use `{:array, values}`; the other SDKs
document their native representations. Those DTOs are distinct from the immutable artifact bytes.

## Scalar and container table

| Coerced source | Tagged target | Rule |
|---|---|---|
| Null | `:null` | Preserve explicit null; do not create a member for omission |
| Boolean | `{:boolean, value}` | Boolean only; never 0/1 or truthiness |
| Integer scalar | `{:integer, value}` | Integral runtime value within the symmetric BAP bound |
| Float scalar | `{:float, value}` | Finite binary64 even if integral, such as `3.0`; never retag as integer |
| Enumeration | `{:string, enum_name}` | Exact schema enum name; reject ordinal/internal atom/name guessing |
| String/ID already coerced to string | `{:string, utf8}` | Exact string; no generic `to_string`, trimming, or Unicode normalization |
| List | `{:array, projected_items}` | Keep order; scalar-to-list coercion must already have happened |
| Input object | `{:object, projected_members}` | Unique field names; include engine-applied defaults; keep omission distinct from null |

Reject nonfinite/over-magnitude numbers, malformed Unicode, duplicate names, unknown descriptor
kinds, missing enum name, unresolved schema defaults, and source/descriptor mismatches. A declared
float whose host runtime stores an exact integer can be materialized as binary64 only as the
documented engine Float coercion, not by guessing from the numeric value. The integer-safe BAP
domain bounds this conversion. Custom scalars must already map to one of the explicitly agreed
descriptors with an immutable format contract; opaque custom objects are invalid here.

Do not serialize to untagged JSON and decode again before the request digest: that can erase
integral-float identity. This differs deliberately from the MCP binding's schema-neutral
canonical-JSON construction; a host selects the correct immutable format from configuration.

## Normalized query table

The output is one tagged object with exactly the seven fields of `NormalizedQuery`, projected
according to this table. Empty collections are explicit. Optional page members remain absent
when absent after the engine's own defaults; absence is not an unbounded query silently substituted
for an engine-provided default.

| Member | Canonical construction |
|---|---|
| `resource` | Exact nonempty opaque resource identity as a tagged string |
| `field` | Exact nonempty resolved root schema field identity as a tagged string |
| `arguments` | Tagged object of coerced root arguments; unique names; JCS orders object names |
| `filter` | Closed tree described below; bound literals use the scalar/container table |
| `selections` | Unique resolved field paths, sorted by unsigned bytewise comparison of the UTF-8 JCS bytes of each path's typed representation |
| `sort` | Ordered array of `[path, direction]` pairs; direction is exactly `asc` or `desc`; preserve precedence |
| `page` | Tagged object whose admitted members are `limit` and `offset`, each nonnegative integer within bounds |

A field path is a nonempty bounded sequence of nonempty string segments. Sorting selections
does not sort sort-pairs. Duplicate selected paths normalize to one path; repeated sort paths
are refused so precedence cannot be ambiguous. Page floats, Booleans, negative values, strings,
unknown page keys, and lossy conversions are invalid. Zero limit and zero offset are valid
representations if the engine supports them; the host still enforces its query policy.

The filter algebra is exactly: `true`, `false`, `and(children)`, `or(children)`, `not(child)`,
`eq(path,value)`, `ne(path,value)`, `lt(path,value)`, `lte(path,value)`, `gt(path,value)`,
`gte(path,value)`, `in(path,values)`, and `is_null(path)`.
Represent each node as a tagged array beginning with its exact operator string, followed by its
path/value/children in the stated order. `and`/`or` take nonempty arrays; `not` takes exactly one
node; `in` takes a nonempty bounded list. Other operators have the exact arity above.
`true`/`false` are the explicit empty-filter representations, not empty operator arrays.
`eq` and `ne` with a null operand are invalid, and `in` refuses any null member, including
mixed null/non-null sets. A null test is written `is_null(path)` or `not(is_null(path))`, so the
explicit null predicate has one encoding. Duplicate policy per collection:
`selections` and `in` members remove exact typed duplicates; `and`/`or` keep duplicate children;
repeated sort paths are refused. Vectors cover each policy.

Canonicalize `and`/`or` children by unsigned bytewise comparison of the UTF-8 JCS bytes of each
child's typed representation. This is the one ordering rule for selections, `and`/`or` children and
`in` members, and it is not JCS member order, which compares UTF-16 code units. The typed form keeps
integer 3 and float 3.0 distinct. Vectors with paths and values containing U+E000 and U+1F600 prove
the order. Keep tree grouping
and duplicate children; perform no distribution, constant folding, or engine-dependent algebraic
rewrite. Canonicalize `in`'s set members by their canonical typed-value bytes, removing exact
tagged duplicates. Comparison operand types follow the already normalized engine contract;
the helper does not execute predicates or assume a database's null/collation semantics.
These filter operator names are projection data, not additions to BAP's selector-kind registry.

Query aliases/fragments/directives must be resolved by the engine before this table. Alias-only
renaming does not change the resource/field access projection; this table does not bind response
presentation labels. Nested field arguments, relationship queries, computed expressions, custom
sorting/null-order options, and cursor-based pagination must not be dropped: the host must provide
a separately named complete normalized construction, or refuse a query this table cannot
represent. This table makes no equivalence claim for arbitrary framework queries.

## Artifact and argument correspondence

For an artifact carrying a projected query, use format `io.bounded-authority/query-projection`.
Its artifact bytes are `artifact/2`'s output: JCS of the existing recursive typed representation
(the request digest's tag form: `["null"]`, `["boolean", b]`, `["integer", n]`, `["float", x]`,
`["string", s]`, `["array", [...]]`, `["object", {...}]`) of the complete output above, including
resource and root field. The `ba_req` remains the existing request construction over the
host-configured operation and these typed arguments.

`decode/2` is the inverse. It decodes the bytes with the existing bounded JSON decoder, refuses
bytes that are not exactly the JCS rendering of what they decode to, and inverts the tags under
closed rules: `float` accepts an integer or a float lexeme within the symmetric bound and returns a
float (JCS renders `{:float, 3.0}` as `3`); `integer` accepts only an integer lexeme;
`null`, `boolean`, `string`, `array` and `object` accept only their exact payload kind and arity;
an unknown tag, an extra array element or a trailing member is invalid. The decoded value must
satisfy the normalized-query output grammar above (closed members, sorted selections, canonical
filter order, typed page members); otherwise it is invalid. `{:float, -0.0}` renders as `0` and
decodes as `{:float, 0.0}`; both give the same request digest, and a vector records it. Vectors
include `["float",3]` accepted as float 3.0 and `["integer",3.0]` refused.

Host sequence: compute the artifact digest over the received bytes; `decode/2` them for
`cast_arguments`; run the detached profile's combined verification; re-project the engine's
about-to-execute query at the boundary defined below with `project/2` and `artifact/2`; require byte
equality with the received artifact; then execute. Any inequality is a refusal.

The package defines the format name and lists it in the [registries](registries.md). A published
format name never changes meaning. A changed construction takes a new descriptive name.

This concrete artifact construction does not reinterpret the MCP binding's
`io.bounded-authority/mcp-tool-call` format. A deployment using MCP to carry a query selects an
explicit construction covering all relevant parameters and the query projection. It
cannot substitute this digest for the MCP binding's params digest under the same format identity.

A real engine must produce the normalized query from the actual operation about to execute. The
projection boundary is the coerced, schema-defaulted client query: aliases, fragments, variables,
input coercion and schema-declared defaults are resolved; server policy is not applied. Scope
filters, server default page sizes and other restrictions the server adds from its own policy are
outside the projection, because the signer cannot reproduce them. The server enforces them
independently after the equality check, and they may only narrow the query. A rewrite that widens
the query requires re-projection and re-verification; silently executing a broader query is invalid.
The library cannot inspect an engine to establish that correspondence.

## Selector reachability

Selector paths traverse objects only. Over a projected query a
grant can bound `resource`, `field`, each root argument and each nested input-object member inside
`arguments`, and `page.limit` and `page.offset`. `filter`, `selections` and `sort` are arrays, so a
grant constrains them only as whole values (`equals` or `one_of` over the complete value), and list
members inside `arguments` are likewise reachable only as whole lists. Bounding an individual
predicate needs a different construction. The table reference lists the reachable paths with one
vector per path.

## Bounds, refusals, and cost

Validate shape and counts before recursion, allocation proportional to an input container, or
canonical sorting. Apply existing depth, nodes, object/array, key/string/path, and symmetric
numeric ceilings to source descriptors and the output. Then apply the request digest's
transformed-tree/JCS bounds; a raw under-bound tree can exceed the limit after type tagging.
Use one resolved bounds value, and do not treat a successful raw-JCS check as the typed check.
The artifact and the request digest's projection each tag the decoded query once, and a raw
container level costs more than one typed level. The table reference states the maximum `and`/`or`
nesting under maximum bounds, found by running the real `decode/2` and request-digest bounds on
generated trees, with exact-bound and plus-one vectors. The artifact is also capped by `json_bytes`
(65,536) because `decode/2` uses the bounded decoder.

Every unlisted member/kind/operator, duplicate argument/object name, malformed path, bad
operator arity, unsupported query feature, type mismatch, and over-bound structure returns the
fixed `{:error, :invalid}`. No partial projected query is returned.

Work is linear traversal plus `O(k log k)` sorting for bounded unordered collections, with
cached canonical child bytes to avoid re-encoding a subtree on every comparison. Memory is
bounded by the source/output trees and canonical bytes. No database, clock, environment, runtime
schema discovery, executable expression, or new production dependency is introduced.

## Capacity and laws

Projection returns structured typed arguments. Its success does not promise that `artifact/2` can
encode those arguments under independently tightened artifact/decoder limits. For example, native
Float 3.0 can satisfy the typed request bounds with `integer_magnitude: 1`, while artifact
readback refuses the canonical integer lexeme 3. An `artifact_bytes` limit alone does not
invalidate pure projection. Artifact construction and decoding retain their own byte/readback
checks.

The helper checks only the necessary request capacity for a one-byte legal operation. The actual
host operation still needs its own major-2 request construction. Successful projection does not
certify that configured operation. Values and path segments use `string_bytes`; object member
names use `key_bytes`; path length uses `path_segments`.

The equality for artifact/inverse laws is canonical typed bytes: negative floating zero normalizes
to positive zero. Permuting selections, Boolean children, or `in` members preserves those bytes;
swapping distinct sort pairs changes them.

Measured capacity of the single-child Boolean junction trees in the native capacity tests: six
nested `and` or `or` nodes succeed through projection, artifact decoding, and major-2 request
construction at maximum bounds; the seventh refuses. Other fields and tighter limits can reduce
capacity. The independent corpus includes the exact-bound and plus-one controls. The shared
depth-32 bound counts the actual tagged JSON tree, as required by the format and the existing
request construction. A query-only discount for tag wrappers would admit a projection whose
same-bounds artifact decoder or request digest still refuses it; this format therefore preserves
those shared bounds rather than introducing a second depth policy.

## Reachable selector paths

| Value | Selector path |
|---|---|
| Resource | `["resource"]` |
| Resolved root field | `["field"]` |
| Root argument | `["arguments", "value"]` |
| Nested input-object member | `["arguments", "details", "enabled"]` |
| Page size and offset | `["page", "limit"]`, `["page", "offset"]` |
| Complete list argument | `["arguments", "ids"]` |
| Complete filter, selections, sort | `["filter"]`, `["selections"]`, `["sort"]` |

The native selector vectors include each path above and refuse attempts to traverse a list by `"0"`.

The independently generated corpus contains 152 cases: 69 valid, 80 invalid, and three
public-bounds constructor refusals, with 31 relations. Eight inputs are actual Absinthe 1.12.0
observations; their artifact bytes and major-2 digests match the independent model. Native API,
compiler, and constructor obligations are counted separately.

Source bounds count logical query nodes, independent of each SDK's descriptor spelling. In
particular, descriptor wrapper arrays and kind labels consume no additional semantic nodes. Before
deduplication, the exact-bound duplicate-membership vector contains 42 source nodes and passes at
`total_nodes: 42`; one more member produces 43 source nodes and refuses, while the accepted
exact-bound vector's normalized request contains only 41 nodes. Source limits apply before copies
and sorting.