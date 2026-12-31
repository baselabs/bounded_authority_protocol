# Bind an effective client query

A client query can change between the text a caller wrote and the query your engine runs: aliases
resolve, defaults apply and inputs are coerced. This guide shows how to bind a holder's proof to
the final query, before your server adds its own policy. It is for teams that run a query engine,
such as GraphQL, behind a grant.

`BoundedAuthorityProtocol.QueryProjection` turns the final query into canonical bytes with the
format name `io.bounded-authority/query-projection`. The holder signs those bytes as a
[detached artifact](detached-artifact.md). For a complete example that you can run, see
[Project an effective query](../tutorials/notebooks/artifact-workflows.livemd#5-project-an-effective-query).

## Steps

1. Let your engine resolve aliases, fragments, directives, variables, input coercion and defaults.
2. Build a `QueryProjection.NormalizedQuery` from the result, before you add server policy. Keep an
   omitted value and an explicit null distinct.
3. Receive the artifact under your query size limit. Compute its digest with
   `DetachedArtifact.artifact_digest/2` and read it with `QueryProjection.decode/2`.
4. Check the grant and proof with `DetachedArtifact.check_envelope/2` and your own expected context.
5. Just before you run the query, project it again and build its artifact. Require that the bytes
   equal the artifact you received.
6. Apply server policy that only narrows the query, reserve the proof against replay, and run that
   same query. If a rewrite widens the query, go back to step 2.

Your host chooses the resource, field, operation and audience from its configuration. The caller
never chooses the projection format.

## The functions

| Call | Success | What it does not check |
|---|---|---|
| `project(query, limits)` | `{:ok, tagged_projection}` | Whether the artifact fits its size limit |
| `artifact(projection, limits)` | `{:ok, canonical_bytes}` | The grant or operation |
| `decode(bytes, limits)` | `{:ok, tagged_projection}` | The proof |

Each function returns `{:error, :invalid}` on failure. `decode/2` refuses any bytes that are not
canonical, even one extra space.

## Describe the query

`NormalizedQuery` requires all seven members: `resource`, `field`, `arguments`, `filter`,
`selections`, `sort` and `page`. Use an empty object or array for a part that the query does not
have. The [query projection format](../topics/implementers/query-reprojection.md) lists the filter
operators, sort order and page members.

- Take enumeration names from the schema and write them as `{:enumeration, name}`.
- Use a float only where the schema declares one. Integer `3` and float `3.0` are different.
- Response labels are not part of the query. Two aliases of one field are the same selection.

Refuse a query that the format cannot express, such as one with nested field arguments, relationship
queries, cursor pagination, computed expressions or unknown custom scalars. Never drop the part that
does not fit.

## Limit a query with a grant

Selectors follow object members, so a grant can limit the resource, the field, one root argument or
one page member. A selector sees `filter`, `selections`, `sort` and list arguments only as whole
values.

## Test with your own engine

Run your adapter against your real engine, with its real coercion, enumerations and defaults. A
hand-built `NormalizedQuery` proves the projection, not the adapter. The repository's
[`integration/query_projection_engine`](https://github.com/baselabs/bounded_authority_protocol/tree/main/integration/query_projection_engine)
project shows one with Absinthe.
