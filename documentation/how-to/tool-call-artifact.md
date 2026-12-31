# Prepare an MCP tool call sent over standard input and output

An MCP server on standard input and output has no HTTP request for a holder proof to bind to. This
guide shows how to bind a proof to the exact `tools/call` message instead. It is for teams that
write the MCP client or server.

The library turns the message into canonical bytes with the format name
`io.bounded-authority/mcp-tool-call`, for MCP revision `2026-07-28`. The holder signs those bytes as
a [detached artifact](detached-artifact.md). The
[tool-call specification](../../spec/bap-tool-call-artifact.md) defines every rule.

## Prepare a message

Take the expected operation and capabilities from your tool definition, not from the message:

```elixir
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext

raw_json_rpc_bytes =
  :json.encode(%{
    "jsonrpc" => "2.0",
    "id" => 1,
    "method" => "tools/call",
    "params" => %{
      "name" => "query",
      "arguments" => %{"count" => 3},
      "_meta" => %{
        "io.bounded-authority/capability-authorization" => %{
          "grant" => "unverified.grant.bytes", "proof" => "unverified.proof.bytes"
        },
        "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities" => %{},
        "com.example/trace" => "trace:one"
      }
    }
  })
  |> IO.iodata_to_binary()

context = %ToolCallContext{
  artifact_format: "io.bounded-authority/mcp-tool-call",
  operation: "query",
  required_capabilities: [],
  transit_metadata_keys: ["com.example/trace"]
}
{:ok, prepared} = ToolCall.prepare(raw_json_rpc_bytes, context, %{})
{prepared.operation, byte_size(prepared.artifact_digest)}
```

The value is `{"query", 32}`. Preparation reads the message and separates the credentials. It does
not check them, so the example uses text that is not a real grant or proof.

## Sign and send

1. Prepare the message, with any text in place of the credentials.
2. Sign a detached-artifact proof over the prepared digest, format, operation and arguments.
3. Put the grant and proof in `params._meta`, under `io.bounded-authority/capability-authorization`.

Adding the credentials does not change the prepared bytes, because preparation leaves out the
top-level `_meta`. It keeps everything else, including a `_meta` inside the arguments.

## Verify and run

1. Prepare the bytes that you received.
2. Build `DetachedArtifact.ExpectedArtifact` from your trusted configuration and the prepared digest
   and arguments.
3. Call `DetachedArtifact.check_envelope/2` with the raw grant and proof.
4. Check live policy and reserve the invocation against replay.
5. Run the tool with `prepared.dispatch_parameters` only.

Do not parse the message a second time and run that copy. Do not pass the left-out metadata to the
tool, because the proof does not cover it.

## Metadata

Preparation accepts the credential member, the protocol version, the client capabilities, the client
information, the progress token and the log level. To accept another key, such as a trace ID, add its
exact name to `transit_metadata_keys`, up to 16 keys. Any other key is refused. The
[metadata rules](../../spec/bap-tool-call-artifact.md#closed-metadata-and-raw-credentials) list the
names that you cannot add.

`required_capabilities` lists paths that must be present in the client's capabilities. The check looks
for the path only: a value of `null` or `false` still counts as present. It grants nothing.

## Limits

A message can be up to 65,536 bytes. A grant, a proof and the request state can each be up to 8,192
bytes, which is less than HTTP allows. The canonical form of a number can be longer than its short
exponent form, so a message near a limit can be refused.

## Numbers in arguments

JSON does not separate integers from floats, so the prepared message uses the number's value:
`3`, `3.0` and `3e0` all become integer `3`, and `3.5` becomes float `3.5`. A grant limit of float
`3.25` for "at least" accepts `3.5` but refuses `4`, because the types differ. When a tool needs a
fractional limit, send a whole number in smaller units, such as thousandths.

## Several input rounds

When the server asks for more input, keep its request state and check that the reply belongs to that
round. New input or new state changes the prepared bytes, so use a new invocation ID. Run the tool
only after the last round is verified.

## Other languages

Python provides `prepare_tool_call`, Go provides `PrepareToolCall`, and Rust provides
`tool_call_artifact::prepare`.
