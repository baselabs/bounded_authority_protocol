# Real OS stdout-pipe composition; no MCP server, authority, replay, or round-history claim.
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{ExpectedArtifact, Proof}
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.ToolCallContext
alias BoundedAuthorityProtocol.V1.{Jwk, TrustedIssuer}
alias BoundedAuthorityProtocol.V2
alias BoundedAuthorityProtocol.V2.{Grant, Operation}

format = "io.bounded-authority/mcp-tool-call"
carrier = "io.bounded-authority/capability-authorization"

context = %ToolCallContext{
  artifact_format: format,
  operation: "query",
  required_capabilities: [],
  transit_metadata_keys: ["com.example/trace"]
}

params = %{
  "name" => "query",
  "arguments" => %{"x" => 3.0, "_meta" => %{"signed" => true}},
  "_meta" => %{
    carrier => %{"grant" => "g.g.g", "proof" => "p.p.p"},
    "io.modelcontextprotocol/protocolVersion" => "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities" => %{},
    "progressToken" => 123,
    "com.example/trace" => %{"trace" => "local transport"}
  }
}

encode = fn value ->
  :json.encode(%{"jsonrpc" => "2.0", "id" => 1, "method" => "tools/call", "params" => value})
  |> IO.iodata_to_binary()
end

{:ok, initial} = ToolCall.prepare(encode.(params), context, %{})
{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})

grant = %Grant{
  key_id: "local-tool-issuer",
  issuer: "urn:example:tool-issuer",
  grant_id: "urn:example:tool-grant",
  audiences: ["urn:example:tool-host"],
  issued_at: 900,
  not_before: 900,
  expires_at: 1100,
  holder_thumbprint: thumbprint,
  operations: [%Operation{name: "query", selectors: [:all]}]
}

{:ok, grant_input} = V2.grant_signing_input(grant, %{})

{:ok, grant_compact} =
  V2.assemble_compact(
    grant_input,
    :crypto.sign(:eddsa, :none, grant_input.message, [issuer_private, :ed25519]),
    %{}
  )

proof = %Proof{
  holder_public_key: holder_public,
  proof_id: "urn:example:tool-proof",
  issued_at: 1000,
  nonce: nil,
  invocation_id: "123e4567-e89b-42d3-a456-426614174000",
  operation: "query",
  grant_compact: grant_compact,
  cast_arguments: initial.cast_arguments,
  artifact_digest: initial.artifact_digest,
  artifact_format: format
}

{:ok, proof_input} = Artifact.proof_signing_input(proof, %{})

{:ok, proof_compact} =
  Artifact.assemble_compact(
    proof_input,
    :crypto.sign(:eddsa, :none, proof_input.message, [holder_private, :ed25519]),
    %{}
  )

params = put_in(params, ["_meta", carrier], %{"grant" => grant_compact, "proof" => proof_compact})
raw = encode.(params)

verify = fn received ->
  with {:ok, prepared} <- ToolCall.prepare(received, context, %{}) do
    expected = %ExpectedArtifact{
      trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
      issuer: grant.issuer,
      audience: hd(grant.audiences),
      invocation_id: proof.invocation_id,
      operation: context.operation,
      cast_arguments: prepared.cast_arguments,
      artifact_digest: prepared.artifact_digest,
      artifact_format: context.artifact_format,
      evaluation_time: 1000,
      clock_skew: 0,
      proof_max_age: 300,
      nonce: :not_required,
      bounds: %{}
    }

    case Artifact.check_envelope(prepared.credentials, expected) do
      {:ok, facts} -> {:ok, prepared, facts}
      error -> error
    end
  end
end

dispatch_handler = fn
  {:object, dispatch} ->
    with false <- List.keymember?(dispatch, "_meta", 0),
         {"name", {:string, name}} <- List.keyfind(dispatch, "name", 0),
         {"arguments", {:object, arguments}} <- List.keyfind(dispatch, "arguments", 0),
         {"x", {:integer, x}} <- List.keyfind(arguments, "x", 0),
         {"_meta", {:object, [{"signed", {:boolean, true}}]}} <-
           List.keyfind(arguments, "_meta", 0) do
      {:ok, %{operation: name, result: x * 2}}
    else
      _ -> {:error, :invalid_dispatch}
    end

  _ ->
    {:error, :invalid_dispatch}
end

directory =
  Path.join(
    System.tmp_dir!(),
    "bap-tool-call-pipe-" <> Integer.to_string(System.unique_integer([:positive]))
  )

File.mkdir!(directory)

try do
  path = Path.join(directory, "received-frame")
  File.write!(path, raw, [:exclusive])
  {received, 0} = System.cmd("cat", [path])
  true = received == raw
  {:ok, prepared, %{authorization: :not_evaluated}} = verify.(received)
  true = prepared.artifact == initial.artifact
  true = prepared.artifact_digest == initial.artifact_digest
  {:object, dispatch} = prepared.dispatch_parameters
  false = List.keymember?(dispatch, "_meta", 0)
  {:object, arguments} = prepared.cast_arguments
  {"x", {:integer, 3}} = List.keyfind(arguments, "x", 0)
  {"_meta", {:object, [{"signed", {:boolean, true}}]}} = List.keyfind(arguments, "_meta", 0)

  {:ok, raw_parameters} =
    BoundedAuthorityProtocol.V1.Json.decode(IO.iodata_to_binary(:json.encode(params)), %{})

  {:ok, handler_output} = dispatch_handler.(prepared.dispatch_parameters)
  send(self(), {:verified_tool_handler_result, handler_output})
  {:error, :invalid_dispatch} = dispatch_handler.(raw_parameters)

  {:error, :invalid_dispatch} =
    dispatch_handler.({:object, [{"_meta", {:object, []}} | dispatch]})

  handler_result =
    receive do
      {:verified_tool_handler_result, result} -> result
    after
      0 -> raise "verified dispatch handler was never invoked"
    end

  %{operation: "query", result: 6} = handler_result

  transit =
    params
    |> put_in(["_meta", "progressToken"], 456)
    |> put_in(["_meta", "com.example/trace"], %{"trace" => "other telemetry"})

  {:ok, same, %{authorization: :not_evaluated}} = verify.(encode.(transit))
  true = same.artifact == prepared.artifact
  true = same.artifact_digest == prepared.artifact_digest
  changed = put_in(params, ["arguments", "x"], 3.5)
  {:error, :invalid} = verify.(encode.(changed))

  round =
    Map.merge(params, %{
      "requestState" => "server-supplied state",
      "inputResponses" => %{"round" => %{"action" => "accept"}}
    })

  {:error, :invalid} = verify.(encode.(round))

  IO.puts(
    "tool-call real transport: stdio pipe=verified handler result=6 canonical integer=3 nested metadata=covered transit=unchanged effect/round changes=refused; private keys remained in memory"
  )
after
  File.rm_rf!(directory)
end
