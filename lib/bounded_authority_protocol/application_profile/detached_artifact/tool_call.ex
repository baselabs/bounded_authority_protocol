defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall do
  @moduledoc """
  Pure preparation of the fixed MCP tool-call artifact construction.

  Format `io.bounded-authority/mcp-tool-call` fixes MCP revision `2026-07-28`.
  The entire raw frame passes bounded I-JSON validation. Only top-level parameter
  metadata is excluded; dispatch and arguments are decoded from canonical bytes.
  Raw credentials still require combined verification and host authority checks.
  """
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.{
    PreparedToolCall,
    Schema,
    ToolCallContext
  }

  alias BoundedAuthorityProtocol.V1.{Bounds, CompactJws, Credentials, Jcs, Json}
  alias BoundedAuthorityProtocol.V2.RequestDigest

  @format "io.bounded-authority/mcp-tool-call"
  @revision "2026-07-28"
  @carrier "io.bounded-authority/capability-authorization"
  @protocol "io.modelcontextprotocol/protocolVersion"
  @capabilities "io.modelcontextprotocol/clientCapabilities"
  @fixed [
    @carrier,
    @protocol,
    @capabilities,
    "io.modelcontextprotocol/clientInfo",
    "progressToken",
    "io.modelcontextprotocol/logLevel"
  ]
  @overrides [
    "name",
    "arguments",
    "projection",
    "format",
    "artifact_format",
    "authority",
    "skip-check"
  ]
  @context_keys [
    :__struct__,
    :artifact_format,
    :operation,
    :required_capabilities,
    :transit_metadata_keys
  ]
  @frame_keys ["jsonrpc", "id", "method", "params"]
  @parameter_keys ["_meta", "name", "arguments", "inputResponses", "requestState"]

  @doc """
  Prepares canonical bytes without verifying credentials or granting operational authority.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ToolCall.prepare(nil, nil, %{})
      {:error, :invalid}
  """
  @spec prepare(binary(), ToolCallContext.t(), Bounds.t() | map()) ::
          {:ok, PreparedToolCall.t()} | {:error, :invalid}
  def prepare(raw, %ToolCallContext{} = context, limits) when is_binary(raw) do
    fixed(fn ->
      with {:ok, bounds} <- Bounds.coerce(limits),
           true <- context_valid?(context, bounds),
           {:ok, frame} <- Json.decode(raw, bounds),
           true <- i_json?(frame),
           {:ok, params} <- parameters(frame),
           true <- Schema.valid?(params, :CallToolRequestParams),
           {:ok, credentials} <- carriage(params, context, bounds),
           {:ok, artifact} <- Jcs.encode(without_metadata(params), bounds),
           {:ok, dispatch} <- Json.decode(artifact, bounds),
           arguments = arguments(dispatch),
           {:ok, _typed_request_bytes} <-
             RequestDigest.canonical_bytes(context.operation, arguments, bounds),
           {:ok, digest} <- Artifact.artifact_digest(artifact, bounds) do
        {:ok,
         %PreparedToolCall{
           artifact: artifact,
           artifact_digest: digest,
           artifact_format: context.artifact_format,
           operation: context.operation,
           cast_arguments: arguments,
           credentials: credentials,
           dispatch_parameters: dispatch
         }}
      else
        _failure -> {:error, :invalid}
      end
    end)
  end

  def prepare(_raw, _context, _limits), do: {:error, :invalid}

  defp fixed(fun) do
    fun.()
  rescue
    _error -> {:error, :invalid}
  end

  defp context_valid?(context, %Bounds{operation_bytes: operation_limit} = bounds) do
    Enum.sort(Map.keys(context)) == Enum.sort(@context_keys) and
      context.artifact_format == @format and
      byte_size(@format) <= operation_limit and
      paths?(context.required_capabilities, bounds) and
      transit_keys?(context.transit_metadata_keys, bounds)
  end

  defp bounded_list?([], _remaining), do: true

  defp bounded_list?([_head | tail], remaining) when remaining > 0,
    do: bounded_list?(tail, remaining - 1)

  defp bounded_list?(_value, _remaining), do: false

  defp paths?(paths, bounds) when is_list(paths) do
    bounded_list?(paths, bounds.array_items) and
      Enum.all?(paths, fn path ->
        bounded_list?(path, bounds.path_segments) and path != [] and
          Enum.all?(path, &context_key?(&1, bounds))
      end)
  end

  defp paths?(_paths, _bounds), do: false

  defp context_key?(value, bounds) when is_binary(value),
    do: String.valid?(value) and byte_size(value) <= bounds.key_bytes and string_i_json?(value)

  defp context_key?(_value, _bounds), do: false

  defp transit_keys?(keys, bounds) when is_list(keys) do
    bounded_list?(keys, min(16, bounds.array_items)) and
      Enum.all?(keys, fn key ->
        context_key?(key, bounds) and Schema.transit_key?(key) and key not in @fixed and
          key not in @overrides
      end)
  end

  defp transit_keys?(_keys, _bounds), do: false

  defp parameters({:object, members}) do
    map = Map.new(members)

    with true <- Enum.sort(Map.keys(map)) == Enum.sort(@frame_keys),
         {:string, "2.0"} <- Map.get(map, "jsonrpc"),
         {:string, "tools/call"} <- Map.get(map, "method"),
         true <- rpc_id?(Map.get(map, "id")),
         {:object, params} <- Map.get(map, "params"),
         true <- Enum.all?(params, fn {key, _} -> key in @parameter_keys end) do
      {:ok, {:object, params}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp parameters(_frame), do: {:error, :invalid}
  defp rpc_id?({kind, _}) when kind in [:integer, :string], do: true
  defp rpc_id?(_id), do: false

  defp carriage({:object, members}, context, bounds) do
    params = Map.new(members)

    with {:string, operation} <- Map.get(params, "name"),
         true <- operation == context.operation,
         {:object, metadata} <- Map.get(params, "_meta"),
         meta = Map.new(metadata),
         true <-
           Enum.all?(metadata, fn {key, _} ->
             key in @fixed or key in context.transit_metadata_keys
           end),
         {:string, @revision} <- Map.get(meta, @protocol),
         capabilities <- Map.get(meta, @capabilities),
         true <- Enum.all?(context.required_capabilities, &capability_present?(capabilities, &1)),
         {:object, carrier_members} <- Map.get(meta, @carrier),
         carrier = Map.new(carrier_members),
         true <- Enum.sort(Map.keys(carrier)) == ["grant", "proof"],
         {:string, grant} <- Map.get(carrier, "grant"),
         {:string, proof} <- Map.get(carrier, "proof"),
         true <- compact?(grant, bounds) and compact?(proof, bounds) do
      {:ok, %Credentials{grant: grant, proof: proof}}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp compact?(value, bounds),
    do:
      byte_size(value) in 1..min(bounds.string_bytes, bounds.compact_bytes) and
        match?({:ok, _}, CompactJws.scan(value, bounds))

  defp capability_present?(_value, []), do: true

  defp capability_present?({:object, members}, [key | rest]) do
    case List.keyfind(members, key, 0) do
      {^key, value} -> capability_present?(value, rest)
      _ -> false
    end
  end

  defp capability_present?(_value, _path), do: false

  defp without_metadata({:object, members}), do: {:object, List.keydelete(members, "_meta", 0)}

  defp arguments({:object, members}) do
    case List.keyfind(members, "arguments", 0) do
      {"arguments", value} -> value
      _ -> {:object, []}
    end
  end

  defp i_json?({:string, value}), do: string_i_json?(value)
  defp i_json?({:array, values}), do: Enum.all?(values, &i_json?/1)

  defp i_json?({:object, members}),
    do: Enum.all?(members, fn {key, value} -> string_i_json?(key) and i_json?(value) end)

  defp i_json?(_scalar), do: true

  defp string_i_json?(value) do
    value
    |> String.to_charlist()
    |> Enum.all?(fn cp ->
      cp not in 0xFDD0..0xFDEF and rem(cp, 65_536) not in [0xFFFE, 0xFFFF]
    end)
  end
end
