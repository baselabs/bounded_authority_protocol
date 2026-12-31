defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Digest do
  @moduledoc false
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactDigestState
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing
  alias BoundedAuthorityProtocol.V1.Bounds
  @fields Map.keys(ArtifactDigestState.__struct__())

  def digest(bytes, limits) when is_binary(bytes) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- byte_size(bytes) > 0 and byte_size(bytes) <= bounds.artifact_bytes,
         {:ok, state} <- init(bounds),
         {:ok, updated} <- update(state, bytes) do
      final(updated)
    else
      _ -> {:error, :invalid}
    end
  end

  def digest(_, _), do: {:error, :invalid}

  def init(limits) do
    case Bounds.coerce(limits) do
      {:ok, bounds} ->
        context = :crypto.hash_init(:sha256) |> :crypto.hash_update(Framing.artifact_prefix())
        {:ok, %ArtifactDigestState{limit: bounds.artifact_bytes, count: 0, context: context}}

      _ ->
        {:error, :invalid}
    end
  end

  def update(%ArtifactDigestState{} = state, bytes) when is_binary(bytes) do
    if valid_state?(state) and byte_size(bytes) <= state.limit - state.count do
      if bytes == <<>> do
        {:ok, state}
      else
        {:ok,
         %{
           state
           | count: state.count + byte_size(bytes),
             context: :crypto.hash_update(state.context, bytes)
         }}
      end
    else
      {:error, :invalid}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> {:error, :invalid}
  end

  def update(_, _), do: {:error, :invalid}

  def final(%ArtifactDigestState{} = state) do
    if valid_state?(state) and state.count > 0 do
      {:ok, :crypto.hash_final(state.context)}
    else
      {:error, :invalid}
    end
  rescue
    _ in [ArgumentError, ErlangError] -> {:error, :invalid}
  end

  def final(_), do: {:error, :invalid}

  defp valid_state?(state) do
    Enum.sort(Map.keys(state)) == Enum.sort(@fields) and is_integer(state.limit) and
      state.limit > 0 and state.limit <= 1_073_741_824 and is_integer(state.count) and
      state.count >= 0 and state.count <= state.limit and is_reference(state.context)
  end
end
