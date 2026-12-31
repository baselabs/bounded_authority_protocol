defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.Framing do
  @moduledoc false

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{
    ArtifactFacts,
    IngestionRecord,
    RecoveryMembers,
    RetainedPointer
  }

  @artifact_prefix <<"BAP-ARTIFACT-PROOF", 0, "ARTIFACT", 0>>
  @recovery_prefix <<"BAP-ARTIFACT-PROOF", 0, "RECOVERY", 0>>
  @ingestion_prefix <<"BAP-ARTIFACT-PROOF", 0, "INGESTION", 0>>
  @maximum_length 18_446_744_073_709_551_615

  @doc false
  def artifact_prefix, do: @artifact_prefix

  @doc false
  def recovery(%RecoveryMembers{} = members, canonical) when is_binary(canonical) do
    parts = [
      members.authority_scope,
      members.caller_identity,
      members.invocation_id,
      members.grant_hash,
      members.artifact_digest,
      members.artifact_format,
      canonical
    ]

    with {:ok, frames} <- frame_parts(parts, byte_size(@recovery_prefix)) do
      {:ok, :crypto.hash(:sha256, [@recovery_prefix | frames])}
    end
  end

  def recovery(_members, _canonical), do: {:error, :invalid}

  @doc false
  def ingestion(%ArtifactFacts{} = facts, %IngestionRecord{} = record) do
    with {:ok, integers} <- ingestion_integers(facts, record),
         {:ok, facts_frames} <- frame_parts(ingestion_fact_parts(facts, integers), 0),
         {:ok, record_frames} <- frame_parts([record.record_id, integers.evaluation_time], 0),
         facts_outer = wrap_ingestion_frames(facts_frames),
         record_outer = wrap_ingestion_frames(record_frames),
         {:ok, retention} <- ingestion_retention(record.retention) do
      {:ok, :crypto.hash(:sha256, [@ingestion_prefix, facts_outer, record_outer, retention])}
    end
  end

  def ingestion(_facts, _record), do: {:error, :invalid}

  # Purpose-specific closed order; no arbitrary facts/map serializer is exposed.
  defp ingestion_fact_parts(facts, integers) do
    [
      integers.version,
      facts.issuer,
      facts.grant_id,
      facts.matched_audience,
      facts.issuer_key_fingerprint,
      facts.holder_thumbprint,
      integers.issued_at,
      integers.not_before,
      integers.expires_at,
      facts.proof_id,
      facts.invocation_id,
      facts.operation,
      integers.proof_issued_at,
      facts.grant_hash,
      facts.request_hash,
      facts.artifact_digest,
      facts.artifact_format
    ]
  end

  defp ingestion_integers(facts, record) do
    values = [
      version: facts.version,
      issued_at: facts.issued_at,
      not_before: facts.not_before,
      expires_at: facts.expires_at,
      proof_issued_at: facts.proof_issued_at,
      evaluation_time: record.evaluation_time
    ]

    if Enum.all?(values, fn {_name, value} ->
         is_integer(value) and value >= -9_223_372_036_854_775_808 and
           value <= 9_223_372_036_854_775_807
       end) do
      {:ok, Map.new(values, fn {name, value} -> {name, <<value::signed-big-64>>} end)}
    else
      {:error, :invalid}
    end
  end

  defp wrap_ingestion_frames(frames) do
    length = :erlang.iolist_size(frames)

    # frame_parts(parts, 0) already checked this exact framed byte sum against
    # @maximum_length before constructing these frames. No second bound is needed.
    [<<length::unsigned-big-64>>, frames]
  end

  defp ingestion_retention({:bytes_digest, digest}) do
    with {:ok, frames} <- frame_parts([digest], 0), do: {:ok, [<<0>>, frames]}
  end

  defp ingestion_retention({:immutable_pointer, %RetainedPointer{} = pointer}) do
    with {:ok, frames} <- frame_parts([pointer.location, pointer.generation], 0),
         do: {:ok, [<<1>>, frames]}
  end

  defp ingestion_retention(_retention), do: {:error, :invalid}

  defp frame_parts(parts, prefix_size) do
    with true <- Enum.all?(parts, &bounded_binary?/1),
         true <- framed_size(parts, prefix_size) <= @maximum_length do
      {:ok, Enum.map(parts, fn part -> [<<byte_size(part)::unsigned-big-64>>, part] end)}
    else
      _invalid -> {:error, :invalid}
    end
  end

  defp bounded_binary?(value),
    do: is_binary(value) and byte_size(value) <= @maximum_length

  defp framed_size(parts, initial),
    do: Enum.reduce(parts, initial, fn part, total -> total + 8 + byte_size(part) end)
end
