defmodule BoundedAuthorityProtocol.V1.ConsumptionChain do
  @moduledoc false

  alias BoundedAuthorityProtocol.V1.Base64Url
  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.ChainFacts
  alias BoundedAuthorityProtocol.V1.ChainInput
  alias BoundedAuthorityProtocol.V1.ConsumptionEntry
  alias BoundedAuthorityProtocol.V1.ContextValidation
  alias BoundedAuthorityProtocol.V1.EncodedConsumptionEntry
  alias BoundedAuthorityProtocol.V1.ExpectedChain
  alias BoundedAuthorityProtocol.V1.FixedBytes
  alias BoundedAuthorityProtocol.V1.Jcs
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V1.StringOrUri

  @domain "BAP1-CHAIN\0"
  @zero_hash <<0::256>>
  @row_keys ~w(chain_id commitment previous sequence v)

  @spec encode(ConsumptionEntry.t(), Bounds.t() | map()) ::
          {:ok, EncodedConsumptionEntry.t()} | {:error, :invalid}
  def encode(entry, limits), do: encode(entry, limits, :standard)

  @doc false
  def encode(%ConsumptionEntry{} = entry, limits, mode) when mode in [:standard, :offline] do
    with {:ok, bounds} <- Bounds.coerce(limits),
         :ok <- validate_entry(entry, bounds),
         {:ok, bytes} <- Jcs.encode(row_json(entry, mode), bounds),
         true <- byte_size(bytes) <= bounds.chain_row_bytes do
      {:ok,
       %EncodedConsumptionEntry{
         bytes: bytes,
         hash: :crypto.hash(:sha256, @domain <> bytes)
       }}
    else
      _failure -> {:error, :invalid}
    end
  end

  def encode(_entry, _limits, _mode), do: {:error, :invalid}

  @spec check(ChainInput.t(), ExpectedChain.t()) ::
          {:ok, ChainFacts.t()} | {:error, :invalid}
  def check(input, expected) do
    with {:ok, facts, _count} <- check(input, expected, :standard), do: {:ok, facts}
  end

  @doc false
  def check(%ChainInput{rows: rows}, %ExpectedChain{} = expected, mode)
      when mode in [:standard, :offline] do
    with {:ok, bounds} <- Bounds.coerce(expected.bounds),
         :ok <- validate_expected(expected, bounds),
         expected_count = expected.row_count,
         {:ok, ^expected_count} <- validate_rows(rows, bounds, 0),
         {:ok, final_hash, offline_count} <-
           check_rows(
             rows,
             bounds,
             expected,
             expected.first_sequence,
             expected.previous_hash,
             mode,
             0
           ),
         true <- FixedBytes.equal?(final_hash, expected.last_hash) do
      {:ok,
       %ChainFacts{
         version: 1,
         chain_id: expected.chain_id,
         first_sequence: expected.first_sequence,
         last_sequence: expected.last_sequence,
         row_count: expected.row_count,
         previous_hash: expected.previous_hash,
         last_hash: expected.last_hash,
         verification: :boundary_consistent,
         trust: :not_evaluated
       }, offline_count}
    else
      _failure -> {:error, :invalid}
    end
  end

  def check(_input, _expected, _mode), do: {:error, :invalid}

  @doc false
  @spec parse_row(binary(), Bounds.t()) ::
          {:ok, ConsumptionEntry.t(), EncodedConsumptionEntry.t()} | {:error, :invalid}
  def parse_row(bytes, bounds) do
    with {:ok, entry, encoded, _marked} <- parse_row(bytes, bounds, :standard),
         do: {:ok, entry, encoded}
  end

  @doc false
  def parse_row(bytes, %Bounds{} = bounds, mode)
      when is_binary(bytes) and byte_size(bytes) > 0 and
             byte_size(bytes) <= bounds.chain_row_bytes do
    with {:ok, {:object, members}} <- Json.decode(bytes, bounds),
         {:ok, row, marked} <- closed_row(members, mode),
         {:integer, 1} <- row["v"],
         {:string, chain_id} <- row["chain_id"],
         {:integer, sequence} <- row["sequence"],
         {:string, previous_encoded} <- row["previous"],
         {:ok, previous_hash} <- Base64Url.decode(previous_encoded, bounds),
         {:string, commitment_encoded} <- row["commitment"],
         {:ok, commitment} <- Base64Url.decode(commitment_encoded, bounds),
         entry = %ConsumptionEntry{
           chain_id: chain_id,
           sequence: sequence,
           previous_hash: previous_hash,
           commitment: commitment
         },
         {:ok, %EncodedConsumptionEntry{bytes: ^bytes} = encoded} <-
           encode(entry, bounds, if(marked, do: :offline, else: :standard)) do
      {:ok, entry, encoded, marked}
    else
      _failure -> {:error, :invalid}
    end
  end

  def parse_row(_bytes, _bounds, _mode), do: {:error, :invalid}

  defp check_rows([], _bounds, expected, next_sequence, prior_hash, _mode, count)
       when next_sequence == expected.last_sequence + 1,
       do: {:ok, prior_hash, count}

  defp check_rows([bytes | rest], bounds, expected, sequence, prior_hash, mode, count) do
    with {:ok, entry, encoded, marked} <- parse_row(bytes, bounds, mode),
         true <- entry.chain_id == expected.chain_id,
         true <- entry.sequence == sequence,
         true <- FixedBytes.equal?(entry.previous_hash, prior_hash) do
      check_rows(
        rest,
        bounds,
        expected,
        sequence + 1,
        encoded.hash,
        mode,
        count + if(marked, do: 1, else: 0)
      )
    else
      _failure -> {:error, :invalid}
    end
  end

  defp validate_entry(entry, bounds) do
    if valid_identifier?(entry.chain_id, bounds) and valid_sequence?(entry.sequence, bounds) and
         fixed_digest?(entry.previous_hash, bounds) and fixed_digest?(entry.commitment, bounds) and
         (entry.sequence != 1 or FixedBytes.equal?(entry.previous_hash, @zero_hash)) do
      :ok
    else
      {:error, :invalid}
    end
  end

  defp validate_expected(expected, bounds),
    do: ContextValidation.expected_chain(expected, bounds)

  defp validate_rows([], _bounds, 0), do: {:error, :invalid}
  defp validate_rows([], _bounds, count), do: {:ok, count}

  defp validate_rows([row | rest], bounds, count)
       when is_binary(row) and byte_size(row) > 0 and
              byte_size(row) <= bounds.chain_row_bytes and count < bounds.chain_rows,
       do: validate_rows(rest, bounds, count + 1)

  defp validate_rows(_rows, _bounds, _count), do: {:error, :invalid}

  defp row_json(entry, :standard), do: row_json(entry)

  defp row_json(entry, :offline) do
    {:object, members} = row_json(entry)
    {:object, [{"offline", {:boolean, true}} | members]}
  end

  defp row_json(entry) do
    {:object,
     [
       {"chain_id", {:string, entry.chain_id}},
       {"commitment", {:string, Base.url_encode64(entry.commitment, padding: false)}},
       {"previous", {:string, Base.url_encode64(entry.previous_hash, padding: false)}},
       {"sequence", {:integer, entry.sequence}},
       {"v", {:integer, 1}}
     ]}
  end

  defp closed_row(members, :offline) when length(members) == 6 do
    if Enum.sort(Enum.map(members, &elem(&1, 0))) ==
         ~w(chain_id commitment offline previous sequence v) and
         List.keyfind(members, "offline", 0) == {"offline", {:boolean, true}} do
      {:ok, Map.new(members), true}
    else
      {:error, :invalid}
    end
  end

  defp closed_row(members, mode) when mode in [:standard, :offline] do
    with {:ok, row} <- closed_row(members), do: {:ok, row, false}
  end

  defp closed_row(_, _), do: {:error, :invalid}

  defp closed_row(members) when is_list(members) do
    if length(members) == length(@row_keys) and
         Enum.sort(Enum.map(members, &elem(&1, 0))) == @row_keys do
      {:ok, Map.new(members)}
    else
      {:error, :invalid}
    end
  end

  defp valid_sequence?(value, bounds),
    do: is_integer(value) and value > 0 and value <= bounds.integer_magnitude

  defp fixed_digest?(value, bounds),
    do: is_binary(value) and byte_size(value) == bounds.digest_bytes

  defp valid_identifier?(value, bounds) do
    is_binary(value) and byte_size(value) in 1..bounds.identifier_bytes and String.valid?(value) and
      StringOrUri.valid?(value)
  end
end
