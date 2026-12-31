defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord do
  @moduledoc """
  Builds and checks a holder's signed record of what one request used.

  The record is a detached artifact with a fixed format. `check/3` compares the received bytes with
  the host's own journal record and verifies the holder's proof. The signature shows that the holder
  agreed to the values, not that they are true. See
  [Sign a record of use](detached-artifact.md#sign-a-record-of-use).
  """
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ExpectedArtifact
  alias BoundedAuthorityProtocol.V1.{Bounds, Credentials, Jcs, Json, StringOrUri}
  alias BoundedAuthorityProtocol.V2.Runtime

  @enforce_keys [
    :amount,
    :unit,
    :endpoint,
    :event_time,
    :grant_id,
    :invocation_id,
    :operation,
    :sequence
  ]
  defstruct @enforce_keys

  @typedoc "Canonical consumption journal fields; bytes are signed by the holder."
  @type t :: %__MODULE__{
          amount: non_neg_integer(),
          unit: binary(),
          endpoint: binary(),
          event_time: integer(),
          grant_id: binary(),
          invocation_id: binary(),
          operation: binary(),
          sequence: pos_integer()
        }
  @fields [:__struct__ | @enforce_keys]
  @format "io.bounded-authority/consumption-record"
  @doc """
  Encodes the eight closed journal fields into bounded canonical bytes.

  ## Examples

      iex> record = %BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord{amount: 0, unit: "count", endpoint: "urn:example:endpoint", event_time: 1000, grant_id: "grant", invocation_id: "00000000-0000-4000-8000-000000000001", operation: "read", sequence: 1}; :ok
      :ok
      iex> {:ok, bytes} = BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.encode(record, %{}); :ok
      :ok
      iex> is_binary(bytes)
      true
  """
  @spec encode(t(), Bounds.t() | map()) :: {:ok, binary()} | {:error, :invalid}
  def encode(%__MODULE__{} = record, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- Enum.sort(Map.keys(record)) == Enum.sort(@fields),
         true <- valid?(record, bounds),
         members =
           Enum.map(@enforce_keys, fn key ->
             value = Map.fetch!(record, key)

             {Atom.to_string(key),
              if(is_integer(value), do: {:integer, value}, else: {:string, value})}
           end),
         {:ok, bytes} <- Jcs.encode({:object, members}, bounds),
         true <- byte_size(bytes) <= bounds.artifact_bytes do
      {:ok, bytes}
    else
      _ -> {:error, :invalid}
    end
  end

  def encode(_, _), do: {:error, :invalid}

  @doc """
  Decodes only an exact canonical closed record.

  ## Examples

      iex> record = %BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord{amount: 0, unit: "count", endpoint: "urn:example:endpoint", event_time: 1000, grant_id: "grant", invocation_id: "00000000-0000-4000-8000-000000000001", operation: "read", sequence: 1}; :ok
      :ok
      iex> {:ok, bytes} = BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.encode(record, %{}); :ok
      :ok
      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.decode(bytes, %{}) == {:ok, record}
      true
  """
  @spec decode(binary(), Bounds.t() | map()) :: {:ok, t()} | {:error, :invalid}
  def decode(bytes, limits) when is_binary(bytes) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- byte_size(bytes) <= bounds.artifact_bytes,
         {:ok, {:object, members}} <- Json.decode(bytes, bounds),
         true <-
           Enum.sort(Enum.map(members, &elem(&1, 0))) ==
             Enum.sort(Enum.map(@enforce_keys, fn key -> Atom.to_string(key) end)),
         record =
           struct!(
             __MODULE__,
             Enum.map(@enforce_keys, fn key ->
               {key,
                case List.keyfind(members, Atom.to_string(key), 0) do
                  {_, {kind, value}} when kind in [:integer, :string] -> value
                  _ -> nil
                end}
             end)
           ),
         {:ok, ^bytes} <- encode(record, bounds) do
      {:ok, record}
    else
      _ -> {:error, :invalid}
    end
  end

  def decode(_, _), do: {:error, :invalid}

  @doc """
  Binds exact received bytes to the independent journal and verifies the holder proof.

  ## Examples

      iex> BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.check(nil, nil, nil)
      {:error, :invalid}
  """
  @spec check(
          Credentials.t(),
          binary(),
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord.Expected.t()
        ) ::
          {:ok, BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ArtifactFacts.t()}
          | {:error, :invalid}
          | {:error, :delegated_record_unsupported}
  def check(%Credentials{} = credentials, bytes, %Expected{} = expected) do
    with true <- Enum.sort(Map.keys(expected)) == Enum.sort(Map.keys(Expected.__struct__())),
         {:ok, record} <- decode(bytes, expected.bounds),
         {:ok, ^bytes} <- encode(expected.record, expected.bounds),
         {:ok, digest} <- Artifact.artifact_digest(bytes, expected.bounds),
         context =
           struct!(
             ExpectedArtifact,
             expected
             |> Map.from_struct()
             |> Map.delete(:record)
             |> Map.merge(%{
               invocation_id: record.invocation_id,
               operation: record.operation,
               artifact_digest: digest,
               artifact_format: @format
             })
           ),
         {:ok, grant_profile} <- profile(credentials.grant, expected.bounds),
         {:ok, facts} <-
           Runtime.check_detached_artifact_envelope(
             credentials,
             context,
             grant_profile
           ),
         true <- facts.grant_id == record.grant_id do
      {:ok, facts}
    else
      {:error, :delegated_record_unsupported} -> {:error, :delegated_record_unsupported}
      _ -> {:error, :invalid}
    end
  rescue
    _ -> {:error, :invalid}
  end

  def check(_, _, _), do: {:error, :invalid}

  defp profile(compact, bounds) do
    case BoundedAuthorityProtocol.OfflineGrant.decode_grant(compact, bounds) do
      {:ok, _} -> {:ok, :offline}
      _ -> delegated_profile(compact, bounds)
    end
  end

  defp delegated_profile(compact, bounds) do
    case BoundedAuthorityProtocol.Delegation.decode_grant(compact, bounds) do
      {:ok, _} -> {:error, :delegated_record_unsupported}
      _ -> {:ok, :standard}
    end
  end

  defp valid?(record, bounds) do
    valid_numbers?(record, bounds) and
      Enum.all?([record.unit, record.endpoint, record.grant_id], fn value ->
        is_binary(value) and byte_size(value) in 1..bounds.identifier_bytes and
          StringOrUri.valid?(value)
      end) and
      is_binary(record.operation) and byte_size(record.operation) in 1..bounds.operation_bytes and
      ascii?(record.operation) and uuid?(record.invocation_id)
  end

  defp valid_numbers?(record, bounds) do
    is_integer(record.amount) and record.amount >= 0 and record.amount <= bounds.integer_magnitude and
      is_integer(record.event_time) and abs(record.event_time) <= bounds.integer_magnitude and
      is_integer(record.sequence) and record.sequence >= 1 and
      record.sequence <= bounds.integer_magnitude
  end

  defp ascii?(<<>>), do: true
  defp ascii?(<<byte, rest::binary>>) when byte in 0x20..0x7E, do: ascii?(rest)
  defp ascii?(_), do: false

  defp uuid?(
         <<a::binary-size(8), "-", b::binary-size(4), "-", v, c::binary-size(3), "-", w,
           d::binary-size(3), "-", e::binary-size(12)>>
       ),
       do: v in ?1..?5 and w in ~c"89ab" and Enum.all?([a, b, c, d, e], &hex?/1)

  defp uuid?(_), do: false
  defp hex?(<<>>), do: true
  defp hex?(<<byte, rest::binary>>) when byte in ?0..?9 or byte in ?a..?f, do: hex?(rest)
  defp hex?(_), do: false
end

defimpl Inspect,
  for: BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord do
  def inspect(_value, _options),
    do:
      Inspect.Algebra.string(
        "#BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord<redacted>"
      )
end
