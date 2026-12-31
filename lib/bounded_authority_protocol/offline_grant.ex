defmodule BoundedAuthorityProtocol.OfflineGrant do
  @moduledoc """
  Builds and checks a grant that a device or service can accept while it cannot reach the issuer.

  The issuer signs limits into the grant: how many uses, the largest value of one use, when offline
  use ends and how old withdrawal evidence can be. Ordinary verifiers refuse this grant type.

  Read the limits only from the bytes whose signature verified, and compare `window_end` with the
  clock without adding skew. The host counts uses in durable storage. Verification does not
  authorize an action. See the [offline grant guide](offline-grant.md).
  """
  alias BoundedAuthorityProtocol.OfflineGrant.{Grant, Limits}
  alias BoundedAuthorityProtocol.V1.{Bounds, CompactJws, Jcs, Json, KeyLocator, SigningInput}
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.Runtime

  @doc """
  Produces canonical signing bytes for an issuer-signed offline grant.

  ## Examples

      iex> BoundedAuthorityProtocol.OfflineGrant.grant_signing_input(nil, %{})
      {:error, :invalid}
  """
  @spec grant_signing_input(Grant.t(), Bounds.t() | map()) ::
          {:ok, SigningInput.t()} | {:error, :invalid}
  def grant_signing_input(%Grant{} = grant, limits) do
    with true <- exact?(grant, Map.keys(Grant.__struct__())),
         {:ok, bounds} <- Bounds.coerce(limits),
         ordinary = struct!(V2.Grant, grant |> Map.from_struct() |> Map.delete(:limits)),
         {:ok, input} <- V2.grant_signing_input(ordinary, bounds),
         {:ok, {:object, header}} <- decode_segment(input.protected_segment, bounds),
         {:ok, {:object, payload}} <- decode_segment(input.payload_segment, bounds),
         {:ok, offline} <-
           encode_limits(grant.limits, grant.issued_at, grant.expires_at, bounds),
         true <-
           grant.limits.value * grant.limits.count * length(grant.audiences) <=
             9_223_372_036_854_775_807,
         {:ok, protected} <-
           Jcs.encode(
             {:object, List.keyreplace(header, "typ", 0, {"typ", {:string, "ba+cap-offline"}})},
             bounds
           ),
         {:ok, bytes} <- Jcs.encode({:object, [{"ba_offline", offline} | payload]}, bounds),
         true <-
           byte_size(protected) <= bounds.decoded_segment_bytes and
             byte_size(bytes) <= bounds.decoded_segment_bytes,
         protected_segment = Base.url_encode64(protected, padding: false),
         payload_segment = Base.url_encode64(bytes, padding: false),
         true <-
           byte_size(protected_segment) <= bounds.encoded_segment_bytes and
             byte_size(payload_segment) <= bounds.encoded_segment_bytes and
             byte_size(protected_segment) + byte_size(payload_segment) + 88 <=
               bounds.compact_bytes do
      {:ok,
       %SigningInput{
         kind: :offline_grant,
         protected_segment: protected_segment,
         payload_segment: payload_segment,
         message: protected_segment <> "." <> payload_segment
       }}
    else
      _ -> {:error, :invalid}
    end
  end

  def grant_signing_input(_, _), do: {:error, :invalid}

  @doc """
  Assembles only this profile; refuses noncanonical signature encodings.

  ## Examples

      iex> BoundedAuthorityProtocol.OfflineGrant.assemble_compact(nil, <<>>, %{})
      {:error, :invalid}
  """
  @spec assemble_compact(SigningInput.t(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def assemble_compact(input, signature, limits \\ %{})

  def assemble_compact(%SigningInput{kind: :offline_grant} = input, signature, limits) do
    with {:ok, compact} <- CompactJws.assemble(input, signature, limits),
         {:ok, _} <- decode_grant(compact, limits),
         do: {:ok, compact}
  end

  def assemble_compact(_, _, _), do: {:error, :invalid}

  @doc """
  Decodes ceilings and grant data without establishing trust.

  ## Examples

      iex> BoundedAuthorityProtocol.OfflineGrant.decode_grant("malformed", %{})
      {:error, :invalid}
  """
  @spec decode_grant(binary(), Bounds.t() | map()) ::
          {:ok, __MODULE__.DecodedGrant.t()} | {:error, :invalid}
  def decode_grant(compact, limits), do: Runtime.decode_offline_grant(compact, limits)

  @doc """
  Returns an untrusted routing hint; never chooses a trusted key.

  ## Examples

      iex> BoundedAuthorityProtocol.OfflineGrant.untrusted_key_locator(nil, %{})
      {:error, :invalid}
  """
  @spec untrusted_key_locator(binary(), Bounds.t() | map()) ::
          {:ok, KeyLocator.t()} | {:error, :invalid}
  def untrusted_key_locator(compact, limits \\ %{}) do
    with {:ok, decoded} <- decode_grant(compact, limits) do
      {:ok, %KeyLocator{kid: decoded.grant.key_id, trust: :not_evaluated}}
    end
  end

  @doc """
  Verifies against an explicitly trusted issuer and expected context.

  ## Examples

      iex> BoundedAuthorityProtocol.OfflineGrant.verify_grant(nil, nil, nil)
      {:error, :invalid}
  """
  @spec verify_grant(
          binary(),
          BoundedAuthorityProtocol.V1.TrustedIssuer.t(),
          BoundedAuthorityProtocol.V1.ExpectedGrant.t()
        ) :: {:ok, __MODULE__.Facts.t()} | {:error, :invalid}
  def verify_grant(compact, trusted, expected),
    do: Runtime.verify_offline_grant(compact, trusted, expected)

  @doc """
  Verifies a standard holder proof over an offline grant.

  ## Examples

      iex> BoundedAuthorityProtocol.OfflineGrant.check_envelope(nil, nil)
      {:error, :invalid}
  """
  @spec check_envelope(
          BoundedAuthorityProtocol.V1.Credentials.t(),
          BoundedAuthorityProtocol.V1.ExpectedRequest.t()
        ) :: {:ok, __MODULE__.EnvelopeFacts.t()} | {:error, :invalid}
  def check_envelope(credentials, expected),
    do: Runtime.check_offline_envelope(credentials, expected)

  @doc false
  def decode_limits({:object, members}, issued_at, expires_at, limits)
      when is_list(members) and length(members) == 5 do
    with {:ok, bounds} <- Bounds.coerce(limits),
         [
           {"cnt", {:integer, count}},
           {"cur", {:string, currency}},
           {"fresh", {:integer, freshness}},
           {"max", {:integer, value}},
           {"win", {:integer, window_end}}
         ] <- Enum.sort(members),
         true <-
           positive?(count, bounds) and positive?(value, bounds) and positive?(freshness, bounds),
         true <- is_integer(issued_at) and is_integer(expires_at) and is_integer(window_end),
         true <-
           abs(window_end) <= bounds.integer_magnitude and issued_at < window_end and
             window_end <= expires_at,
         true <- currency?(currency) do
      {:ok,
       %Limits{
         count: count,
         value: value,
         freshness: freshness,
         window_end: window_end,
         currency: currency
       }}
    else
      _ -> {:error, :invalid}
    end
  end

  def decode_limits(_, _, _, _), do: {:error, :invalid}

  @doc false
  def encode_limits(%Limits{} = limits, issued_at, expires_at, bounds) do
    with true <- exact?(limits, Map.keys(Limits.__struct__())),
         object =
           {:object,
            [
              {"cnt", {:integer, limits.count}},
              {"cur", {:string, limits.currency}},
              {"fresh", {:integer, limits.freshness}},
              {"max", {:integer, limits.value}},
              {"win", {:integer, limits.window_end}}
            ]},
         {:ok, _} <- decode_limits(object, issued_at, expires_at, bounds),
         do: {:ok, object},
         else: (_ -> {:error, :invalid})
  end

  def encode_limits(_, _, _, _), do: {:error, :invalid}

  defp positive?(n, bounds), do: is_integer(n) and n > 0 and n <= bounds.integer_magnitude
  defp currency?(<<a, b, c>>), do: a in ?A..?Z and b in ?A..?Z and c in ?A..?Z
  defp currency?(_), do: false
  defp exact?(value, keys), do: Enum.sort(Map.keys(value)) == Enum.sort(keys)

  defp decode_segment(segment, bounds) do
    with {:ok, bytes} <- Base.url_decode64(segment, padding: false),
         do: Json.decode(bytes, bounds)
  end
end
