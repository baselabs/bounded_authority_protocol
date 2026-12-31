# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.ApprovalDocument.Grants do
  @moduledoc false

  alias BoundedAuthorityProtocol.ApprovalDocument.GrantTerms
  alias BoundedAuthorityProtocol.{V1, V2, V3}
  alias BoundedAuthorityProtocol.V1.{Jcs, Json}

  @fields Map.keys(GrantTerms.__struct__()) -- [:__struct__]
  @invalid {:error, :invalid}

  def decode(bytes, bounds) do
    with {:ok, {:object, _} = tagged} <- Json.decode(bytes, bounds),
         {:ok, ^bytes, terms} <- decode_tagged(tagged, bounds) do
      {:ok, terms, tagged}
    else
      _ -> @invalid
    end
  end

  def decode_tagged({:object, members} = tagged, bounds) do
    with {"v", {:integer, major}} <- List.keyfind(members, "v", 0),
         true <- major in [1, 2, 3],
         {:ok, bytes} <- Jcs.encode(tagged, bounds),
         true <- byte_size(bytes) <= bounds.decoded_segment_bytes,
         true <- div(byte_size(bytes) * 4 + 2, 3) <= bounds.encoded_segment_bytes,
         {:ok, decoded} <- parse_payload(major, members, bounds) do
      {:ok, bytes, struct!(GrantTerms, Map.take(decoded, @fields))}
    else
      _ -> @invalid
    end
  end

  def decode_tagged(_, _), do: @invalid

  def produce(%V1.Grant{} = grant, bounds),
    do: produced_payload(V1.grant_signing_input(grant, bounds), bounds)

  def produce(%V2.Grant{} = grant, bounds),
    do: produced_payload(V2.grant_signing_input(grant, bounds), bounds)

  def produce(%V3.Grant{} = grant, bounds),
    do: produced_payload(V3.grant_signing_input(grant, bounds), bounds)

  def produce(_, _), do: @invalid

  defp produced_payload(signing, bounds) do
    with {:ok, signing} <- signing,
         {:ok, payload} <- V1.Base64Url.decode(signing.payload_segment, bounds),
         {:ok, _, _} <- decode(payload, bounds) do
      {:ok, payload}
    end
  end

  def signing_input(%{version: 1}, payload, key_id, bounds),
    do: V1.Runtime.approval_grant_signing_input(payload, key_id, bounds)

  def signing_input(%{version: 2}, payload, key_id, bounds),
    do: V2.Runtime.approval_grant_signing_input(payload, key_id, bounds)

  def signing_input(%{version: 3}, payload, key_id, bounds),
    do: V3.Runtime.approval_grant_signing_input(payload, key_id, bounds)

  defp parse_payload(1, members, bounds), do: V1.Runtime.approval_grant_payload(members, bounds)
  defp parse_payload(2, members, bounds), do: V2.Runtime.approval_grant_payload(members, bounds)
  defp parse_payload(3, members, bounds), do: V3.Runtime.approval_grant_payload(members, bounds)

  def invocation(terms, operation, {:object, members} = arguments, bounds) do
    with [%{name: ^operation, selectors: selectors}] <- terms.operations,
         true <- one_operation?(terms),
         {:ok, digest} <- matching_digest(terms.version, operation, selectors, arguments, bounds),
         true <- complete_coverage?(members, selectors) do
      {:ok, digest}
    else
      _ -> @invalid
    end
  end

  def invocation(_, _, _, _), do: @invalid

  defp matching_digest(1, operation, selectors, arguments, bounds) do
    with :ok <- V1.Selector.match_all(selectors, arguments, bounds),
         do: V1.RequestDigest.digest_raw(operation, arguments, bounds)
  end

  defp matching_digest(2, operation, selectors, arguments, bounds) do
    with :ok <- V2.Selector.match_all(selectors, arguments, bounds),
         do: V2.RequestDigest.digest_raw(operation, arguments, bounds)
  end

  defp matching_digest(3, operation, selectors, arguments, bounds) do
    with :ok <- V3.Selector.match_all(selectors, arguments, bounds),
         do: V3.RequestDigest.digest_raw(operation, arguments, bounds)
  end

  def one_operation?(%GrantTerms{operations: [%{selectors: [:all]}]}), do: true

  def one_operation?(%GrantTerms{operations: [%{selectors: selectors}]}) do
    Enum.any?(selectors, &match?({:equals, _, _}, &1)) and
      Enum.all?(selectors, fn
        {kind, _, _} -> kind in [:equals, :lte, :gte]
        _ -> false
      end)
  end

  def one_operation?(_), do: false

  defp complete_coverage?([], selectors), do: selectors == [:all]

  defp complete_coverage?(members, selectors) do
    paths = MapSet.new(for {:equals, path, _} <- selectors, do: Enum.reverse(path))
    covered?(members, [], paths)
  end

  defp covered?(members, parent, paths) do
    Enum.all?(members, fn {name, value} ->
      path = [name | parent]

      MapSet.member?(paths, path) or
        case value do
          {:object, [_ | _] = children} -> covered?(children, path, paths)
          _ -> false
        end
    end)
  end
end
