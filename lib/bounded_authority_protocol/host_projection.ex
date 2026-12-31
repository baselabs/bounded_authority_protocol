defmodule BoundedAuthorityProtocol.HostProjection do
  @moduledoc """
  Projects a host's declared action context into tagged request arguments.

  The host supplies the action's typed inputs and independently resolves its path, relationships
  and environment. Pass the projection to the selected contract-major's existing request digest
  and selector verifier. See the [host-projection specification](bap-host-projection.html).
  """

  alias BoundedAuthorityProtocol.V1.{Base64Url, Bounds, Jcs, Json}
  alias BoundedAuthorityProtocol.V2.RequestDigest

  defmodule Declaration do
    @moduledoc "Closed, versioned declaration of one host operation and its projected members."

    @enforce_keys [:resource_type, :action, :version, :members]
    defstruct @enforce_keys

    @typedoc "The operation identity, version and closed member schema for projection."
    @type t :: %__MODULE__{
            resource_type: binary(),
            action: binary(),
            version: binary(),
            members: BoundedAuthorityProtocol.HostProjection.members()
          }
  end

  @typedoc "Per-member presence and type, keyed by canonical string member name."
  @type members :: %{binary() => {:required | :optional, member_type()}}

  @typedoc "Closed declaration type. Timestamps declare the number of fractional digits."
  @type member_type ::
          :string
          | :boolean
          | :integer
          | :float
          | :decimal
          | :ciphertext_digest
          | {:timestamp, 0..6}
          | {:enum, [binary()]}
          | {:array, member_type()}
          | {:object, members()}

  @groups ~w(path relationships attributes arguments derived)
  @scalars [:string, :boolean, :integer, :float, :decimal, :ciphertext_digest]
  @ciphertext_domain <<"BAP-HOST-PROJECTION", 0, "CIPHERTEXT", 0>>
  @decimal ~r/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]*[1-9])?\z/
  @identity ~r/^[a-z][a-z0-9_-]*\z/
  @timestamp ~r/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z\z/

  @doc """
  Checks the operation identity, version and complete closed member declaration.

  ## Examples

      iex> BoundedAuthorityProtocol.HostProjection.validate_declaration(%{}, %{})
      {:error, :invalid}
  """
  @spec validate_declaration(Declaration.t(), Bounds.t() | map()) :: :ok | {:error, :invalid}
  def validate_declaration(declaration, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits) do
      validate(declaration, bounds)
    end
  end

  @doc """
  Projects tagged host members. Optional missing and explicit null values both become null.

  ## Examples

      iex> BoundedAuthorityProtocol.HostProjection.project(nil, {:object, []}, %{})
      {:error, :invalid}
  """
  @spec project(Declaration.t(), Json.value(), Bounds.t() | map()) ::
          {:ok, Json.value()} | {:error, :invalid}
  def project(%Declaration{} = declaration, members, limits) do
    with {:ok, %Bounds{total_nodes: nodes} = bounds} <- Bounds.coerce(limits),
         :ok <- validate(declaration, bounds),
         %Declaration{resource_type: resource, action: action, version: version, members: schema} =
           declaration,
         :ok <- Jcs.validate_value(members, bounds),
         {:ok, {:object, values}, _remaining} <-
           project_value({:object, schema}, members, bounds, nodes - 3),
         {"environment", {:string, environment}} when environment != "" <-
           List.keyfind(values, "environment", 0),
         projected =
           {:object,
            Enum.sort([
              {"resource_type", {:string, resource}},
              {"action", {:string, action}},
              {"version", {:string, version}}
              | values
            ])},
         {:ok, _typed, _bytes} <- RequestDigest.typed_projection(projected, bounds) do
      {:ok, projected}
    else
      _failure -> {:error, :invalid}
    end
  end

  def project(_declaration, _members, _limits), do: {:error, :invalid}

  @doc """
  Encodes a projection using the major-2 tagged value codec.

  ## Examples

      iex> BoundedAuthorityProtocol.HostProjection.canonical_bytes(:null, %{})
      {:ok, ~s(["null"])}
  """
  @spec canonical_bytes(Json.value(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def canonical_bytes(projected, limits) do
    with {:ok, _typed, bytes} <- RequestDigest.typed_projection(projected, limits) do
      {:ok, bytes}
    end
  end

  @doc """
  Returns the canonical base64url digest of exact nonempty ciphertext bytes.

  ## Examples

      iex> case BoundedAuthorityProtocol.HostProjection.ciphertext_digest("ciphertext", %{}) do
      ...>   {:ok, digest} -> byte_size(digest)
      ...> end
      43
  """
  @spec ciphertext_digest(binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def ciphertext_digest(ciphertext, limits) when is_binary(ciphertext) do
    with {:ok, %Bounds{artifact_bytes: maximum}} <- Bounds.coerce(limits),
         true <- byte_size(ciphertext) in 1..maximum,
         digest <- :crypto.hash(:sha256, [@ciphertext_domain, ciphertext]),
         true <- digest != <<0::256>> do
      {:ok, Base.url_encode64(digest, padding: false)}
    else
      _failure -> {:error, :invalid}
    end
  end

  def ciphertext_digest(_ciphertext, _limits), do: {:error, :invalid}

  defp validate(
         %Declaration{} = declaration,
         %Bounds{operation_bytes: operation_limit, total_nodes: total_nodes} = bounds
       )
       when map_size(declaration) == 5 do
    with %{
           resource_type: resource,
           action: action,
           version: version,
           members: %{"environment" => {:required, :string}} = members
         } <- declaration,
         true <- identity?(resource, bounds) and identity?(action, bounds),
         true <- byte_size(resource) + byte_size(action) + 1 <= operation_limit,
         true <- text?(version, bounds) and version != "",
         true <- map_size(members) == length(@groups) + 1,
         true <- Enum.all?(@groups, &match?({:required, {:object, _}}, Map.get(members, &1))),
         {:ok, _remaining} <- validate_type({:object, members}, bounds, 0, total_nodes) do
      :ok
    else
      _failure -> {:error, :invalid}
    end
  end

  defp validate(_declaration, _bounds), do: {:error, :invalid}

  defp validate_type(type, %Bounds{depth: depth} = bounds, level, remaining)
       when level <= depth and remaining > 0,
       do: validate_member_type(type, bounds, level, remaining - 1)

  defp validate_type(_type, _bounds, _level, _remaining), do: {:error, :invalid}

  defp validate_member_type(type, _bounds, _level, remaining) when type in @scalars,
    do: {:ok, remaining}

  defp validate_member_type({:timestamp, precision}, _bounds, _level, remaining)
       when is_integer(precision) and precision in 0..6,
       do: {:ok, remaining}

  defp validate_member_type(
         {:enum, options},
         %Bounds{array_items: array_items} = bounds,
         _level,
         remaining
       )
       when is_list(options) do
    limit = min(array_items, remaining)

    with {:ok, count} when count > 0 <- bounded_count(options, limit, 0),
         true <- Enum.all?(options, &(text?(&1, bounds) and &1 != "")),
         true <- Enum.uniq(options) == options do
      {:ok, remaining - count}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp validate_member_type({:array, type}, bounds, level, remaining),
    do: validate_type(type, bounds, level + 1, remaining)

  defp validate_member_type(
         {:object, members},
         %Bounds{object_members: maximum, key_bytes: key_limit} = bounds,
         level,
         remaining
       )
       when is_map(members) and map_size(members) <= maximum do
    Enum.reduce_while(members, {:ok, remaining}, fn
      {key, {presence, type}}, {:ok, left}
      when is_binary(key) and byte_size(key) > 0 and byte_size(key) <= key_limit and
             presence in [:required, :optional] ->
        with true <- String.valid?(key),
             {:ok, left} <- validate_type(type, bounds, level + 1, left) do
          {:cont, {:ok, left}}
        else
          _failure -> {:halt, {:error, :invalid}}
        end

      _member, _state ->
        {:halt, {:error, :invalid}}
    end)
  end

  defp validate_member_type(_type, _bounds, _level, _remaining), do: {:error, :invalid}

  defp project_value(type, value, bounds, remaining) when remaining > 0,
    do: project_member_type(type, value, bounds, remaining - 1)

  defp project_value(_type, _value, _bounds, _remaining), do: {:error, :invalid}

  defp project_member_type({:object, schema}, {:object, values}, bounds, remaining) do
    members = Map.new(values)

    if Enum.all?(Map.keys(members), &Map.has_key?(schema, &1)) do
      Enum.reduce_while(Enum.sort(schema), {:ok, [], remaining}, fn member, state ->
        project_object_member(member, state, members, bounds)
      end)
      |> case do
        {:ok, values, left} -> {:ok, {:object, Enum.reverse(values)}, left}
        error -> error
      end
    else
      {:error, :invalid}
    end
  end

  defp project_member_type({:array, type}, {:array, values}, bounds, remaining) do
    Enum.reduce_while(values, {:ok, [], remaining}, fn child, {:ok, acc, left} ->
      case project_value(type, child, bounds, left) do
        {:ok, value, left} -> {:cont, {:ok, [value | acc], left}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, values, left} -> {:ok, {:array, Enum.reverse(values)}, left}
      error -> error
    end
  end

  defp project_member_type(type, {type, _} = value, _bounds, remaining)
       when type in [:string, :boolean, :integer, :float],
       do: {:ok, value, remaining}

  defp project_member_type(:decimal, {:string, value} = tagged, _bounds, remaining) do
    if value != "-0" and Regex.match?(@decimal, value),
      do: {:ok, tagged, remaining},
      else: {:error, :invalid}
  end

  defp project_member_type({:timestamp, precision}, {:string, value} = tagged, _bounds, remaining) do
    expected_size = if precision == 0, do: 20, else: 21 + precision

    with true <- byte_size(value) == expected_size and Regex.match?(@timestamp, value),
         {:ok, _timestamp, 0} <- DateTime.from_iso8601(value) do
      {:ok, tagged, remaining}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp project_member_type({:enum, options}, {:string, value} = tagged, _bounds, remaining) do
    if value in options, do: {:ok, tagged, remaining}, else: {:error, :invalid}
  end

  defp project_member_type(:ciphertext_digest, {:string, value} = tagged, bounds, remaining) do
    case Base64Url.decode(value, bounds) do
      {:ok, <<_::256>> = raw} when raw != <<0::256>> -> {:ok, tagged, remaining}
      _failure -> {:error, :invalid}
    end
  end

  defp project_member_type(_type, _value, _bounds, _remaining), do: {:error, :invalid}

  defp project_object_member({key, {presence, type}}, {:ok, acc, remaining}, members, bounds) do
    case project_member(presence, type, Map.get(members, key, :null), bounds, remaining) do
      {:ok, value, left} -> {:cont, {:ok, [{key, value} | acc], left}}
      error -> {:halt, error}
    end
  end

  defp project_member(:optional, _type, :null, _bounds, remaining) when remaining > 0,
    do: {:ok, :null, remaining - 1}

  defp project_member(_presence, type, value, bounds, remaining),
    do: project_value(type, value, bounds, remaining)

  defp bounded_count([], _limit, count), do: {:ok, count}

  defp bounded_count([_value | rest], limit, count) when count < limit,
    do: bounded_count(rest, limit, count + 1)

  defp bounded_count(_values, _limit, _count), do: {:error, :invalid}

  defp identity?(value, bounds),
    do: text?(value, bounds) and Regex.match?(@identity, value)

  defp text?(value, %Bounds{string_bytes: maximum}),
    do: is_binary(value) and byte_size(value) <= maximum and String.valid?(value)
end
