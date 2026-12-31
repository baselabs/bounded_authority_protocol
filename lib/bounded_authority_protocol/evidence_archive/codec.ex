# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive.Codec do
  @moduledoc false

  alias BoundedAuthorityProtocol.ApprovalDocument.Codec, as: Shared
  alias BoundedAuthorityProtocol.EvidenceArchive.{Inventory, Part, Record}

  alias BoundedAuthorityProtocol.V1.{
    ExpectedAnchor,
    ExpectedChain,
    ExpectedKeyTransition,
    HistoricalPublicKey
  }

  @invalid {:error, :invalid}
  @profile "io.bounded-authority/evidence-archive"
  @max_parts 256
  @max_records 256
  @max_transitions 256
  @units [:seconds, :microseconds]

  @key {:struct, HistoricalPublicKey,
        [key_id: :id, public_key: :key, valid_from: :int, valid_before: :until]}
  @anchor {:struct, ExpectedAnchor,
           [
             anchor_id: :id,
             anchored_at: :int,
             chain_id: :id,
             sequence: :count,
             chain_hash: :hash,
             key_id: :id,
             key_fingerprint: :digest
           ]}
  @chain {:struct, ExpectedChain,
          [
            chain_id: :id,
            first_sequence: :positive,
            last_sequence: :positive,
            row_count: :positive,
            previous_hash: :hash,
            last_hash: :digest
          ]}
  @transition {:struct, ExpectedKeyTransition,
               [
                 transition_id: :id,
                 chain_id: :id,
                 effective_at: :int,
                 current_key_id: :id,
                 current_key_fingerprint: :digest,
                 next_key_id: :id,
                 next_key_fingerprint: :digest
               ]}

  @records [
    decision: [
      at_us: :int,
      verdict: {:enum, [:allow, :deny]},
      reason: {:nullable, :code},
      execution: :code,
      verification: :code,
      grant: {:nullable, :id},
      invocation: {:nullable, :id},
      request: {:nullable, :digest},
      binding: {:nullable, :digest},
      binding_kind: {:nullable, :code},
      proof: {:nullable, :digest},
      verifier:
        {:nullable, {:map, [package: :id, profile: :id, corpus: :id, build: :id, at_us: :int]}},
      artifact_format: {:nullable, :id}
    ],
    outcome: [
      decision: :id,
      state: {:enum, [:completed, :failed, :indeterminate]},
      effect: {:enum, [:confirmed, :not_executed, :unknown]},
      at_us: :int
    ],
    revocation: [
      target_kind: {:enum, [:grant, :issuer_key]},
      target: :id,
      at_us: :int,
      effective_at_us: {:nullable, :int},
      key_fingerprint: {:nullable, :digest}
    ],
    consumption: [
      decision: :id,
      chain: :id,
      sequence: :positive,
      segment: {:nullable, :id},
      commitment: {:nullable, :digest}
    ],
    segment_context: [
      segment: :id,
      major: :major,
      unit: {:enum, @units},
      object_version: :version,
      chain: @chain,
      start_anchor: @anchor,
      end_anchor: @anchor,
      transitions: {:list, @transition, 0, @max_transitions},
      keys: {:list, @key, 1, @max_transitions + 1}
    ],
    anchor: [major: :major, unit: {:enum, @units}, compact: :compact],
    key_transition: [
      major: :major,
      unit: {:enum, @units},
      compact: :compact,
      next_key: @key
    ],
    key_epoch: [chain: :id, effective_at_us: :int, previous_key: :id, next_key: :id],
    removal: [
      segment: :id,
      chain: :id,
      first_sequence: :positive,
      last_sequence: :positive,
      row_count: :positive,
      previous_hash: :hash,
      last_hash: :digest,
      digest: :digest,
      at_us: :int
    ],
    witness: [
      part: :id,
      digest: :digest,
      witnessed_at_us: :int,
      signature: :signature,
      key_fingerprint: :digest,
      class: {:enum, [:operator, :independent]}
    ],
    witness_obligation: [
      part: :id,
      digest: :digest,
      state: {:enum, [:pending, :failed]},
      at_us: :int
    ]
  ]
  @record_kinds Keyword.keys(@records)

  @part {:struct, Part,
         [
           ref: :id,
           kind: {:enum, @record_kinds ++ [:segment, :statement]},
           digest: :digest,
           length: :positive,
           records: :positive
         ]}
  @inventory {:struct, Inventory,
              [
                subject: :id,
                schedule: :id,
                run: :id,
                captured_at_us: :int,
                more: :flag,
                amends: {:nullable, :digest},
                parts: {:list, @part, 0, @max_parts}
              ]}

  def profile, do: @profile

  def encode_inventory(%Inventory{} = inventory, bounds) do
    {:object, members} = write(@inventory, inventory)

    members = [{"v", {:integer, 1}}, {"profile", {:string, @profile}} | members]

    with {:ok, bytes} <- Shared.encode_object(Map.new(members), bounds),
         {:ok, ^inventory} <- decode_inventory(bytes, bounds) do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  end

  def decode_inventory(bytes, bounds) do
    with true <- content?(bytes, bounds),
         {:ok, fields} <- Shared.canonical_object(bytes, bounds),
         {{:integer, 1}, fields} <- Map.pop(fields, "v"),
         {{:string, @profile}, fields} <- Map.pop(fields, "profile"),
         {:ok, inventory} <- read(@inventory, {:object, Map.to_list(fields)}, bounds),
         true <- ascending?(inventory.parts),
         true <- Enum.all?(inventory.parts, &part?(&1, bounds)),
         true <- amendment?(inventory) do
      {:ok, inventory}
    else
      _ -> @invalid
    end
  end

  def encode_page(kind, records, bounds) do
    values =
      Enum.map(records, fn %Record{kind: ^kind, ref: ref, values: values} ->
        {:object, members} = write({:map, Keyword.fetch!(@records, kind)}, values)
        {:object, [{"ref", {:string, ref}} | members]}
      end)

    page = [
      {"v", {:integer, 1}},
      {"profile", {:string, @profile}},
      {"kind", {:string, Atom.to_string(kind)}},
      {"records", {:array, values}}
    ]

    with {:ok, bytes} <- Shared.encode_object(Map.new(page), bounds),
         {:ok, ^kind, ^records} <- decode_page(bytes, bounds) do
      {:ok, bytes}
    else
      _ -> @invalid
    end
  end

  def decode_page(bytes, bounds) do
    with true <- content?(bytes, bounds),
         {:ok, fields} <- Shared.canonical_object(bytes, bounds),
         true <- Shared.closed?(fields, ~w(v profile kind records)),
         %{"v" => {:integer, 1}, "profile" => {:string, @profile}} <- fields,
         {:ok, kind} <- read({:enum, @record_kinds}, Map.fetch!(fields, "kind"), bounds),
         {:ok, records} <-
           read({:list, {:record, kind}, 1, @max_records}, Map.fetch!(fields, "records"), bounds),
         true <- ascending?(records) do
      {:ok, kind, records}
    else
      _ -> @invalid
    end
  end

  defp content?(bytes, bounds),
    do: is_binary(bytes) and byte_size(bytes) in 1..bounds.content_bytes

  defp ascending?([%{ref: first} | [%{ref: second} | _] = rest]),
    do: first < second and ascending?(rest)

  defp ascending?(_), do: true

  defp part?(%Part{kind: :segment} = part, bounds),
    do: part.length <= bounds.archive_bytes and part.records <= bounds.chain_rows

  defp part?(%Part{kind: :statement} = part, bounds),
    do: part.length <= bounds.content_bytes and part.records == 1

  defp part?(part, bounds),
    do: part.length <= bounds.content_bytes and part.records <= @max_records

  defp amendment?(%Inventory{amends: nil}), do: true

  defp amendment?(%Inventory{more: more, parts: parts}),
    do: not more and parts != [] and Enum.all?(parts, &(&1.kind == :witness))

  defp read({:nullable, _type}, :null, _bounds), do: {:ok, nil}
  defp read({:nullable, type}, value, bounds), do: read(type, value, bounds)

  defp read({:enum, allowed}, {:string, text}, _bounds) do
    case Enum.find(allowed, &(Atom.to_string(&1) == text)) do
      nil -> @invalid
      atom -> {:ok, atom}
    end
  end

  defp read({:list, type, min, max}, {:array, items}, bounds)
       when length(items) >= min and length(items) <= max do
    Enum.reduce_while(Enum.reverse(items), {:ok, []}, fn item, {:ok, acc} ->
      case read(type, item, bounds) do
        {:ok, value} -> {:cont, {:ok, [value | acc]}}
        _ -> {:halt, @invalid}
      end
    end)
  end

  defp read({:struct, module, fields}, value, bounds) do
    with {:ok, map} <- read({:map, fields}, value, bounds), do: {:ok, build(module, map)}
  end

  defp read({:record, kind}, value, bounds) do
    with {:ok, map} <- read({:map, [{:ref, :id} | Keyword.fetch!(@records, kind)]}, value, bounds),
         {ref, values} = Map.pop!(map, :ref),
         true <- consistent?(kind, values) do
      {:ok, %Record{kind: kind, ref: ref, values: values}}
    else
      _ -> @invalid
    end
  end

  defp read({:map, fields}, value, bounds) do
    with {:ok, members} <- Shared.object(value, Enum.map(fields, &name/1)) do
      read_members(fields, members, bounds, %{})
    end
  end

  defp read(:until, :null, _bounds), do: {:ok, :unbounded}
  defp read(:until, value, bounds), do: read(:int, value, bounds)
  defp read(:flag, {:boolean, value}, _bounds), do: {:ok, value}
  defp read(:major, {:integer, value}, _bounds) when value in 1..3, do: {:ok, value}

  defp read(type, {:integer, value}, bounds) when type in [:int, :count, :positive] do
    minimum = Map.fetch!(%{int: -bounds.integer_magnitude, count: 0, positive: 1}, type)
    if value >= minimum and Shared.integer?(value, bounds), do: {:ok, value}, else: @invalid
  end

  defp read(:id, {:string, value}, bounds), do: check(Shared.identifier?(value, bounds), value)

  defp read(:version, {:string, value}, bounds),
    do: check(Shared.text?(value, bounds.object_version_bytes), value)

  defp read(:compact, {:string, value}, bounds),
    do: check(Shared.text?(value, bounds.anchor_bytes), value)

  defp read(:code, {:string, <<first, rest::binary>> = value}, _bounds) when first in ?a..?z,
    do: check(byte_size(rest) <= 63 and code?(rest), value)

  defp read(:digest, value, _bounds), do: Shared.decode_digest(value)
  defp read(:hash, value, _bounds), do: Shared.decode_bytes(value, 32, 32)
  defp read(:signature, value, _bounds), do: Shared.decode_bytes(value, 64, 64)

  defp read(:key, value, _bounds) do
    with {:ok, key} <- Shared.decode_bytes(value, 32, 65),
         do: check(byte_size(key) in [32, 65], key)
  end

  defp read(_type, _value, _bounds), do: @invalid

  defp read_members([], _members, _bounds, acc), do: {:ok, acc}

  defp read_members([{key, type} = field | rest], members, bounds, acc) do
    with {:ok, item} <- read(type, Map.fetch!(members, name(field)), bounds),
         do: read_members(rest, members, bounds, Map.put(acc, key, item))
  end

  defp check(true, value), do: {:ok, value}
  defp check(false, _value), do: @invalid

  defp code?(<<>>), do: true

  defp code?(<<byte, rest::binary>>) when byte in ?a..?z or byte in ?0..?9 or byte == ?_,
    do: code?(rest)

  defp code?(_), do: false

  # The expected-context structs carry bounds that never travel; the verifier supplies its own.
  defp build(module, map) when module in [ExpectedAnchor, ExpectedChain, ExpectedKeyTransition],
    do: struct!(module, Map.put(map, :bounds, %{}))

  defp build(module, map), do: struct!(module, map)

  defp consistent?(:decision, values),
    do:
      values.verdict == if(is_nil(values.reason), do: :allow, else: :deny) and
        is_nil(values.binding) == is_nil(values.binding_kind)

  defp consistent?(:revocation, values),
    do: values.target_kind == :issuer_key or is_nil(values.key_fingerprint)

  defp consistent?(:segment_context, values),
    do:
      length(values.keys) == length(values.transitions) + 1 and
        Enum.all?(values.keys, &key_width?(&1, values.major))

  defp consistent?(:key_transition, values), do: key_width?(values.next_key, values.major)

  defp consistent?(:removal, values),
    do: values.row_count == values.last_sequence - values.first_sequence + 1

  defp consistent?(_kind, _values), do: true

  defp key_width?(key, 3), do: byte_size(key.public_key) == 65
  defp key_width?(key, _major), do: byte_size(key.public_key) == 32

  defp write({:nullable, _type}, nil), do: :null
  defp write({:nullable, type}, value), do: write(type, value)
  defp write({:enum, _allowed}, value), do: {:string, Atom.to_string(value)}

  defp write({:list, type, _min, _max}, values),
    do: {:array, Enum.map(values, &write(type, &1))}

  defp write({:struct, _module, fields}, value), do: write({:map, fields}, value)

  defp write({:map, fields}, value) do
    {:object,
     Enum.map(fields, fn {key, type} = field ->
       {name(field), write(type, Map.fetch!(value, key))}
     end)}
  end

  defp write(:until, :unbounded), do: :null
  defp write(:flag, value), do: {:boolean, value}

  defp write(type, value) when type in [:int, :count, :positive, :major, :until],
    do: {:integer, value}

  defp write(type, value) when type in [:id, :version, :compact, :code], do: {:string, value}
  defp write(_bytes, value), do: Shared.encoded(value)

  defp name({key, _type}), do: Atom.to_string(key)
end
