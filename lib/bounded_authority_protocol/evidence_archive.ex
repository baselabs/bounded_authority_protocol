# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.EvidenceArchive do
  @moduledoc """
  Encodes and verifies signed evidence archives offline.

  An archive is a lineage of generations. Each generation is one inventory, signed with
  `BoundedAuthorityProtocol.ContentAssertion.V1`, and the parts it names. A recipient:

  1. verifies the inventory with `verify_generation/3` and a signer key obtained elsewhere;
  2. checks it against the last accepted generation with `verify_next/3`;
  3. measures every part it holds with `measure_part/2` and compares the set with `verify_parts/2`;
  4. reads record pages with `read_records/4` and verifies segments with `verify_segment/6`.

  Success proves what the signer declared at capture. It never proves that the signer declared
  everything it held, and it authorizes nothing. Every refusal is `{:error, :invalid}`.
  """

  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: ContentAssertion
  alias BoundedAuthorityProtocol.ContentAssertion.V1.Codec, as: AssertionCodec

  alias BoundedAuthorityProtocol.ContentAssertion.V1.{
    ContentAssertionFacts,
    ExpectedContentAssertion
  }

  alias BoundedAuthorityProtocol.Ed25519

  alias BoundedAuthorityProtocol.EvidenceArchive.{
    ChainPin,
    Codec,
    ExpectedGeneration,
    GenerationFacts,
    Inventory,
    Part,
    Record,
    SegmentFacts
  }

  alias BoundedAuthorityProtocol.{V1, V2, V3}

  alias BoundedAuthorityProtocol.V1.{
    ArchivedObject,
    Bounds,
    ExpectedAnchoredExport,
    ExpectedKeyTransition,
    HistoricalKeyChain,
    HistoricalPublicKey,
    Jwk
  }

  @invalid {:error, :invalid}
  @lineage_domain <<"BAP-EVIDENCE-ARCHIVE", 0, "LINEAGE", 0>>
  @witness_domain <<"BA-WITNESS", 0>>
  @max_transitions 256

  @doc """
  Returns the profile digest for the inventory's content assertion.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.profile_digest() |> byte_size()
      32
  """
  @spec profile_digest() :: <<_::256>>
  def profile_digest, do: :crypto.hash(:sha256, Codec.profile())

  @doc """
  Returns the content assertion `sub` for one subject and schedule.

  ## Examples

      iex> {:ok, sub} = BoundedAuthorityProtocol.EvidenceArchive.lineage_subject("s-1", "daily", %{})
      iex> byte_size(sub)
      43
  """
  @spec lineage_subject(binary(), binary(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def lineage_subject(subject, schedule, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- identifier?(subject, bounds) and identifier?(schedule, bounds) do
      {:ok, lineage(subject, schedule)}
    else
      _ -> @invalid
    end
  end

  @doc """
  Encodes one generation's inventory. Sign the result with a content assertion.

  ## Examples

      iex> inventory = %BoundedAuthorityProtocol.EvidenceArchive.Inventory{
      ...>   subject: "s-1", schedule: "daily", run: "run-1", captured_at_us: 1_800_000_000_000_000,
      ...>   more: false, amends: nil, parts: []
      ...> }
      iex> {:ok, bytes} = BoundedAuthorityProtocol.EvidenceArchive.encode_inventory(inventory, %{})
      iex> BoundedAuthorityProtocol.EvidenceArchive.decode_inventory(bytes, %{}) == {:ok, inventory}
      true
  """
  @spec encode_inventory(Inventory.t(), Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def encode_inventory(inventory, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), do: Codec.encode_inventory(inventory, bounds)
  rescue
    _ -> @invalid
  end

  @doc """
  Decodes closed, canonical inventory bytes without checking a signature.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.decode_inventory("{}", %{})
      {:error, :invalid}
  """
  @spec decode_inventory(binary(), Bounds.t() | map()) ::
          {:ok, Inventory.t()} | {:error, :invalid}
  def decode_inventory(bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), do: Codec.decode_inventory(bytes, bounds)
  end

  @doc """
  Encodes one page of 1 to 256 records of one kind, in ascending `ref` order.

  ## Examples

      iex> record = %BoundedAuthorityProtocol.EvidenceArchive.Record{
      ...>   kind: :outcome, ref: "o-1",
      ...>   values: %{decision: "d-1", state: :completed, effect: :confirmed, at_us: 1}
      ...> }
      iex> {:ok, page} = BoundedAuthorityProtocol.EvidenceArchive.encode_records(:outcome, [record], %{})
      iex> is_binary(page)
      true
  """
  @spec encode_records(Record.kind(), [Record.t()], Bounds.t() | map()) ::
          {:ok, binary()} | {:error, :invalid}
  def encode_records(kind, records, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits), do: Codec.encode_page(kind, records, bounds)
  rescue
    _ -> @invalid
  end

  @doc """
  Returns the digest and length of a part held as a list of nonempty chunks.

  ## Examples

      iex> {:ok, {digest, 3}} = BoundedAuthorityProtocol.EvidenceArchive.measure_part(["ab", "c"], %{})
      iex> digest == :crypto.hash(:sha256, "abc")
      true
  """
  @spec measure_part([binary()], Bounds.t() | map()) ::
          {:ok, {<<_::256>>, pos_integer()}} | {:error, :invalid}
  def measure_part(chunks, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         do: measure(chunks, bounds, 0, 0, :crypto.hash_init(:sha256))
  end

  @doc """
  Verifies an inventory and its content assertion against the caller's expected context.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.verify_generation("{}", "", nil)
      {:error, :invalid}
  """
  @spec verify_generation(binary(), binary(), ExpectedGeneration.t()) ::
          {:ok, GenerationFacts.t()} | {:error, :invalid}
  def verify_generation(bytes, assertion, %ExpectedGeneration{} = expected) do
    with {:ok, bounds} <- Bounds.coerce(expected.bounds),
         {:ok, inventory} <- Codec.decode_inventory(bytes, bounds),
         true <- inventory.subject === expected.subject,
         true <- inventory.schedule === expected.schedule,
         {:ok, content_digest} <- ContentAssertion.content_digest(bytes, bounds),
         {:ok, mode, now} <- assertion_time(expected.time, assertion, bounds),
         {:ok, facts} <-
           ContentAssertion.verify_assertion(assertion, %ExpectedContentAssertion{
             attestor: expected.signer,
             issuer: expected.issuer,
             audience: expected.audience,
             subject: lineage(inventory.subject, inventory.schedule),
             profile: Codec.profile(),
             profile_digest: profile_digest(),
             content_digest: content_digest,
             now: now,
             bounds: bounds
           }) do
      {:ok,
       %GenerationFacts{
         version: 1,
         inventory: inventory,
         assertion: facts,
         time: mode,
         history_from: facts.gen,
         run_state: run_state(inventory, :unknown),
         last_captured_at_us: inventory.captured_at_us,
         trust: :not_evaluated
       }}
    else
      _ -> @invalid
    end
  end

  def verify_generation(_bytes, _assertion, _expected), do: @invalid

  @doc """
  Checks that one verified generation directly follows another.

  Returns the later facts with the earlier `history_from`. Retain them as the next checkpoint.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.verify_next(nil, nil, %{})
      {:error, :invalid}
  """
  @spec verify_next(GenerationFacts.t(), GenerationFacts.t(), Bounds.t() | map()) ::
          {:ok, GenerationFacts.t()} | {:error, :invalid}
  def verify_next(
        %GenerationFacts{assertion: %ContentAssertionFacts{}} = previous,
        %GenerationFacts{inventory: %Inventory{} = inventory} = next,
        limits
      ) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         :ok <- AssertionCodec.facts_successor(previous.assertion, next.assertion, bounds),
         true <- continues?(inventory, previous) do
      {:ok,
       %{
         next
         | history_from: previous.history_from,
           run_state: run_state(inventory, previous.run_state),
           last_captured_at_us: max(previous.last_captured_at_us, inventory.captured_at_us)
       }}
    else
      _ -> @invalid
    end
  end

  def verify_next(_previous, _next, _limits), do: @invalid

  @doc """
  Checks that the held parts are exactly the declared parts.

  `held` lists `{ref, {digest, length}}` for every part, in any order, from `measure_part/2`.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.verify_parts(nil, [])
      {:error, :invalid}
  """
  @spec verify_parts(GenerationFacts.t(), [{binary(), {<<_::256>>, pos_integer()}}]) ::
          :ok | {:error, :invalid}
  def verify_parts(%GenerationFacts{inventory: %Inventory{parts: parts}}, held)
      when is_list(held) do
    if Enum.sort(held) === Enum.map(parts, &{&1.ref, {&1.digest, &1.length}}),
      do: :ok,
      else: @invalid
  end

  def verify_parts(_facts, _held), do: @invalid

  @doc """
  Checks one record page against the verified inventory and returns its typed records.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.read_records(nil, "p-1", "{}", %{})
      {:error, :invalid}
  """
  @spec read_records(GenerationFacts.t(), binary(), binary(), Bounds.t() | map()) ::
          {:ok, [Record.t()]} | {:error, :invalid}
  def read_records(%GenerationFacts{inventory: %Inventory{parts: parts}}, ref, bytes, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         {:ok, part} <- held_part(parts, ref, [bytes], bounds),
         {:ok, kind, records} <- Codec.decode_page(bytes, bounds),
         true <- kind == part.kind and length(records) == part.records,
         true <- Enum.all?(records, &agrees?(&1, parts)) do
      {:ok, records}
    else
      _ -> @invalid
    end
  end

  def read_records(_facts, _ref, _bytes, _limits), do: @invalid

  @doc """
  Verifies one segment with its context record and the caller's pinned chain keys.

  `transitions` is the ordered list of verified `:key_transition` records that leads from a pin to
  the segment's first key, or `[]`. A supplied list that does not lead there refuses the segment.
  The context's object version is the authority's source version, not the held copy's version.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.verify_segment(nil, [], nil, [], [], %{})
      {:error, :invalid}
  """
  @spec verify_segment(
          GenerationFacts.t(),
          [binary()],
          Record.t(),
          [ChainPin.t()],
          [Record.t()],
          Bounds.t() | map()
        ) :: {:ok, SegmentFacts.t()} | {:error, :invalid}
  def verify_segment(
        %GenerationFacts{inventory: %Inventory{parts: parts}},
        chunks,
        %Record{kind: :segment_context, values: context} = record,
        pins,
        transitions,
        limits
      )
      when is_list(pins) and is_list(transitions) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- Enum.all?([record | transitions], &well_formed?(&1, bounds)),
         true <- Enum.all?(pins, &pin?/1),
         {:ok, %Part{kind: :segment} = part} <-
           held_part(parts, context.segment, chunks, bounds),
         {:ok, keys} <- trusted_keys(context.keys, context, pins),
         {:ok, export} <- verify_export(context, keys, part, chunks, bounds),
         true <- export.row_count == part.records,
         {:ok, start_key} <- start_key(context, pins, transitions, bounds) do
      {:ok, %SegmentFacts{export: export, start_key: start_key, trust: :not_evaluated}}
    else
      _ -> @invalid
    end
  end

  def verify_segment(_facts, _chunks, _context, _pins, _transitions, _limits), do: @invalid

  @doc """
  Verifies one witness receipt for an expected part digest under a pinned Ed25519 witness key.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.verify_witness(nil, <<1::256>>, <<1::256>>, %{})
      {:error, :invalid}
  """
  @spec verify_witness(Record.t(), <<_::256>>, <<_::256>>, Bounds.t() | map()) ::
          :ok | {:error, :invalid}
  def verify_witness(%Record{kind: :witness, values: values} = record, digest, public_key, limits) do
    with {:ok, bounds} <- Bounds.coerce(limits),
         true <- well_formed?(record, bounds),
         true <- values.digest === digest,
         {:ok, fingerprint} <- Jwk.public_key_thumbprint_raw(public_key, bounds),
         true <- fingerprint === values.key_fingerprint,
         true <- Ed25519.verify_strict(witness_message(values), values.signature, public_key) do
      :ok
    else
      _ -> @invalid
    end
  end

  def verify_witness(_record, _digest, _public_key, _limits), do: @invalid

  @doc """
  Checks an amendment against the capture it amends and returns its witness records.

  `pages` lists `{ref, bytes}` for every part of the amendment, in inventory order. Verify each
  returned receipt with `verify_witness/4`.

  ## Examples

      iex> BoundedAuthorityProtocol.EvidenceArchive.verify_amendment(nil, nil, [], %{})
      {:error, :invalid}
  """
  @spec verify_amendment(
          GenerationFacts.t(),
          GenerationFacts.t(),
          [{binary(), binary()}],
          Bounds.t() | map()
        ) :: {:ok, [Record.t()]} | {:error, :invalid}
  def verify_amendment(
        %GenerationFacts{inventory: %Inventory{amends: nil} = capture} = original,
        %GenerationFacts{inventory: %Inventory{} = amendment} = facts,
        pages,
        limits
      )
      when is_list(pages) do
    with true <- amendment.amends === original.assertion.digest,
         true <- original.assertion.sub === facts.assertion.sub,
         true <- original.assertion.gen < facts.assertion.gen,
         true <- amendment.run === capture.run,
         true <- amendment.captured_at_us === capture.captured_at_us,
         true <- Enum.map(amendment.parts, & &1.ref) === Enum.map(pages, &elem(&1, 0)),
         {:ok, records} <- read_pages(facts, pages, limits),
         true <- Enum.all?(records, &witnesses?(&1, capture.parts)) do
      {:ok, records}
    else
      _ -> @invalid
    end
  end

  def verify_amendment(_original, _amendment, _pages, _limits), do: @invalid

  defp identifier?(value, bounds),
    do: BoundedAuthorityProtocol.ApprovalDocument.Codec.identifier?(value, bounds)

  # Records can be hand built, so check them against the page schema before use.
  defp well_formed?(%Record{kind: kind} = record, bounds),
    do: match?({:ok, _}, encode_records(kind, [record], bounds))

  defp well_formed?(_record, _bounds), do: false

  defp pin?(%ChainPin{key: %HistoricalPublicKey{valid_from: from, valid_before: before}}),
    do: is_integer(from) and (is_integer(before) or before === :unbounded)

  defp pin?(_pin), do: false

  defp lineage(subject, schedule) do
    framed = [@lineage_domain, framed(subject), framed(schedule)]
    Base.url_encode64(:crypto.hash(:sha256, framed), padding: false)
  end

  defp framed(value), do: [<<byte_size(value)::64>>, value]

  defp assertion_time({:at, now}, _assertion, _bounds), do: {:ok, :at, now}

  defp assertion_time(:asserted, assertion, bounds) do
    with {:ok, decoded} <- ContentAssertion.decode_assertion(assertion, bounds),
         do: {:ok, :asserted, decoded.nbf}
  end

  defp assertion_time(_time, _assertion, _bounds), do: @invalid

  defp run_state(%Inventory{amends: nil, more: true, run: run}, _previous), do: {:open, run}
  defp run_state(%Inventory{amends: nil, run: run}, _previous), do: {:closed, run}
  defp run_state(_amendment, previous), do: previous

  defp continues?(%Inventory{amends: nil} = inventory, previous) do
    inventory.captured_at_us >= previous.last_captured_at_us and
      case previous.run_state do
        {:open, run} -> inventory.run === run
        {:closed, run} -> inventory.run !== run
        :unknown -> true
      end
  end

  defp continues?(_amendment, _previous), do: true

  defp measure([], _bounds, _count, 0, _hash), do: @invalid

  defp measure([], _bounds, _count, size, hash),
    do: {:ok, {:crypto.hash_final(hash), size}}

  defp measure([chunk | rest], bounds, count, size, hash)
       when is_binary(chunk) and chunk != "" and count < bounds.archive_chunks and
              size + byte_size(chunk) <= bounds.archive_bytes,
       do:
         measure(
           rest,
           bounds,
           count + 1,
           size + byte_size(chunk),
           :crypto.hash_update(hash, chunk)
         )

  defp measure(_chunks, _bounds, _count, _size, _hash), do: @invalid

  defp held_part(parts, ref, chunks, bounds) do
    with %Part{digest: digest, length: length} = part <- Enum.find(parts, &(&1.ref === ref)),
         {:ok, {^digest, ^length}} <- measure(chunks, bounds, 0, 0, :crypto.hash_init(:sha256)) do
      {:ok, part}
    else
      _ -> @invalid
    end
  end

  # A reference outside this inventory stays unresolved. One inside it must agree.
  defp agrees?(%Record{kind: :segment_context, values: values}, parts),
    do: names_segment?(parts, values.segment, nil)

  defp agrees?(%Record{kind: :removal, values: values}, parts),
    do: names_segment?(parts, values.segment, values.digest)

  defp agrees?(%Record{kind: kind, values: values}, parts)
       when kind in [:witness, :witness_obligation] do
    case Enum.find(parts, &(&1.ref === values.part)) do
      nil -> true
      part -> part.digest === values.digest
    end
  end

  defp agrees?(_record, _parts), do: true

  defp names_segment?(parts, ref, digest) do
    case Enum.find(parts, &(&1.ref === ref)) do
      nil -> true
      part -> part.kind == :segment and digest in [nil, part.digest]
    end
  end

  defp witnesses?(%Record{values: %{part: ref, digest: digest}}, parts),
    do: Enum.any?(parts, &(&1.ref === ref and &1.digest === digest))

  defp read_pages(facts, pages, limits) do
    Enum.reduce_while(pages, {:ok, []}, fn {ref, bytes}, {:ok, acc} ->
      case read_records(facts, ref, bytes, limits) do
        {:ok, records} -> {:cont, {:ok, acc ++ records}}
        _ -> {:halt, @invalid}
      end
    end)
  end

  # The archive declares its own key windows. A pin on the same key limits them to the caller's.
  defp trusted_keys(keys, %{major: major, unit: unit}, pins) do
    named = Enum.filter(pins, &(&1.major === major and names_key?(&1, keys)))

    if Enum.all?(named, &(&1.unit === unit)),
      do: {:ok, Enum.map(keys, &narrow(&1, named))},
      else: @invalid
  end

  defp names_key?(pin, keys), do: Enum.any?(keys, &same_key?(pin.key, &1))

  defp narrow(key, []), do: key

  defp narrow(key, [%ChainPin{key: pinned} | rest]) do
    if same_key?(pinned, key) do
      from = max(key.valid_from, pinned.valid_from)
      before = earlier(key.valid_before, pinned.valid_before)
      narrow(%{key | valid_from: from, valid_before: before}, rest)
    else
      narrow(key, rest)
    end
  end

  defp earlier(:unbounded, before), do: before
  defp earlier(before, :unbounded), do: before
  defp earlier(one, other), do: min(one, other)

  defp verify_export(context, keys, part, chunks, bounds) do
    archived = %ArchivedObject{chunks: chunks, version: context.object_version}
    keys = %HistoricalKeyChain{keys: keys}

    expected = %ExpectedAnchoredExport{
      chain: context.chain,
      start_anchor: context.start_anchor,
      transitions: context.transitions,
      end_anchor: context.end_anchor,
      digest: part.digest,
      object_version: context.object_version,
      bounds: bounds
    }

    case context.major do
      1 -> V1.verify_anchored_export(archived, keys, expected)
      2 -> V2.verify_anchored_export(archived, keys, expected)
      3 -> V3.verify_anchored_export(archived, keys, expected)
    end
  end

  defp start_key(%{keys: [first | _]} = context, pins, [], _bounds) do
    if Enum.any?(pins, &(same_key?(&1.key, first) and &1.major === context.major)),
      do: {:ok, :pinned},
      else: {:ok, :vouched}
  end

  defp start_key(%{keys: [first | _]} = context, pins, transitions, bounds)
       when length(transitions) <= @max_transitions do
    if Enum.any?(pins, &succeeds?(&1, pins, transitions, first, context, bounds)),
      do: {:ok, :succeeded},
      else: @invalid
  end

  defp start_key(_context, _pins, _transitions, _bounds), do: @invalid

  defp succeeds?(%ChainPin{} = pin, pins, transitions, first, context, bounds) do
    with true <- pin.major === context.major and pin.unit === context.unit,
         {:ok, [start]} <- trusted_keys([pin.key], pin, pins),
         {:ok, key, effective_at} <- walk(transitions, pin, pins, start, nil, bounds) do
      same_key?(key, first) and context.start_anchor.anchored_at >= effective_at
    else
      _ -> false
    end
  end

  defp walk([], _pin, _pins, key, effective_at, _bounds), do: {:ok, key, effective_at}

  defp walk(
         [%Record{kind: :key_transition, values: values} | rest],
         pin,
         pins,
         key,
         previous_at,
         bounds
       ) do
    with true <- values.major === pin.major and values.unit === pin.unit,
         {:ok, [next]} <- trusted_keys([values.next_key], pin, pins),
         {:ok, parsed} <- parse_transition(pin.major, values.compact, bounds),
         true <- is_nil(previous_at) or parsed.effective_at >= previous_at,
         {:ok, _facts} <-
           verify_transition(
             pin.major,
             values.compact,
             key,
             next,
             %ExpectedKeyTransition{
               transition_id: parsed.transition_id,
               chain_id: pin.chain,
               effective_at: parsed.effective_at,
               current_key_id: key.key_id,
               current_key_fingerprint: parsed.current_key_fingerprint,
               next_key_id: next.key_id,
               next_key_fingerprint: parsed.next_key_fingerprint,
               bounds: bounds
             }
           ) do
      walk(rest, pin, pins, next, parsed.effective_at, bounds)
    end
  end

  defp walk(_transitions, _pin, _pins, _key, _effective_at, _bounds), do: @invalid

  defp parse_transition(1, compact, bounds), do: V1.KeyTransitionCodec.parse(compact, bounds)
  defp parse_transition(2, compact, bounds), do: V2.KeyTransitionCodec.parse(compact, bounds)
  defp parse_transition(3, compact, bounds), do: V3.KeyTransitionCodec.parse(compact, bounds)

  defp verify_transition(1, compact, key, next, expected),
    do: V1.verify_key_transition(compact, key, next, expected)

  defp verify_transition(2, compact, key, next, expected),
    do: V2.verify_key_transition(compact, key, next, expected)

  defp verify_transition(3, compact, key, next, expected),
    do: V3.verify_key_transition(compact, key, next, expected)

  defp same_key?(one, other),
    do: one.key_id === other.key_id and one.public_key === other.public_key

  defp witness_message(values) do
    hex = Base.encode16(values.digest, case: :lower)
    <<@witness_domain::binary, hex::binary, values.witnessed_at_us::signed-big-64>>
  end
end
