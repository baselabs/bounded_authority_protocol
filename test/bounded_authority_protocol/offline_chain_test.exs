defmodule BoundedAuthorityProtocol.OfflineChainTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.V1

  alias BoundedAuthorityProtocol.V1.{
    AnchoredExportFacts,
    AnchoredExportInput,
    ArchivedObject,
    BoundaryAnchor,
    ChainInput,
    ConsumptionEntry,
    ExpectedAnchor,
    ExpectedAnchoredExport,
    ExpectedChain,
    ExpectedExport,
    ExpectedKeyTransition,
    HistoricalKeyChain,
    HistoricalPublicKey,
    Jwk,
    KeyTransition
  }

  @zero_hash <<0::256>>

  defp archive(context) do
    {:ok, encoded} = V1.encode_offline_anchored_export(context.input, context.expected_export)

    expected = %ExpectedAnchoredExport{
      chain: context.chain,
      start_anchor: context.start_expected,
      transitions: [context.transition_expected],
      end_anchor: context.end_expected,
      digest: encoded.digest,
      object_version: "object",
      bounds: %{}
    }

    {%ArchivedObject{chunks: encoded.chunks, version: "object"}, expected}
  end

  test "mixed rows retain exact markers and verify across a real key rollover" do
    context = rollover_context()

    assert {:ok, _facts, 1} =
             V1.check_offline_chain(%ChainInput{rows: context.input.rows}, context.chain)

    assert {:error, :invalid} =
             V1.check_chain(%ChainInput{rows: context.input.rows}, context.chain)

    assert {:error, :invalid} = V1.encode_anchored_export(context.input, context.expected_export)
    {archived, expected} = archive(context)

    chunks =
      archived.chunks |> IO.iodata_to_binary() |> :binary.bin_to_list() |> one_byte_chunks()

    assert {:ok, %AnchoredExportFacts{transition_count: 1}, 1} =
             V1.verify_offline_anchored_export(
               %{archived | chunks: chunks},
               context.key_chain,
               expected
             )

    assert {:ok, _facts, 1} = V1.count_offline_entries(archived, context.key_chain, %{})
    assert {:error, :invalid} = V1.verify_anchored_export(archived, context.key_chain, expected)
  end

  test "unmarked archives have identical facts under both explicit routes" do
    context = rollover_context(false)
    {archived, expected} = archive(context)
    assert {:ok, facts} = V1.verify_anchored_export(archived, context.key_chain, expected)

    assert {:ok, ^facts, 0} =
             V1.verify_offline_anchored_export(archived, context.key_chain, expected)

    assert {:ok, ^facts, 0} = V1.count_offline_entries(archived, context.key_chain, %{})
    assert {:ok, ordinary} = V1.encode_anchored_export(context.input, context.expected_export)
    assert ordinary.chunks == archived.chunks
  end

  test "false, nonboolean and removed markers cannot satisfy authenticated links" do
    context = rollover_context()
    [row, second] = context.input.rows

    for changed <- [
          String.replace(row, "true", "false"),
          String.replace(row, "true", "1"),
          String.replace(row, ~s(,"offline":true), ""),
          " " <> row
        ] do
      assert {:error, :invalid} =
               V1.check_offline_chain(%ChainInput{rows: [changed, second]}, context.chain)

      assert {:error, :invalid} =
               V1.encode_offline_anchored_export(
                 %{context.input | rows: [changed, second]},
                 context.expected_export
               )
    end

    {archived, expected} = archive(context)
    bytes = IO.iodata_to_binary(archived.chunks) |> String.replace(~s(,"offline":true), "")
    changed = %{archived | chunks: [bytes]}

    assert {:error, :invalid} =
             V1.verify_offline_anchored_export(changed, context.key_chain, %{
               expected
               | digest: :crypto.hash(:sha256, bytes)
             })
  end

  test "counting requires supplied authentic anchor keys and respects limits" do
    context = rollover_context()
    {archived, _expected} = archive(context)
    {wrong, _private} = :crypto.generate_key(:eddsa, :ed25519)

    keys = %{
      context.key_chain
      | keys: [%{hd(context.key_chain.keys) | public_key: wrong} | tl(context.key_chain.keys)]
    }

    assert {:error, :invalid} = V1.count_offline_entries(archived, keys, %{})

    assert {:error, :invalid} =
             V1.count_offline_entries(archived, context.key_chain, %{archive_bytes: 1})

    for {path, digest} <- :json.decode(File.read!("test_support/frozen_corpus_indexes.json")) do
      assert Base.encode16(:crypto.hash(:sha256, File.read!(path)), case: :lower) == digest
    end
  end

  defp rollover_context(marked \\ true) do
    {current_public, current_private} = :crypto.generate_key(:eddsa, :ed25519)
    {next_public, next_private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, current_fingerprint} = Jwk.public_key_thumbprint_raw(current_public, %{})
    {:ok, next_fingerprint} = Jwk.public_key_thumbprint_raw(next_public, %{})
    {rows, chain} = rows_and_chain(marked)

    start_anchor =
      anchor("urn:example:anchor:start", 1999, 0, @zero_hash, "archive-key-a", current_public)

    end_anchor =
      anchor(
        "urn:example:anchor:end",
        2001,
        chain.last_sequence,
        chain.last_hash,
        "archive-key-b",
        next_public
      )

    transition = %KeyTransition{
      transition_id: "urn:example:transition:a-b",
      chain_id: chain.chain_id,
      effective_at: 2000,
      current_key_id: "archive-key-a",
      current_public_key: current_public,
      next_key_id: "archive-key-b",
      next_public_key: next_public
    }

    start_expected = expected_anchor(start_anchor, current_fingerprint)
    end_expected = expected_anchor(end_anchor, next_fingerprint)

    transition_expected = %ExpectedKeyTransition{
      transition_id: transition.transition_id,
      chain_id: transition.chain_id,
      effective_at: transition.effective_at,
      current_key_id: transition.current_key_id,
      current_key_fingerprint: current_fingerprint,
      next_key_id: transition.next_key_id,
      next_key_fingerprint: next_fingerprint,
      bounds: %{}
    }

    input = %AnchoredExportInput{
      rows: rows,
      start_anchor: sign_anchor(start_anchor, current_private),
      transitions: [sign_transition(transition, current_private)],
      end_anchor: sign_anchor(end_anchor, next_private)
    }

    expected_export = %ExpectedExport{
      chain: chain,
      start_anchor: start_expected,
      transitions: [transition_expected],
      end_anchor: end_expected,
      bounds: %{}
    }

    key_chain = %HistoricalKeyChain{
      keys: [
        %HistoricalPublicKey{
          key_id: "archive-key-a",
          public_key: current_public,
          valid_from: 1000,
          valid_before: 3000
        },
        %HistoricalPublicKey{
          key_id: "archive-key-b",
          public_key: next_public,
          valid_from: 1500,
          valid_before: :unbounded
        }
      ]
    }

    %{
      input: input,
      expected_export: expected_export,
      chain: chain,
      start_anchor: start_anchor,
      transition: transition,
      end_anchor: end_anchor,
      start_expected: start_expected,
      transition_expected: transition_expected,
      end_expected: end_expected,
      key_chain: key_chain,
      current_private: current_private,
      next_private: next_private
    }
  end

  defp rows_and_chain(marked) do
    first_entry = %ConsumptionEntry{
      chain_id: "urn:example:chain",
      sequence: 1,
      previous_hash: @zero_hash,
      commitment: :crypto.hash(:sha256, "commitment-a")
    }

    {:ok, first} =
      if marked,
        do: V1.encode_offline_consumption_entry(first_entry, %{}),
        else: V1.encode_consumption_entry(first_entry, %{})

    second_entry = %ConsumptionEntry{
      chain_id: "urn:example:chain",
      sequence: 2,
      previous_hash: first.hash,
      commitment: :crypto.hash(:sha256, "commitment-b")
    }

    {:ok, second} = V1.encode_consumption_entry(second_entry, %{})

    chain = %ExpectedChain{
      chain_id: "urn:example:chain",
      first_sequence: 1,
      last_sequence: 2,
      row_count: 2,
      previous_hash: @zero_hash,
      last_hash: second.hash,
      bounds: %{}
    }

    {[first.bytes, second.bytes], chain}
  end

  defp anchor(anchor_id, anchored_at, sequence, chain_hash, key_id, public_key) do
    %BoundaryAnchor{
      anchor_id: anchor_id,
      anchored_at: anchored_at,
      chain_id: "urn:example:chain",
      sequence: sequence,
      chain_hash: chain_hash,
      key_id: key_id,
      public_key: public_key
    }
  end

  defp expected_anchor(anchor, fingerprint) do
    %ExpectedAnchor{
      anchor_id: anchor.anchor_id,
      anchored_at: anchor.anchored_at,
      chain_id: anchor.chain_id,
      sequence: anchor.sequence,
      chain_hash: anchor.chain_hash,
      key_id: anchor.key_id,
      key_fingerprint: fingerprint,
      bounds: %{}
    }
  end

  defp sign_anchor(anchor, private_key) do
    {:ok, input} = V1.boundary_anchor_signing_input(anchor, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [private_key, :ed25519])
    {:ok, compact} = V1.assemble_compact(input, signature)
    compact
  end

  defp sign_transition(transition, private_key) do
    {:ok, input} = V1.key_transition_signing_input(transition, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [private_key, :ed25519])
    {:ok, compact} = V1.assemble_compact(input, signature)
    compact
  end

  defp one_byte_chunks(bytes), do: one_byte_chunks(bytes, [])
  defp one_byte_chunks([], accumulator), do: Enum.reverse(accumulator)

  defp one_byte_chunks([byte | rest], accumulator),
    do: one_byte_chunks(rest, [<<byte>> | accumulator])
end
