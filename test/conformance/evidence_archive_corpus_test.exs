# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.Conformance.EvidenceArchiveCorpusTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.{Es256, EvidenceArchive}

  alias BoundedAuthorityProtocol.EvidenceArchive.{
    ChainPin,
    ExpectedGeneration,
    GenerationFacts,
    Part,
    Record
  }

  alias BoundedAuthorityProtocol.{V1, V2, V3}

  @root "priv/conformance/application-profiles/evidence-archive"
  @external_resource Path.join(@root, "cases.json")
  @corpus @root |> Path.join("cases.json") |> File.read!() |> Jason.decode!()
  @digests ~w(request binding proof commitment key_fingerprint digest previous_hash last_hash
    chain_hash current_key_fingerprint next_key_fingerprint public_key signature)

  # Field names decode to existing atoms, so every module that declares them loads first.
  setup_all do
    Code.ensure_all_loaded!([
      EvidenceArchive,
      EvidenceArchive.Codec,
      V1.ExpectedAnchor,
      V1.ExpectedChain,
      V1.ExpectedKeyTransition
    ])
  end

  test "the index names the exact corpus bytes" do
    index = @root |> Path.join("index.json") |> File.read!() |> Jason.decode!()
    [file] = index["files"]
    bytes = File.read!(Path.join(@root, "cases.json"))
    assert file["sha256"] == Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)
    assert index["case_count"] == length(@corpus["cases"])
  end

  for operation <- ~w(generation next parts records segment witness amendment) do
    test "#{operation} cases match their verdicts" do
      cases = Enum.filter(@corpus["cases"], &(&1["operation"] == unquote(operation)))
      assert Enum.any?(cases, &(&1["expected"] == "valid"))
      assert Enum.any?(cases, &(&1["expected"] == "invalid"))
      for row <- cases, do: check(unquote(operation), row)
    end
  end

  defp check("generation", row) do
    source = @corpus["generations"][row["generation"]]
    bytes = raw(row["inventory"] || source["inventory"])
    result = verify(source, bytes, row["expected_changes"] || %{})

    if row["expected"] == "valid" do
      assert {:ok, %GenerationFacts{} = facts} = result, row["id"]
      assert facts.trust == :not_evaluated
      assert facts.assertion.digest == raw(source["digest"])
      assert facts.history_from == facts.assertion.gen
      assert EvidenceArchive.encode_inventory(facts.inventory, %{}) == {:ok, bytes}, row["id"]
    else
      assert result == {:error, :invalid}, row["id"]
    end
  end

  defp check("next", row) do
    [first | rest] = Enum.map(row["generations"], &facts/1)

    result =
      Enum.reduce_while(rest, {:ok, first}, fn next, {:ok, previous} ->
        case EvidenceArchive.verify_next(previous, next, %{}) do
          {:ok, facts} -> {:cont, {:ok, facts}}
          error -> {:halt, error}
        end
      end)

    if row["expected"] == "valid" do
      assert {:ok, last} = result, row["id"]
      assert last.history_from == first.assertion.gen
      assert last.assertion == List.last(rest).assertion
    else
      assert result == {:error, :invalid}, row["id"]
    end
  end

  defp check("parts", row) do
    held = Enum.map(row["held"], &{&1["ref"], {raw(&1["digest"]), &1["length"]}})
    verdict(row, EvidenceArchive.verify_parts(facts(row["generation"]), held), :ok)
  end

  defp check("records", row) do
    page = raw(row["page"])
    result = EvidenceArchive.read_records(facts(row["generation"]), row["ref"], page, %{})

    if row["expected"] == "valid" do
      kind = page |> Jason.decode!() |> Map.fetch!("kind") |> String.to_existing_atom()
      records = Enum.map(row["records"], &record(kind, &1))
      assert result == {:ok, records}, row["id"]
      assert EvidenceArchive.encode_records(kind, records, %{}) == {:ok, page}, row["id"]
    else
      assert result == {:error, :invalid}, row["id"]
    end
  end

  defp check("segment", row) do
    result = segment(row)

    if row["expected"] == "valid" do
      assert {:ok, facts} = result, row["id"]
      assert Atom.to_string(facts.start_key) == row["start_key"], row["id"]
      assert facts.export.chain_id == row["context"]["chain"]["chain_id"]
    else
      assert result == {:error, :invalid}, row["id"]
    end
  end

  defp check("witness", row) do
    record = record(:witness, row["record"])

    result =
      EvidenceArchive.verify_witness(record, raw(row["digest"]), raw(row["public_key"]), %{})

    verdict(row, result, :ok)
  end

  defp check("amendment", row) do
    [original, amendment] = Enum.map(row["generations"], &facts/1)
    pages = Enum.map(row["pages"], &{&1["ref"], raw(&1["page"])})
    result = EvidenceArchive.verify_amendment(original, amendment, pages, %{})

    if row["expected"] == "valid" do
      assert {:ok, records} = result, row["id"]
      assert length(records) == length(pages)
    else
      assert result == {:error, :invalid}, row["id"]
    end
  end

  test "a record can name a part that the inventory does not carry" do
    full = facts("full")

    for kind <- [:removal, :segment_context] do
      row = Enum.find(@corpus["cases"], &(&1["id"] == "records/p-#{kind}"))
      alone = Enum.filter(full.inventory.parts, &(&1.kind == kind))
      facts = %{full | inventory: %{full.inventory | parts: alone}}
      page = raw(row["page"])

      assert {:ok, [%Record{kind: ^kind} | _]} =
               EvidenceArchive.read_records(facts, row["ref"], page, %{})
    end
  end

  test "malformed caller input refuses without raising" do
    invalid = {:error, :invalid}
    full = facts("full")
    row = Enum.find(@corpus["cases"], &(&1["id"] == "segment/succeeded"))
    witness = Enum.find(@corpus["cases"], &(&1["id"] == "witness/valid"))
    record = record(:witness, witness["record"])
    source = @corpus["generations"]["full"]
    expected = expected(source["expected"])

    assert EvidenceArchive.encode_inventory(nil, %{}) == invalid
    assert EvidenceArchive.encode_inventory(%{full.inventory | parts: [nil]}, %{}) == invalid
    assert EvidenceArchive.encode_inventory(%{full.inventory | run: ""}, %{}) == invalid
    assert EvidenceArchive.encode_records(:outcome, [record], %{}) == invalid
    assert EvidenceArchive.encode_records(:witness, [record, record], %{}) == invalid
    assert EvidenceArchive.decode_inventory(nil, %{}) == invalid
    assert EvidenceArchive.lineage_subject("", "s", %{}) == invalid

    for chunks <- [[], [""], ["a", nil], nil, ["a" | "b"]],
        do: assert(EvidenceArchive.measure_part(chunks, %{}) == invalid)

    assert EvidenceArchive.measure_part(["ab"], %{archive_bytes: 1}) == invalid
    assert EvidenceArchive.measure_part(["a", "b"], %{archive_chunks: 1}) == invalid

    assert EvidenceArchive.verify_generation(
             raw(source["inventory"]),
             source["assertion"],
             %{expected | time: :now}
           ) == invalid

    assert EvidenceArchive.verify_generation(
             raw(source["inventory"]),
             "a.b.c",
             %{expected | time: :asserted}
           ) == invalid

    broken = %{record | values: Map.delete(record.values, :digest)}
    assert EvidenceArchive.verify_witness(broken, <<1::256>>, <<1::256>>, %{}) == invalid
    assert segment(row, transitions: [nil]) == invalid
    assert segment(row, transitions: [record]) == invalid
    assert segment(row, pins: [nil]) == invalid
    [pin | _] = Enum.map(row["pins"], &pin/1)
    assert segment(row, pins: [%{pin | key: %{pin.key | valid_before: nil}}]) == invalid
    [transition | _] = Enum.map(row["transitions"], &record(:key_transition, &1))
    assert segment(row, transitions: List.duplicate(transition, 257)) == invalid
  end

  test "facts and records redact their values" do
    row = Enum.find(@corpus["cases"], &(&1["id"] == "segment/pinned"))
    {:ok, segment} = segment(row)
    full = facts("full")
    [part | _] = full.inventory.parts
    expected = expected(@corpus["generations"]["full"]["expected"])

    for value <- [
          full,
          full.inventory,
          part,
          expected,
          segment,
          pin(hd(row["pins"])),
          record(:segment_context, row["context"])
        ] do
      assert inspect(value) == "##{inspect(value.__struct__)}<redacted>"
    end
  end

  test "major 2 and major 3 segments follow a signed key succession" do
    for {major, api, new_key} <- [{2, V2, &ed25519/0}, {3, V3, &p256/0}] do
      {first, second} = {new_key.(), new_key.()}
      bounds = V1.Bounds.maximum()

      sign = fn {:ok, input}, {_, private} ->
        {:ok, compact} = api.assemble_compact(input, sign(major, input.message, private), bounds)
        compact
      end

      historical = fn id, {public, _} ->
        %V1.HistoricalPublicKey{
          key_id: id,
          public_key: public,
          valid_from: 0,
          valid_before: :unbounded
        }
      end

      compact =
        %V1.KeyTransition{
          transition_id: "move",
          chain_id: "keys",
          effective_at: 10,
          current_key_id: "a",
          current_public_key: elem(first, 0),
          next_key_id: "b",
          next_public_key: elem(second, 0)
        }
        |> api.key_transition_signing_input(bounds)
        |> sign.(first)

      {:ok, row} =
        api.encode_consumption_entry(
          %V1.ConsumptionEntry{
            chain_id: "chain",
            sequence: 1,
            previous_hash: <<0::256>>,
            commitment: <<1::256>>
          },
          bounds
        )

      head = row.hash
      {:ok, fingerprint} = fingerprint(major, elem(second, 0), bounds)

      [{start, start_context}, {finish, end_context}] =
        for {id, at, sequence, hash} <- [{"start", 20, 0, <<0::256>>}, {"end", 30, 1, head}] do
          signed =
            %V1.BoundaryAnchor{
              anchor_id: id,
              anchored_at: at,
              chain_id: "chain",
              sequence: sequence,
              chain_hash: hash,
              key_id: "b",
              public_key: elem(second, 0)
            }
            |> api.boundary_anchor_signing_input(bounds)
            |> sign.(second)

          {signed,
           %V1.ExpectedAnchor{
             anchor_id: id,
             anchored_at: at,
             chain_id: "chain",
             sequence: sequence,
             chain_hash: hash,
             key_id: "b",
             key_fingerprint: fingerprint,
             bounds: %{}
           }}
        end

      chain = %V1.ExpectedChain{
        chain_id: "chain",
        first_sequence: 1,
        last_sequence: 1,
        row_count: 1,
        previous_hash: <<0::256>>,
        last_hash: head,
        bounds: %{}
      }

      {:ok, export} =
        api.encode_anchored_export(
          %V1.AnchoredExportInput{
            rows: [row.bytes],
            start_anchor: start,
            transitions: [],
            end_anchor: finish
          },
          %V1.ExpectedExport{
            chain: chain,
            start_anchor: start_context,
            transitions: [],
            end_anchor: end_context,
            bounds: %{}
          }
        )

      full = facts("full")

      part = %Part{
        ref: "s",
        kind: :segment,
        digest: export.digest,
        length: export.byte_count,
        records: 1
      }

      facts = %{full | inventory: %{full.inventory | parts: [part]}}

      context = %Record{
        kind: :segment_context,
        ref: "c",
        values: %{
          segment: "s",
          major: major,
          unit: :seconds,
          object_version: "v",
          chain: chain,
          start_anchor: start_context,
          end_anchor: end_context,
          transitions: [],
          keys: [historical.("b", second)]
        }
      }

      move = %Record{
        kind: :key_transition,
        ref: "t",
        values: %{
          major: major,
          unit: :seconds,
          compact: compact,
          next_key: historical.("b", second)
        }
      }

      pin = %ChainPin{key: historical.("a", first), major: major, unit: :seconds, chain: "keys"}

      assert {:ok, %{start_key: :succeeded}} =
               EvidenceArchive.verify_segment(facts, export.chunks, context, [pin], [move], %{})

      assert {:ok, %{start_key: :vouched}} =
               EvidenceArchive.verify_segment(facts, export.chunks, context, [pin], [], %{})
    end
  end

  defp verdict(row, result, success),
    do:
      assert(
        result == if(row["expected"] == "valid", do: success, else: {:error, :invalid}),
        row["id"]
      )

  defp facts(name) do
    source = @corpus["generations"][name]
    {:ok, facts} = verify(source, raw(source["inventory"]), %{})
    facts
  end

  defp verify(source, bytes, changes) do
    expected = source["expected"] |> Map.merge(changes) |> expected()
    EvidenceArchive.verify_generation(bytes, source["assertion"], expected)
  end

  defp expected(fields) do
    %ExpectedGeneration{
      signer: key(fields["signer"]),
      issuer: fields["issuer"],
      audience: fields["audience"],
      subject: fields["subject"],
      schedule: fields["schedule"],
      time: if(fields["time"] == "asserted", do: :asserted, else: {:at, fields["time"]}),
      bounds: %{}
    }
  end

  defp segment(row, changes \\ []) do
    EvidenceArchive.verify_segment(
      facts(row["generation"]),
      Enum.map(row["chunks"], &raw/1),
      record(:segment_context, row["context"]),
      changes[:pins] || Enum.map(row["pins"], &pin/1),
      changes[:transitions] || Enum.map(row["transitions"], &record(:key_transition, &1)),
      %{}
    )
  end

  defp pin(fields) do
    %ChainPin{
      key: key(fields["key"]),
      major: fields["major"],
      unit: String.to_existing_atom(fields["unit"]),
      chain: fields["chain"]
    }
  end

  defp record(kind, fields) do
    {ref, fields} = Map.pop!(fields, "ref")
    %Record{kind: kind, ref: ref, values: Map.new(fields, &value(kind, &1))}
  end

  defp value(:segment_context, {"chain", fields}),
    do: {:chain, struct!(V1.ExpectedChain, context(fields))}

  defp value(_kind, {name, fields}) when name in ~w(start_anchor end_anchor),
    do: {String.to_existing_atom(name), struct!(V1.ExpectedAnchor, context(fields))}

  defp value(_kind, {"transitions", items}),
    do: {:transitions, Enum.map(items, &struct!(V1.ExpectedKeyTransition, context(&1)))}

  defp value(_kind, {"keys", items}), do: {:keys, Enum.map(items, &key/1)}
  defp value(_kind, {"next_key", %{} = fields}), do: {:next_key, key(fields)}

  defp value(_kind, {name, word})
       when name in ~w(verdict state effect target_kind unit class) and is_binary(word),
       do: {String.to_existing_atom(name), String.to_existing_atom(word)}

  defp value(kind, {"verifier", %{} = fields}),
    do: {:verifier, Map.new(fields, &value(kind, &1))}

  defp value(_kind, field), do: plain(field)

  defp plain({name, encoded}) when name in @digests and is_binary(encoded),
    do: {String.to_existing_atom(name), raw(encoded)}

  defp plain({name, value}), do: {String.to_existing_atom(name), value}

  defp context(fields), do: fields |> Map.new(&plain/1) |> Map.put(:bounds, %{})

  defp key(fields) do
    %V1.HistoricalPublicKey{
      key_id: fields["key_id"],
      public_key: raw(fields["public_key"]),
      valid_from: fields["valid_from"],
      valid_before: fields["valid_before"] || :unbounded
    }
  end

  defp raw(encoded), do: Base.url_decode64!(encoded, padding: false)

  defp ed25519, do: :crypto.generate_key(:eddsa, :ed25519)
  defp p256, do: :crypto.generate_key(:ecdh, :secp256r1)

  defp sign(2, message, private),
    do: :crypto.sign(:eddsa, :none, message, [private, :ed25519])

  defp sign(3, message, private) do
    der = :crypto.sign(:ecdsa, :sha256, message, [private, :secp256r1])
    {:ok, signature} = Es256.der_to_raw(der)
    {:ok, signature} = Es256.normalize_low_s(signature)
    signature
  end

  defp fingerprint(2, key, bounds), do: V1.Jwk.public_key_thumbprint_raw(key, bounds)
  defp fingerprint(3, key, bounds), do: V3.EcJwk.public_key_thumbprint_raw(key, bounds)
end
