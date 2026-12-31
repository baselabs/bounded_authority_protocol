defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactIngestionTest do
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.V1.{Bounds, Credentials, Jwk, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.{Grant, Operation}

  @invalid {:error, :invalid}
  @scope "urn:example:authority"
  @caller "urn:example:caller"
  @maximum 9_007_199_254_740_991
  @fact_order ~w(version issuer grant_id matched_audience issuer_key_fingerprint holder_thumbprint issued_at not_before expires_at proof_id invocation_id operation proof_issued_at grant_hash request_hash artifact_digest artifact_format)a

  property "real signed facts and either retention form deterministically yield 32 bytes" do
    require_ingestion!()

    check all(number <- integer(-1000..1000)) do
      c =
        arrival({:integer, number}, %{
          artifact: "actual retained bytes " <> Integer.to_string(number)
        })

      for retention <- [
            {:bytes_digest, c.facts.artifact_digest},
            pointer("opaque object", "generation")
          ] do
        record = record(c, retention)
        assert {:ok, digest} = Artifact.ingestion_reference_digest(c.facts, record, %{})
        assert byte_size(digest) == 32
        assert {:ok, ^digest} = Artifact.ingestion_reference_digest(c.facts, record, %{})
      end
    end
  end

  test "closed record and pointer types have only the ruled fields and redact their values" do
    require_ingestion!()
    c = arrival(:null)
    record = record(c, pointer("PRIVATE LOCATION", "PRIVATE GENERATION"))
    {:immutable_pointer, retained} = record.retention

    assert Enum.sort(Map.keys(Map.from_struct(record))) == [
             :evaluation_time,
             :record_id,
             :retention
           ]

    assert Enum.sort(Map.keys(Map.from_struct(retained))) == [:generation, :location]
    assert inspect(record) =~ "<redacted>"
    assert inspect(retained) =~ "<redacted>"
    refute inspect(record) =~ "PRIVATE"
    refute inspect(retained) =~ "PRIVATE"
  end

  test "six independently variable evidence members change alone after real verification" do
    require_ingestion!()
    c = arrival(:null)
    record = record(c, pointer("same location", "same generation"))
    assert {:ok, baseline} = Artifact.ingestion_reference_digest(c.facts, record, %{})

    for {field, changes} <- [
          {:matched_audience, %{audience: "urn:example:audience-other"}},
          {:proof_id, %{proof_id: "urn:example:fresh-proof"}},
          {:proof_issued_at, %{proof_time: 1001, evaluation_time: 1001}},
          {:invocation_id, %{invocation_id: "123e4567-e89b-42d3-a456-426614174001"}},
          {:artifact_digest, %{artifact: "different actually retained artifact"}},
          {:artifact_format, %{artifact_format: "different format"}}
        ] do
      other = arrival(:null, changes, c)

      differences =
        for key <- Map.keys(Map.from_struct(c.facts)),
            Map.fetch!(c.facts, key) != Map.fetch!(other.facts, key),
            do: key

      assert differences == [field], "real verification changed an unintended facts member"
      assert {:ok, value} = Artifact.ingestion_reference_digest(other.facts, record, %{})
      refute value == baseline, Atom.to_string(field)
    end
  end

  test "every variable facts field has an isolated constructed-value encoder contrast" do
    require_ingestion!()
    c = arrival(:null)
    record = record(c, pointer("object", "generation"))
    assert {:ok, baseline} = Artifact.ingestion_reference_digest(c.facts, record, %{})

    changes = [
      issuer: "other issuer",
      grant_id: "other grant",
      matched_audience: "other audience",
      issuer_key_fingerprint: changed_digest(c.facts.issuer_key_fingerprint),
      holder_thumbprint: changed_digest(c.facts.holder_thumbprint),
      issued_at: 1,
      not_before: 1,
      expires_at: 2001,
      proof_id: "other proof",
      invocation_id: "123e4567-e89b-42d3-a456-426614174001",
      operation: "other operation",
      proof_issued_at: 1001,
      grant_hash: changed_digest(c.facts.grant_hash),
      request_hash: changed_digest(c.facts.request_hash),
      artifact_digest: changed_digest(c.facts.artifact_digest),
      artifact_format: "other format"
    ]

    assert Enum.sort(Keyword.keys(changes)) == Enum.sort(@fact_order -- [:version])

    for {field, value} <- changes do
      constructed = Map.put(c.facts, field, value)

      assert Enum.count(Map.from_struct(c.facts), fn {key, previous} ->
               Map.fetch!(constructed, key) != previous
             end) == 1

      # Constructed facts are pure input values; no verification provenance is asserted.
      assert {:ok, digest} = Artifact.ingestion_reference_digest(constructed, record, %{})
      refute digest == baseline, Atom.to_string(field)
    end

    # Version is fixed at2, so omission of its frame needs independent known answers,
    # not a pretend valid version3 sensitivity input. See ingestion-known-answers.exs.txt.
  end

  test "record and each retention member affect output without conflating alternatives" do
    require_ingestion!()
    c = arrival(:null)
    bytes = record(c, {:bytes_digest, c.facts.artifact_digest})

    ptr =
      record(c, pointer(Base.url_encode64(c.facts.artifact_digest, padding: false), "generation"))

    assert {:ok, byte_value} = Artifact.ingestion_reference_digest(c.facts, bytes, %{})
    assert {:ok, pointer_value} = Artifact.ingestion_reference_digest(c.facts, ptr, %{})
    refute byte_value == pointer_value

    for changed <- [
          %{bytes | record_id: "other record"},
          %{bytes | evaluation_time: 999},
          %{bytes | retention: {:bytes_digest, changed_digest(c.facts.artifact_digest)}}
        ] do
      assert {:ok, digest} = Artifact.ingestion_reference_digest(c.facts, changed, %{})
      refute digest == byte_value
    end

    for retention <- [
          pointer("other location", "generation"),
          pointer(elem(ptr.retention, 1).location, "other generation")
        ] do
      assert {:ok, digest} =
               Artifact.ingestion_reference_digest(c.facts, %{ptr | retention: retention}, %{})

      refute digest == pointer_value
    end

    plain = :crypto.hash(:sha256, c.artifact)
    refute plain == c.facts.artifact_digest

    assert {:ok, value} =
             Artifact.ingestion_reference_digest(
               c.facts,
               %{bytes | retention: {:bytes_digest, plain}},
               %{}
             )

    refute value == byte_value
  end

  test "negative facts and trusted evaluation time arise from fresh real signatures" do
    require_ingestion!()

    c =
      arrival(:null, %{
        issued_at: -10,
        not_before: -10,
        expires_at: 10,
        proof_time: -1,
        evaluation_time: -1
      })

    assert c.facts.issued_at == -10
    assert c.facts.proof_issued_at == -1
    assert record(c, {:bytes_digest, c.facts.artifact_digest}).evaluation_time == -1

    assert {:ok, digest} =
             Artifact.ingestion_reference_digest(
               c.facts,
               record(c, {:bytes_digest, c.facts.artifact_digest}),
               %{}
             )

    assert byte_size(digest) == 32
  end

  test "encoded integer policy is symmetric and distinct from Recovery excluded times" do
    require_ingestion!()
    c = arrival(:null)
    record = record(c, {:bytes_digest, c.facts.artifact_digest})
    small = %{c.facts | issued_at: -2, not_before: -2, expires_at: 2, proof_issued_at: -2}

    for time <- [-2, 0, 2] do
      assert {:ok, _} =
               Artifact.ingestion_reference_digest(small, %{record | evaluation_time: time}, %{
                 integer_magnitude: 2
               })
    end

    only_version_over = %{small | issued_at: 0, not_before: 0, expires_at: 1, proof_issued_at: 0}

    assert @invalid ==
             Artifact.ingestion_reference_digest(
               only_version_over,
               %{record | evaluation_time: 0},
               %{integer_magnitude: 1}
             )

    for value <- [-3, 3] do
      for field <- [:issued_at, :not_before, :expires_at, :proof_issued_at] do
        assert @invalid ==
                 Artifact.ingestion_reference_digest(
                   Map.put(small, field, value),
                   %{record | evaluation_time: 0},
                   %{integer_magnitude: 2}
                 )
      end

      assert @invalid ==
               Artifact.ingestion_reference_digest(small, %{record | evaluation_time: value}, %{
                 integer_magnitude: 2
               })
    end

    for value <- [-@maximum, @maximum] do
      facts = %{
        c.facts
        | issued_at: -@maximum,
          not_before: -@maximum,
          expires_at: @maximum,
          proof_issued_at: value
      }

      assert {:ok, _} =
               Artifact.ingestion_reference_digest(facts, %{record | evaluation_time: value}, %{})
    end

    for value <- [
          -@maximum - 1,
          @maximum + 1,
          -9_223_372_036_854_775_809,
          9_223_372_036_854_775_808
        ] do
      for field <- [:issued_at, :not_before, :expires_at, :proof_issued_at] do
        altered = Map.put(c.facts, field, value)
        assert @invalid == Artifact.ingestion_reference_digest(altered, record, %{})
      end

      assert @invalid ==
               Artifact.ingestion_reference_digest(
                 c.facts,
                 %{record | evaluation_time: value},
                 %{}
               )
    end

    # These exact two cases preserve native coherence and exercise the lower/upper
    # magnitude directions without an earlier coherent-times refusal.
    assert @invalid ==
             Artifact.ingestion_reference_digest(
               %{c.facts | issued_at: -@maximum - 1},
               record,
               %{}
             )

    assert @invalid ==
             Artifact.ingestion_reference_digest(
               %{c.facts | expires_at: @maximum + 1},
               record,
               %{}
             )

    huge = %{
      c.facts
      | issued_at: -@maximum - 1,
        not_before: -@maximum - 1,
        expires_at: @maximum + 1,
        proof_issued_at: @maximum + 1
    }

    assert {:ok, _} = Artifact.recovery_fingerprint_for_facts(huge, c.recovery, %{})
    assert @invalid == Artifact.ingestion_reference_digest(huge, record, %{})
  end

  test "only named ingestion bounds apply and pointer byte limits stay opaque" do
    require_ingestion!()
    c = arrival({:string, String.duplicate("argument", 20)})
    bytes = record(c, {:bytes_digest, c.facts.artifact_digest})

    for irrelevant <- [
          :json_bytes,
          :jcs_bytes,
          :string_bytes,
          :key_bytes,
          :number_lexeme_bytes,
          :array_items,
          :object_members,
          :total_nodes,
          :depth
        ] do
      assert {:ok, _} = Artifact.ingestion_reference_digest(c.facts, bytes, %{irrelevant => 1})
    end

    assert @invalid ==
             Artifact.recovery_fingerprint_for_facts(c.facts, c.recovery, %{string_bytes: 1})

    for location <- [
          "x",
          String.duplicate("x", 8192),
          " opaque location ",
          <<"opaque", 0, "location">>,
          "not:a URI space"
        ] do
      assert {:ok, _} =
               Artifact.ingestion_reference_digest(
                 c.facts,
                 record(c, pointer(location, "g")),
                 %{}
               )
    end

    for {location, limit, valid?} <- [{"é", 2, true}, {"é", 1, false}, {"xx", 1, false}] do
      result =
        Artifact.ingestion_reference_digest(c.facts, record(c, pointer(location, "g")), %{
          retention_location_bytes: limit
        })

      if valid?, do: assert(match?({:ok, _}, result)), else: assert(result == @invalid)
    end

    for limit <- [1, 8192],
        do: assert(match?({:ok, _}, Bounds.coerce(%{retention_location_bytes: limit})))

    for limit <- [0, 8193],
        do: assert(Bounds.coerce(%{retention_location_bytes: limit}) == @invalid)

    for {retention, limits} <- [
          {pointer("xx", "g"), %{retention_location_bytes: 1}},
          {pointer("x", "gg"), %{object_version_bytes: 1}},
          {pointer(String.duplicate("x", 8193), "g"), %{}},
          {pointer("x", String.duplicate("g", 513)), %{}}
        ] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(c.facts, record(c, retention), limits)
    end

    for limits <- [
          %{identifier_bytes: 1},
          %{operation_bytes: 1},
          %{unknown: 1},
          %{digest_bytes: 31},
          %{integer_magnitude: 0}
        ] do
      assert @invalid == Artifact.ingestion_reference_digest(c.facts, bytes, limits)

      assert @invalid ==
               Artifact.ingestion_reference_digest(c.facts, record(c, pointer("x", "g")), limits)
    end
  end

  test "closed facts record retention types and every fixed width refuse value-free" do
    require_ingestion!()
    c = arrival(:null)
    record = record(c, {:bytes_digest, c.facts.artifact_digest})

    for facts <- [
          nil,
          %{},
          Map.put(c.facts, :extra, true),
          Map.delete(c.facts, :authorization),
          %{c.facts | authorization: :allowed},
          %{c.facts | version: 1},
          %{c.facts | version: 2.0},
          %{c.facts | issued_at: c.facts.expires_at},
          %{c.facts | not_before: c.facts.expires_at},
          %{c.facts | proof_issued_at: 1.0},
          %{c.facts | invocation_id: "INVALID"},
          %{c.facts | invocation_id: String.upcase(c.facts.invocation_id)}
        ] do
      assert @invalid == Artifact.ingestion_reference_digest(facts, record, %{})
    end

    for field <- [
          :issuer_key_fingerprint,
          :holder_thumbprint,
          :grant_hash,
          :request_hash,
          :artifact_digest
        ],
        width <- [0, 31, 33] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(
                 Map.put(c.facts, field, :binary.copy(<<1>>, width)),
                 record,
                 %{}
               )
    end

    for field <- [:grant_hash, :artifact_digest],
        do:
          assert(
            Artifact.ingestion_reference_digest(Map.put(c.facts, field, <<0::256>>), record, %{}) ==
              @invalid
          )

    for field <- [:issuer, :grant_id, :matched_audience, :proof_id],
        value <- ["", <<255>>, 7, "urn:bad%GG", "urn:bad<value>", String.duplicate("x", 513)] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(Map.put(c.facts, field, value), record, %{})
    end

    for field <- [:operation, :artifact_format],
        value <- ["", "\t", "é", String.duplicate("x", 129)] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(Map.put(c.facts, field, value), record, %{})
    end

    for value <- [nil, %{}, Map.delete(record, :record_id), Map.put(record, :extra, true)],
        do: assert(Artifact.ingestion_reference_digest(c.facts, value, %{}) == @invalid)

    for value <- ["", 7, nil, <<255>>, "urn:bad%GG", String.duplicate("x", 513)],
        do:
          assert(
            Artifact.ingestion_reference_digest(c.facts, %{record | record_id: value}, %{}) ==
              @invalid
          )

    for value <- [true, nil, "1000", 1.0],
        do:
          assert(
            Artifact.ingestion_reference_digest(c.facts, %{record | evaluation_time: value}, %{}) ==
              @invalid
          )

    for width <- [0, 31, 33] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(
                 c.facts,
                 %{record | retention: {:bytes_digest, :binary.copy(<<1>>, width)}},
                 %{}
               )
    end

    for field <- [:issued_at, :not_before, :expires_at, :proof_issued_at],
        value <- [true, nil, "1", 1.0] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(Map.put(c.facts, field, value), record, %{})
    end

    {:immutable_pointer, ptr} = pointer("x", "g")

    for retention <- [
          nil,
          [:bytes_digest],
          {:unknown, <<1::256>>},
          {:bytes_digest, <<0::256>>},
          {:bytes_digest, <<1>>},
          {:bytes_digest, <<1::256>>, :extra},
          {:immutable_pointer, %{}},
          {:immutable_pointer, Map.put(ptr, :extra, true)},
          {:immutable_pointer, Map.delete(ptr, :generation)},
          pointer("", "g"),
          pointer("x", ""),
          pointer(<<255>>, "g"),
          pointer("x", <<255>>),
          pointer(1, "g"),
          pointer("x", 1),
          pointer(nil, "g"),
          pointer("x", nil)
        ] do
      assert @invalid ==
               Artifact.ingestion_reference_digest(c.facts, %{record | retention: retention}, %{})
    end
  end

  test "internal framing defensive clauses return closed errors for representable malformed values" do
    require_ingestion!()
    c = arrival(:null)
    record = record(c, {:bytes_digest, c.facts.artifact_digest})
    framing = Module.concat(Artifact, Framing)
    assert @invalid == framing.ingestion(nil, record)
    assert @invalid == framing.ingestion(c.facts, nil)
    assert @invalid == framing.ingestion(%{c.facts | proof_issued_at: 1.5}, record)
    assert @invalid == framing.ingestion(%{c.facts | issuer: nil}, record)
    assert @invalid == framing.ingestion(c.facts, %{record | retention: {:unknown, "x"}})
    assert @invalid == framing.ingestion(c.facts, %{record | retention: {:bytes_digest, nil}})
    assert @invalid == framing.ingestion(c.facts, %{record | retention: pointer(nil, "g")})
  end

  defp require_ingestion! do
    Code.ensure_loaded!(Artifact)

    assert function_exported?(Artifact, :ingestion_reference_digest, 3),
           "ingestion interface is not implemented"
  end

  defp record(c, retention),
    do:
      struct!(Module.concat(Artifact, IngestionRecord),
        record_id: "urn:ingestion:record",
        evaluation_time: c.expected.evaluation_time,
        retention: retention
      )

  defp pointer(location, generation),
    do:
      {:immutable_pointer,
       struct!(Module.concat(Artifact, RetainedPointer),
         location: location,
         generation: generation
       )}

  defp changed_digest(<<head, tail::binary>>), do: <<Bitwise.bxor(head, 1), tail::binary>>

  defp arrival(arguments, attrs \\ %{}, previous \\ nil) do
    keys =
      if previous,
        do: previous.keys,
        else: %{
          issuer: :crypto.generate_key(:eddsa, :ed25519),
          holder: :crypto.generate_key(:eddsa, :ed25519)
        }

    {issuer_public, issuer_private} = keys.issuer
    {holder_public, holder_private} = keys.holder
    {:ok, thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})

    grant = %Grant{
      key_id: "recovery-issuer",
      issuer: "urn:example:issuer",
      grant_id: Map.get(attrs, :grant_id, "urn:example:grant"),
      audiences: ["urn:example:audience", "urn:example:audience-other"],
      issued_at: Map.get(attrs, :issued_at, 0),
      not_before: Map.get(attrs, :not_before, 0),
      expires_at: Map.get(attrs, :expires_at, 2000),
      holder_thumbprint: thumbprint,
      operations:
        Enum.map(
          Enum.uniq(["read_record", "write_record", Map.get(attrs, :operation, "read_record")]),
          &%Operation{name: &1, selectors: [:all]}
        )
    }

    {:ok, grant_input} = V2.grant_signing_input(grant, %{})
    signature = :crypto.sign(:eddsa, :none, grant_input.message, [issuer_private, :ed25519])
    {:ok, raw_grant} = V2.assemble_compact(grant_input, signature)
    {:ok, digest} = Artifact.artifact_digest(Map.get(attrs, :artifact, "artifact"), %{})
    nonce = Map.get(attrs, :nonce)

    proof =
      struct!(Module.concat(Artifact, Proof),
        holder_public_key: holder_public,
        proof_id: Map.get(attrs, :proof_id, "urn:example:proof"),
        issued_at: Map.get(attrs, :proof_time, 1000),
        nonce: nonce,
        invocation_id: Map.get(attrs, :invocation_id, "123e4567-e89b-42d3-a456-426614174000"),
        operation: Map.get(attrs, :operation, "read_record"),
        grant_compact: raw_grant,
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: Map.get(attrs, :artifact_format, "example-record")
      )

    {:ok, input} = Artifact.proof_signing_input(proof, %{})
    signature = :crypto.sign(:eddsa, :none, input.message, [holder_private, :ed25519])
    {:ok, compact} = Artifact.assemble_compact(input, signature)
    credentials = %Credentials{grant: raw_grant, proof: compact}

    expected =
      struct!(Module.concat(Artifact, ExpectedArtifact),
        trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
        issuer: grant.issuer,
        audience: Map.get(attrs, :audience, hd(grant.audiences)),
        invocation_id: proof.invocation_id,
        operation: proof.operation,
        cast_arguments: arguments,
        artifact_digest: digest,
        artifact_format: proof.artifact_format,
        evaluation_time: Map.get(attrs, :evaluation_time, 1000),
        clock_skew: Map.get(attrs, :clock_skew, 0),
        proof_max_age: 300,
        nonce: if(nonce, do: {:required, nonce}, else: :not_required),
        bounds: %{}
      )

    {:ok, facts} = Artifact.check_envelope(credentials, expected)

    members =
      struct!(Module.concat(Artifact, RecoveryMembers),
        authority_scope: @scope,
        caller_identity: @caller,
        invocation_id: expected.invocation_id,
        grant_hash: :crypto.hash(:sha256, raw_grant),
        artifact_digest: digest,
        artifact_format: expected.artifact_format,
        operation: expected.operation,
        cast_arguments: arguments
      )

    recovery =
      struct!(Module.concat(Artifact, RecoveryContext),
        authority_scope: @scope,
        caller_identity: @caller,
        cast_arguments: arguments
      )

    %{
      keys: keys,
      artifact: Map.get(attrs, :artifact, "artifact"),
      credentials: credentials,
      facts: facts,
      expected: expected,
      arguments: arguments,
      members: members,
      recovery: recovery
    }
  end
end
