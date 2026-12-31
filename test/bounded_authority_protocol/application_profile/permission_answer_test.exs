defmodule BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswerTest do
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: Answer
  alias BoundedAuthorityProtocol.Conformance.{Corpus, Runner}
  alias BoundedAuthorityProtocol.V1.{Bounds, Jcs, Json, Jwk, TrustedIssuer}
  alias BoundedAuthorityProtocol.V2
  alias BoundedAuthorityProtocol.V2.{Grant, Operation, RequestDigest}

  @operation "ba.acp.permission.approve"
  @invalid {:error, :invalid}
  @domain <<"BAP-PERMISSION-ANSWER", 0, "REQUEST", 0>>

  setup do
    assert Code.ensure_loaded?(Answer), "permission-answer profile is not implemented"
    :ok
  end

  test "request identity uses the exact framed typed request bytes" do
    r = request()
    p = ok!(RequestDigest.canonical_bytes(r.operation, r.cast_arguments, %{}))
    expected = :crypto.hash(:sha256, [@domain, frame(r.session_id), frame(p)])
    assert ok!(call(:request_digest, [r, %{}])) == expected

    for changed <- [
          %{r | operation: "read_recorD"},
          %{r | session_id: "session:two"},
          %{r | cast_arguments: {:object, [{"path", {:string, "/other"}}]}}
        ] do
      refute ok!(call(:request_digest, [changed, %{}])) == expected
    end
  end

  property "typed member ordering and floating zero preserve identity while numeric tags differ" do
    check all(n <- integer(-1000..1000), max_runs: 30) do
      r = request()
      left = %{r | cast_arguments: {:object, [{"n", {:integer, n}}, {"z", {:float, -0.0}}]}}
      right = %{r | cast_arguments: {:object, [{"z", {:float, 0.0}}, {"n", {:integer, n}}]}}
      assert call(:request_digest, [left, %{}]) == call(:request_digest, [right, %{}])
      other = %{r | cast_arguments: {:object, [{"n", {:float, n / 1}}, {"z", {:float, 0.0}}]}}
      refute call(:request_digest, [left, %{}]) == call(:request_digest, [other, %{}])
    end
  end

  test "request shape is closed and transport metadata is never silently dropped" do
    r = request()

    for value <- [
          nil,
          %{},
          Map.from_struct(r),
          Map.put(r, :nonce, "x"),
          Map.put(r, :created_at, 1000),
          Map.delete(r, :session_id),
          Map.delete(r, :operation)
        ] do
      invalid!(call(:request_digest, [value, %{}]))
    end

    changed = %{r | cast_arguments: {:object, [{"nonce", {:string, "x"}}]}}
    refute call(:request_digest, [r, %{}]) == call(:request_digest, [changed, %{}])
  end

  test "opaque session and option identifiers reject controls without URI normalization" do
    r = request()

    for identifier <- ["session: opaque", "é/Session", "A", "a"] do
      ok!(call(:request_digest, [%{r | session_id: identifier}, %{}]))
    end

    for identifier <- [
          nil,
          "",
          <<255>>,
          "a\0b",
          "a\nb",
          "a\rb",
          "a\tb",
          <<127>>,
          <<194, 128>>,
          String.duplicate("x", 513)
        ] do
      invalid!(call(:request_digest, [%{r | session_id: identifier}, %{}]))
      c = context()
      invalid!(call(:proof_signing_input, [%{c.proof | selected_option: identifier}, %{}]))
      invalid!(verify(c, %{c.expected | allowed_options: [identifier]}))
    end
  end

  test "request limits tighten at exact boundaries and validate the projected tree" do
    r = request()
    ok!(call(:request_digest, [r, %{identifier_bytes: byte_size(r.session_id)}]))
    invalid!(call(:request_digest, [r, %{identifier_bytes: byte_size(r.session_id) - 1}]))
    p = ok!(RequestDigest.canonical_bytes(r.operation, r.cast_arguments, %{}))
    ok!(call(:request_digest, [r, %{jcs_bytes: byte_size(p)}]))
    invalid!(call(:request_digest, [r, %{jcs_bytes: byte_size(p) - 1}]))

    for limits <- [%{unknown: 1}, %{identifier_bytes: 513}, %{array_items: 0}, nil] do
      invalid!(call(:request_digest, [r, limits]))
    end

    c = context()
    small = %{jcs_bytes: byte_size(p)}
    ok!(call(:request_digest, [r, small]))
    invalid!(call(:proof_signing_input, [c.proof, small]))
  end

  test "malformed typed trees and duplicate members fail closed" do
    r = request()

    for arguments <- [
          %{},
          {:integer, 1.0},
          {:float, 1},
          {:object, [{"a", :null}, {"a", :null}]},
          {:array, [:unknown]},
          {:string, <<255>>},
          {:object, [{:atom, :null}]}
        ] do
      invalid!(call(:request_digest, [%{r | cast_arguments: arguments}, %{}]))
    end
  end

  test "real signatures yield exact closed facts and decoded proof fields with redacted rendering" do
    c = context()
    facts = ok!(verify(c))
    decoded = ok!(call(:decode_proof, [c.envelope.proof, %{}]))
    assert facts.authorization == :not_evaluated
    assert facts.version == 2
    assert facts.operation == @operation
    assert facts.request_operation == c.proof.request.operation
    assert facts.session_id == c.proof.request.session_id
    assert facts.selected_option == c.envelope.selected_option
    assert facts.request_digest == ok!(call(:request_digest, [c.proof.request, %{}]))

    assert facts.request_hash ==
             ok!(
               RequestDigest.digest_raw(
                 @operation,
                 projection(c.proof.request, c.envelope.selected_option),
                 %{}
               )
             )

    assert decoded.request_hash == facts.request_hash
    assert decoded.verification == :not_evaluated

    assert Enum.sort(Map.keys(Map.from_struct(facts))) ==
             Enum.sort(
               ~w(version issuer grant_id issuer_key_fingerprint holder_thumbprint matched_audience issued_at not_before expires_at authorization proof_id proof_issued_at invocation_id operation grant_hash request_hash request_digest request_operation session_id selected_option)a
             )

    assert Enum.sort(Map.keys(Map.from_struct(decoded))) ==
             Enum.sort(
               ~w(version proof_id issued_at nonce invocation_id operation grant_hash request_hash holder_public_key holder_thumbprint verification)a
             )

    for value <- [c.proof, c.proof.request, c.envelope, c.expected, facts, decoded] do
      assert inspect(value) == "#" <> inspect(value.__struct__) <> "<redacted>"
    end
  end

  test "re-verification of an identical envelope under identical context succeeds; the host reserves the invocation" do
    c = context()
    ok!(verify(c))
    ok!(verify(c))
    invalid!(verify(c, %{c.expected | invocation_id: "123e4567-e89b-42d3-a456-426614174001"}))
  end

  test "a second pending request with a changed operation argument or session refuses the old proof" do
    c = context()

    for r <- [
          %{c.proof.request | operation: "write_record"},
          %{c.proof.request | cast_arguments: {:object, [{"path", {:string, "/other"}}]}},
          %{c.proof.request | session_id: "session:two"}
        ] do
      invalid!(verify(c, %{c.expected | request: r}))
    end
  end

  test "outer option substitution fails but a freshly signed allowed option verifies" do
    c = context()
    invalid!(call(:check_envelope, [%{c.envelope | selected_option: "allow_once"}, c.expected]))
    p = %{c.proof | selected_option: "allow_once"}

    envelope = %{
      c.envelope
      | proof: sign(p, c.holder_private),
        selected_option: p.selected_option
    }

    ok!(call(:check_envelope, [envelope, c.expected]))

    for options <- [nil, [], ["other"], ["allow", "allow"], ["allow" | :bad]] do
      invalid!(verify(c, %{c.expected | allowed_options: options}))
    end

    invalid!(verify(c, %{c.expected | bounds: %{array_items: 1}}))
  end

  test "re-signed incorrect request digest or selected option in the projection fails binding" do
    c = context()
    {:object, members} = projection(c.proof.request, c.proof.selected_option)

    for {field, value} <- [
          {"request_digest", {:string, b64(:crypto.hash(:sha256, "other"))}},
          {"selected_option", {:string, "other"}}
        ] do
      args = {:object, List.keyreplace(members, field, 0, {field, value})}
      hash = ok!(RequestDigest.digest(@operation, args, %{}))
      invalid!(check_proof(c, rewrite(c, &Map.put(&1, "ba_req", hash))))
    end
  end

  test "grant identity holder operation and selected request selectors remain enforced" do
    c = context()

    for {field, value} <- [{:issuer, "urn:other:issuer"}, {:audience, "urn:other:audience"}] do
      invalid!(verify(c, Map.put(c.expected, field, value)))
    end

    invalid!(
      verify(c, %{c.expected | trusted_issuer: %{c.expected.trusted_issuer | key_id: "other"}})
    )

    {other, _} = :crypto.generate_key(:eddsa, :ed25519)

    invalid!(
      verify(c, %{c.expected | trusted_issuer: %{c.expected.trusted_issuer | public_key: other}})
    )

    for operation <- ["read_record", "other"] do
      invalid!(
        check_grant(c, %{c.grant | operations: [%Operation{name: operation, selectors: [:all]}]})
      )
    end

    for selector <- [
          {:equals, ["operation"], {:string, "other"}},
          {:equals, ["arguments", "path"], {:string, "/other"}},
          {:equals, ["session_id"], {:string, "other"}},
          {:equals, ["request_digest"], {:string, b64(:crypto.hash(:sha256, "other"))}},
          {:equals, ["selected_option"], {:string, "other"}},
          {:lte, ["arguments", "count"], {:integer, 2}},
          {:gte, ["arguments", "count"], {:integer, 4}}
        ] do
      invalid!(
        check_grant(c, %{
          c.grant
          | operations: [%Operation{name: @operation, selectors: [selector]}]
        })
      )
    end

    thumb = ok!(Jwk.public_key_thumbprint_raw(other, %{}))
    invalid!(check_grant(c, %{c.grant | holder_thumbprint: thumb}))
  end

  test "matching projection selectors including numeric ranges accept" do
    c = context()

    selectors = [
      {:equals, ["operation"], {:string, "read_record"}},
      {:equals, ["session_id"], {:string, "session:one"}},
      {:equals, ["selected_option"], {:string, "allow"}},
      {:gte, ["arguments", "count"], {:integer, 3}},
      {:lte, ["arguments", "count"], {:integer, 3}}
    ]

    ok!(
      check_grant(c, %{c.grant | operations: [%Operation{name: @operation, selectors: selectors}]})
    )
  end

  test "carried grant and signed grant digest substitutions fail independently" do
    c = context()
    other_grant = signed_grant(%{c.grant | grant_id: "urn:example:other-grant"}, c.issuer_private)
    invalid!(call(:check_envelope, [%{c.envelope | grant: other_grant}, c.expected]))
    invalid!(check_proof(c, rewrite(c, &Map.put(&1, "ath", b64(:crypto.hash(:sha256, "other"))))))
  end

  test "proof time edges are inclusive and grant expiry is exclusive" do
    c = context()

    for skew <- [0, 60], age <- [1, 300] do
      e = %{c.expected | clock_skew: skew, proof_max_age: age}

      for time <- [1000 - age - skew, 1000 + skew],
          do: ok!(check_proof(c, rewrite(c, &Map.put(&1, "iat", time)), e))

      for time <- [999 - age - skew, 1001 + skew],
          do: invalid!(check_proof(c, rewrite(c, &Map.put(&1, "iat", time)), e))

      for {field, good, bad} <- [
            {:issued_at, 1000 + skew, 1001 + skew},
            {:not_before, 1000 + skew, 1001 + skew},
            {:expires_at, 1001 - skew, 1000 - skew}
          ] do
        ok!(check_grant(c, Map.put(c.grant, field, good), e))
        invalid!(check_grant(c, Map.put(c.grant, field, bad), e))
      end
    end
  end

  test "nonce modes and proof times are checked separately from request identity" do
    c = context()
    digest = call(:request_digest, [c.proof.request, %{}])
    p = %{c.proof | nonce: "challenge", issued_at: 999}
    token = sign(p, c.holder_private)
    ok!(check_proof(c, token, %{c.expected | nonce: {:required, "challenge"}}))
    invalid!(check_proof(c, token))
    invalid!(check_proof(c, token, %{c.expected | nonce: {:required, "other"}}))
    invalid!(verify(c, %{c.expected | nonce: {:required, "challenge"}}))
    assert call(:request_digest, [p.request, %{}]) == digest
  end

  test "every header and payload member is closed and canonical" do
    c = context()
    {header, payload} = decoded_json(c.envelope.proof)

    for field <- Map.keys(header) do
      invalid!(check_proof(c, rewrite(c, & &1, &Map.delete(&1, field))))
    end

    for field <- Map.keys(payload) do
      invalid!(check_proof(c, rewrite(c, &Map.delete(&1, field))))
    end

    for field <- ["htm", "htu", "ba_art", "ba_option", "ba_request", "created_at", "unknown"] do
      invalid!(check_proof(c, rewrite(c, &Map.put(&1, field, "unexpected"))))
    end

    for field <- ["kid", "crit", "unknown"] do
      invalid!(check_proof(c, rewrite(c, & &1, &Map.put(&1, field, "unexpected"))))
    end

    header_bytes = ok!(Jcs.encode(typed(header), %{}))
    payload_bytes = ok!(Jcs.encode(typed(payload), %{}))

    for {h, p} <- [
          {" " <> header_bytes, payload_bytes},
          {header_bytes, " " <> payload_bytes},
          {String.replace_suffix(header_bytes, "}", ",\"typ\":\"ba+permission-answer-proof\"}"),
           payload_bytes},
          {header_bytes, String.replace_suffix(payload_bytes, "}", ",\"v\":2}")}
        ] do
      invalid!(check_proof(c, raw_sign(h, p, c.holder_private)))
    end
  end

  test "wrong majors algorithms reserved types and fixed-operation overrides fail" do
    c = context()

    for value <- [1, 3, "2"] do
      invalid!(check_proof(c, rewrite(c, &Map.put(&1, "v", value))))
    end

    for {field, value} <- [
          {"typ", "dpop+jwt"},
          {"typ", "ba+artifact-proof"},
          {"typ", "ba+permission-answer-proof-es256"},
          {"alg", "ES256"},
          {"alg", "none"}
        ] do
      invalid!(check_proof(c, rewrite(c, & &1, &Map.put(&1, field, value))))
    end

    invalid!(check_proof(c, rewrite(c, &Map.put(&1, "ba_op", "other"))))
    {header, payload} = decoded_json(c.envelope.proof)
    raw_payload = ok!(Jcs.encode(typed(payload), %{})) |> String.replace("\"v\":2", "\"v\":2.0")

    invalid!(
      check_proof(c, raw_sign(ok!(Jcs.encode(typed(header), %{})), raw_payload, c.holder_private))
    )

    invalid!(call(:proof_signing_input, [Map.put(c.proof, :operation, "other"), %{}]))
  end

  test "wire digests require canonical base64url nonzero exact width" do
    c = context()

    for field <- ["ath", "ba_req"],
        value <- [b64(<<0::256>>), b64(<<1::248>>), b64(<<1::264>>), "_", "AA=="] do
      token = rewrite(c, &Map.put(&1, field, value))
      invalid!(call(:decode_proof, [token, %{}]))
      invalid!(check_proof(c, token))
    end

    [h, p, s] = String.split(c.envelope.proof, ".")

    for token <- [h <> "=." <> p <> "." <> s, h <> "." <> p <> "=." <> s, c.envelope.proof <> "="] do
      invalid!(check_proof(c, token))
    end
  end

  test "strict public keys and signature encoding apply to producer decoder and assembly" do
    c = context()
    input = ok!(call(:proof_signing_input, [c.proof, %{}]))
    signature = :crypto.sign(:eddsa, :none, input.message, [c.holder_private, :ed25519])

    for key <- [<<0::256>>, <<1, 0::248>>, <<1::248>>, <<1::264>>] do
      invalid!(call(:proof_signing_input, [%{c.proof | holder_public_key: key}, %{}]))
      token = rewrite(c, & &1, &put_in(&1, ["jwk", "x"], b64(key)))
      invalid!(call(:decode_proof, [token, %{}]))
    end

    for bad <- [<<0::512>>, <<0::504>>, signature <> <<0>>, <<255::256, 255::256>>] do
      invalid!(call(:assemble_compact, [input, bad, %{}]))
    end

    <<first, rest::binary>> = signature

    invalid!(
      check_proof(c, input.message <> "." <> b64(<<Bitwise.bxor(first, 1), rest::binary>>))
    )
  end

  test "assembly validates kind segments exact shape and caller limits" do
    c = context()
    input = ok!(call(:proof_signing_input, [c.proof, %{}]))
    signature = :crypto.sign(:eddsa, :none, input.message, [c.holder_private, :ed25519])
    assert ok!(call(:assemble_compact, [input, signature])) == c.envelope.proof

    for changed <- [
          %{input | kind: :proof},
          %{input | message: input.message <> "x"},
          Map.put(input, :extra, true)
        ] do
      invalid!(call(:assemble_compact, [changed, signature, %{}]))
    end

    invalid!(
      call(:assemble_compact, [
        input,
        signature,
        %{compact_bytes: byte_size(c.envelope.proof) - 1}
      ])
    )

    {header, _} = decoded_json(c.envelope.proof)

    for changed_header <- [
          Map.put(header, "typ", "dpop+jwt"),
          put_in(header, ["jwk", "x"], b64(<<0::256>>))
        ] do
      protected = b64(ok!(Jcs.encode(typed(changed_header), %{})))

      altered = %{
        input
        | protected_segment: protected,
          message: protected <> "." <> input.payload_segment
      }

      fresh_signature = :crypto.sign(:eddsa, :none, altered.message, [c.holder_private, :ed25519])
      invalid!(call(:assemble_compact, [altered, fresh_signature, %{}]))
    end

    invalid!(call(:proof_signing_input, [c.proof, %{decoded_segment_bytes: 10}]))
  end

  test "native envelope context and producer values reject missing and extra members" do
    c = context()

    for value <- [
          nil,
          %{},
          Map.from_struct(c.envelope),
          Map.put(c.envelope, :extra, true),
          %{c.envelope | proof: ""},
          %{c.envelope | proof: nil}
        ] do
      invalid!(call(:check_envelope, [value, c.expected]))
    end

    for value <- [
          nil,
          %{},
          Map.from_struct(c.expected),
          Map.put(c.expected, :request_digest, <<1::256>>),
          %{c.expected | proof_max_age: 0},
          %{c.expected | clock_skew: -1}
        ] do
      invalid!(call(:check_envelope, [c.envelope, value]))
    end

    for value <- [nil, %{}, Map.from_struct(c.proof), Map.put(c.proof, :extra, true)] do
      invalid!(call(:proof_signing_input, [value, %{}]))
    end
  end

  test "the new proof is refused by standard and detached decoders in both directions" do
    c = context()

    for module <- [
          BoundedAuthorityProtocol.V1,
          V2,
          BoundedAuthorityProtocol.V3,
          BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1,
          BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
        ] do
      invalid!(module.decode_proof(c.envelope.proof, %{}))
    end

    invalid!(
      check_proof(
        c,
        rewrite(
          c,
          &Map.merge(&1, %{"htm" => "POST", "htu" => "https://example.test/acp"}),
          &Map.put(&1, "typ", "dpop+jwt")
        )
      )
    )

    for major <- [1, 2, 3] do
      root = "priv/conformance/v#{major}/corpus"
      files = root |> Path.join("**/*") |> Path.wildcard() |> Enum.filter(&File.regular?/1)
      files = Map.new(files, &{Path.relative_to(&1, root), File.read!(&1)})
      {:ok, corpus} = Corpus.load(files)

      control =
        corpus.cases
        |> Enum.flat_map(&elem(&1, 1))
        |> Enum.find(&(&1["surface"] == "decode_proof" and &1["expected"]["verdict"] == "valid"))

      assert control != nil

      assert [{_, [%{agree: true}]}] =
               Runner.run(%{
                 corpus
                 | cases: [{"cross-profile", [control]}]
               })

      invalid!(call(:decode_proof, [control["input"]["compact"], %{}]))
      invalid!(check_proof(c, control["input"]["compact"]))
    end

    for {module, decoder, root} <- [
          {BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, :decode_proof,
           "application-profiles/detached-artifact"},
          {BoundedAuthorityProtocol.SignedResponse.V1, :decode_response,
           "attestation-profiles/signed-response-http/v1"},
          {BoundedAuthorityProtocol.BudgetWindow.V1, :decode_attestation,
           "attestation-profiles/budget-window/v1"}
        ] do
      control =
        Path.wildcard("priv/conformance/" <> root <> "/*cases*.json")
        |> Enum.flat_map(fn path ->
          case :json.decode(File.read!(path)) do
            rows when is_list(rows) -> rows
            _ -> []
          end
        end)
        |> Enum.find(&(is_binary(&1["compact"]) and &1["expected"]["verify"] == "valid"))

      assert control != nil
      ok!(apply(module, decoder, [control["compact"], %{}]))
      invalid!(apply(module, decoder, [c.envelope.proof, %{}]))
      invalid!(call(:decode_proof, [control["compact"], %{}]))
      invalid!(check_proof(c, control["compact"]))
    end

    loopback =
      :json.decode(
        File.read!("priv/conformance/application-profiles/local-loopback-http/v1/profile.json")
      )

    for {_family, control} <- loopback["proofs"] do
      compact = control["compact"]

      ok!(
        BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(
          compact,
          %{}
        )
      )

      invalid!(call(:decode_proof, [compact, %{}]))
      invalid!(check_proof(c, compact))
    end

    invalid!(call(:decode_proof, [c.envelope.grant, %{}]))
    invalid!(call(:decode_proof, [nil, %{}]))
  end

  test "strict Ed25519 corpus controls cover every new key and signature entry point" do
    c = context()
    input = ok!(call(:proof_signing_input, [c.proof, %{}]))

    keys =
      File.read!(
        "priv/conformance/strict-ed25519/cases/key-acceptance/acceptable-public-key.json"
      )
      |> :json.decode()
      |> Map.fetch!("cases")

    invalid_keys = Enum.filter(keys, &(&1["expected"]["verdict"] == "invalid"))
    assert length(invalid_keys) == 52

    for row <- invalid_keys do
      key = Base.url_decode64!(row["input"]["public_key"], padding: false)
      invalid!(call(:proof_signing_input, [%{c.proof | holder_public_key: key}, %{}]))
      token = rewrite(c, & &1, &put_in(&1, ["jwk", "x"], b64(key)))
      invalid!(call(:decode_proof, [token, %{}]))
      invalid!(check_proof(c, token))

      invalid!(
        verify(c, %{c.expected | trusted_issuer: %{c.expected.trusted_issuer | public_key: key}})
      )
    end

    rows =
      File.read!("priv/conformance/strict-ed25519/cases/primitive/verify-strict.json")
      |> :json.decode()
      |> Map.fetch!("cases")

    signatures =
      Enum.filter(rows, fn row ->
        signature = row["construction"]["signature"]

        signature in [
          "zero",
          "key-holder-identity-r",
          "key-holder-order8-r",
          "identity-r-s-l",
          "s-2^256-1"
        ] or
          String.starts_with?(signature, [
            "noncanonical-r",
            "key-holder-noncanonical-r",
            "key-holder-small-r",
            "s-plus-"
          ])
      end)

    assert length(signatures) == 52

    for row <- signatures do
      signature = Base.url_decode64!(row["input"]["signature"], padding: false)
      invalid!(call(:assemble_compact, [input, signature, %{}]))
      invalid!(call(:assemble_compact, [input, signature]))
      invalid!(check_proof(c, input.message <> "." <> b64(signature)))
    end
  end

  test "major-1 and major-3 grants are refused by verification and production" do
    c = context()
    [h, p, _] = String.split(c.envelope.grant, ".")
    header = Base.url_decode64!(h, padding: false)
    claims = :json.decode(Base.url_decode64!(p, padding: false))

    for major <- [1, 3] do
      grant =
        raw_sign(
          header,
          ok!(Jcs.encode(typed(Map.put(claims, "v", major)), %{})),
          c.issuer_private
        )

      invalid!(call(:proof_signing_input, [%{c.proof | grant_compact: grant}, %{}]))
      proof = rewrite(c, &Map.put(&1, "ath", b64(:crypto.hash(:sha256, grant))))
      invalid!(call(:check_envelope, [%{c.envelope | grant: grant, proof: proof}, c.expected]))
    end
  end

  defp request do
    value(:Request,
      operation: "read_record",
      cast_arguments: {:object, [{"path", {:string, "/safe/item"}}, {"count", {:integer, 3}}]},
      session_id: "session:one"
    )
  end

  defp context do
    {issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
    {holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
    thumb = ok!(Jwk.public_key_thumbprint_raw(holder_public, %{}))

    grant = %Grant{
      key_id: "issuer-answer",
      issuer: "urn:example:issuer",
      grant_id: "urn:example:grant",
      audiences: ["urn:example:audience"],
      issued_at: 0,
      not_before: 0,
      expires_at: 2000,
      holder_thumbprint: thumb,
      operations: [%Operation{name: @operation, selectors: [:all]}]
    }

    compact = signed_grant(grant, issuer_private)

    proof =
      value(:Proof,
        holder_public_key: holder_public,
        grant_compact: compact,
        proof_id: "urn:example:proof",
        invocation_id: "123e4567-e89b-42d3-a456-426614174000",
        issued_at: 1000,
        nonce: nil,
        request: request(),
        selected_option: "allow"
      )

    envelope =
      value(:Envelope,
        grant: compact,
        proof: sign(proof, holder_private),
        selected_option: "allow"
      )

    expected =
      value(:ExpectedAnswer,
        trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
        issuer: grant.issuer,
        audience: hd(grant.audiences),
        invocation_id: proof.invocation_id,
        request: proof.request,
        allowed_options: ["allow", "allow_once"],
        evaluation_time: 1000,
        clock_skew: 0,
        proof_max_age: 300,
        nonce: :not_required,
        bounds: %{}
      )

    %{
      grant: grant,
      proof: proof,
      envelope: envelope,
      expected: expected,
      holder_private: holder_private,
      issuer_private: issuer_private
    }
  end

  defp projection(r, option) do
    digest = ok!(call(:request_digest, [r, %{}]))

    {:object,
     [
       {"operation", {:string, r.operation}},
       {"arguments", r.cast_arguments},
       {"session_id", {:string, r.session_id}},
       {"request_digest", {:string, b64(digest)}},
       {"selected_option", {:string, option}}
     ]}
  end

  defp signed_grant(grant, key) do
    input = ok!(V2.grant_signing_input(grant, %{}))
    ok!(V2.assemble_compact(input, :crypto.sign(:eddsa, :none, input.message, [key, :ed25519])))
  end

  defp sign(proof, key) do
    input = ok!(call(:proof_signing_input, [proof, %{}]))

    ok!(
      call(:assemble_compact, [
        input,
        :crypto.sign(:eddsa, :none, input.message, [key, :ed25519]),
        %{}
      ])
    )
  end

  defp check_grant(c, grant, expected \\ nil) do
    compact = signed_grant(grant, c.issuer_private)
    proof = rewrite(c, &Map.put(&1, "ath", b64(:crypto.hash(:sha256, compact))))
    call(:check_envelope, [%{c.envelope | grant: compact, proof: proof}, expected || c.expected])
  end

  defp rewrite(c, payload_fun, header_fun \\ fn h -> h end) do
    {h, p} = decoded_json(c.envelope.proof)

    raw_sign(
      ok!(Jcs.encode(typed(header_fun.(h)), %{})),
      ok!(Jcs.encode(typed(payload_fun.(p)), %{})),
      c.holder_private
    )
  end

  defp raw_sign(h, p, key) do
    message = b64(h) <> "." <> b64(p)
    message <> "." <> b64(:crypto.sign(:eddsa, :none, message, [key, :ed25519]))
  end

  defp decoded_json(token) do
    [h, p, _] = String.split(token, ".")

    {:json.decode(Base.url_decode64!(h, padding: false)),
     :json.decode(Base.url_decode64!(p, padding: false))}
  end

  defp typed(value),
    do: ok!(Json.decode(IO.iodata_to_binary(:json.encode(value)), Bounds.maximum()))

  defp frame(value), do: [<<byte_size(value)::unsigned-big-64>>, value]
  defp b64(value), do: Base.url_encode64(value, padding: false)
  defp value(name, fields), do: struct!(Module.concat(Answer, name), fields)
  defp call(name, args), do: apply(Answer, name, args)
  defp verify(c, expected \\ nil), do: call(:check_envelope, [c.envelope, expected || c.expected])

  defp check_proof(c, proof, expected \\ nil),
    do: call(:check_envelope, [%{c.envelope | proof: proof}, expected || c.expected])

  defp ok!({:ok, value}), do: value
  defp ok!(_), do: flunk("expected valid result")
  defp invalid!(result), do: assert(result == @invalid, "expected value-free refusal")
end
