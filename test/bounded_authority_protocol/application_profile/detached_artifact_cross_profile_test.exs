defmodule BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifactCrossProfileTest do
  use ExUnit.Case, async: true
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.BudgetWindow.V1, as: Budget
  alias BoundedAuthorityProtocol.Conformance.{Corpus, Runner}
  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Content
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: Role
  alias BoundedAuthorityProtocol.SignedResponse.V1, as: Response
  alias BoundedAuthorityProtocol.V1.{Credentials, HistoricalPublicKey, Json, TrustedIssuer}

  @invalid {:error, :invalid}

  test "all major verifier and decoder routes have successful controls before artifact rejection" do
    {credentials, expected} = artifact_control()
    assert {:ok, _} = Artifact.check_envelope(credentials, expected)

    for major <- [1, 2, 3] do
      root = "priv/conformance/v#{major}/corpus"
      files = root |> Path.join("**/*") |> Path.wildcard() |> Enum.filter(&File.regular?/1)
      files = Map.new(files, &{Path.relative_to(&1, root), File.read!(&1)})
      assert {:ok, corpus} = Corpus.load(files)
      cases = Enum.flat_map(corpus.cases, &elem(&1, 1))

      for surface <-
            ~w(decode_grant decode_proof untrusted_key_locator verify_grant check_envelope verify_historical_anchor verify_key_transition verify_anchored_export) do
        control =
          Enum.find(cases, &(&1["surface"] == surface and &1["expected"]["verdict"] == "valid"))

        assert control != nil, "known-positive missing for #{major} #{surface}"
        assert_case(corpus, control)
        input = control["input"]

        fields =
          case surface do
            "check_envelope" -> ["grant", "proof"]
            "verify_anchored_export" -> ["chunks"]
            _ -> ["compact"]
          end

        for field <- fields do
          assert Map.has_key?(input, field), "positive control has no #{field}"

          changed =
            if field == "chunks",
              do: [Base.url_encode64(credentials.proof, padding: false)],
              else: credentials.proof

          modified = %{
            control
            | "input" => Map.put(input, field, changed),
              "expected" => %{"verdict" => "invalid"}
          }

          assert_case(corpus, modified)
        end

        if compact = input["compact"] do
          assert @invalid == Artifact.decode_proof(compact, %{})
          assert @invalid == Artifact.check_envelope(%{credentials | proof: compact}, expected)
        end

        if surface == "check_envelope" do
          for compact <- [input["grant"], input["proof"]] do
            assert @invalid == Artifact.decode_proof(compact, %{})
            assert @invalid == Artifact.check_envelope(%{credentials | proof: compact}, expected)
          end
        end
      end
    end
  end

  test "loopback decoder and both verifier credential slots reject artifact with a valid control" do
    {artifact_credentials, artifact_expected} = artifact_control()
    assert {:ok, _} = Artifact.check_envelope(artifact_credentials, artifact_expected)

    profile =
      File.read!("priv/conformance/application-profiles/local-loopback-http/v1/profile.json")
      |> :json.decode()

    issuer = profile["issuer"]
    request = profile["request"]
    proof = profile["proofs"]["ipv4"]

    expected = %BoundedAuthorityProtocol.V1.ExpectedRequest{
      trusted_issuer: %TrustedIssuer{
        key_id: issuer["key_id"],
        public_key: raw(issuer["public_key"])
      },
      issuer: issuer["issuer"],
      audience: issuer["audience"],
      method: request["method"],
      target_uri: proof["target_uri"],
      invocation_id: request["invocation_id"],
      operation: request["operation"],
      cast_arguments: tagged(request["cast_arguments"]),
      evaluation_time: request["evaluation_time"],
      clock_skew: request["clock_skew"],
      proof_max_age: request["proof_max_age"],
      nonce: {:required, proof["nonce"]},
      bounds: %{}
    }

    credentials = %Credentials{grant: profile["grant_compact"], proof: proof["compact"]}
    module = BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1
    assert {:ok, _} = module.decode_proof(credentials.proof, %{})
    assert {:ok, _} = module.check_envelope(credentials, expected)
    assert @invalid == module.decode_proof(artifact_credentials.proof, %{})

    assert @invalid ==
             module.check_envelope(%{credentials | grant: artifact_credentials.proof}, expected)

    assert @invalid ==
             module.check_envelope(%{credentials | proof: artifact_credentials.proof}, expected)

    assert @invalid == Artifact.decode_proof(credentials.proof, %{})

    assert @invalid ==
             Artifact.check_envelope(
               %{artifact_credentials | proof: credentials.proof},
               artifact_expected
             )
  end

  test "every sibling decoder and verifier rejects artifact after a real signed positive control" do
    {credentials, expected} = artifact_control()
    assert {:ok, _} = Artifact.check_envelope(credentials, expected)
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {subject_public, _} = :crypto.generate_key(:eddsa, :ed25519)

    key = %HistoricalPublicKey{
      key_id: "cross-profile-key",
      public_key: public,
      valid_from: 0,
      valid_before: 2000
    }

    digest = :crypto.hash(:sha256, "cross-profile-digest")

    role = %Role.RoleAttestation{
      attestor_key_id: key.key_id,
      jti: "urn:example:role",
      key_id: "subject-key",
      public_key: subject_public,
      role: "holder",
      nbf: 900,
      exp: 1100
    }

    role_expected = %Role.ExpectedAttestation{
      attestor: key,
      subject_key_id: role.key_id,
      subject_public_key: subject_public,
      now: 1000,
      bounds: %{}
    }

    assertion = %Content.ContentAssertion{
      attestor_key_id: key.key_id,
      jti: "urn:example:content",
      iss: "issuer",
      aud: "audience",
      sub: "lineage",
      profile: "urn:example:content-profile",
      profile_digest: digest,
      content_digest: digest,
      gen: 1,
      prev: <<0::256>>,
      iat: 900,
      nbf: 900,
      exp: 1100
    }

    assertion_expected = %Content.ExpectedContentAssertion{
      attestor: key,
      issuer: assertion.iss,
      audience: assertion.aud,
      subject: assertion.sub,
      profile: assertion.profile,
      profile_digest: digest,
      content_digest: digest,
      now: 1000,
      bounds: %{}
    }

    response = %Response.SignedResponse{
      responder_key_id: key.key_id,
      iss: "issuer",
      aud: "audience",
      iat: 1000,
      status: 200,
      request_digest: digest,
      content: "response",
      context_digest: digest,
      provenance: ["build=1"]
    }

    response_expected = %Response.ExpectedSignedResponse{
      responder: key,
      issuer: response.iss,
      audience: response.aud,
      request_digest: digest,
      status: 200,
      content: response.content,
      context_digest: digest,
      bounds: %{}
    }

    budget = %Budget.BudgetWindow{
      attestor_key_id: key.key_id,
      jti: "urn:example:budget",
      iss: "issuer",
      aud: "audience",
      budget: "urn:example:meter",
      grant_digest: digest,
      unit: "USD",
      allot: 500,
      seq: 1,
      window_start: 900,
      window_end: 1100,
      iat: 900,
      nbf: 900,
      exp: 1100
    }

    budget_expected = %Budget.ExpectedBudgetWindow{
      attestor: key,
      issuer: budget.iss,
      audience: budget.aud,
      budget: budget.budget,
      unit: budget.unit,
      grant_digest: digest,
      min_seq: 0,
      max_age: 300,
      now: 1000,
      bounds: %{}
    }

    profiles = [
      {Role, :attestation_signing_input, :decode_attestation, :verify_attestation, role,
       role_expected},
      {Content, :assertion_signing_input, :decode_assertion, :verify_assertion, assertion,
       assertion_expected},
      {Response, :response_signing_input, :decode_response, :verify_response, response,
       response_expected},
      {Budget, :attestation_signing_input, :decode_attestation, :verify_attestation, budget,
       budget_expected}
    ]

    for {module, producer, decoder, verifier, value, context} <- profiles do
      {:ok, input} = apply(module, producer, [value, %{}])
      signature = :crypto.sign(:eddsa, :none, input.message, [private, :ed25519])
      assert {:ok, compact} = module.assemble_compact(input, signature, %{})
      assert {:ok, _} = apply(module, decoder, [compact, %{}])
      assert {:ok, _} = apply(module, verifier, [compact, context])
      assert @invalid == apply(module, decoder, [credentials.proof, %{}])
      assert @invalid == apply(module, verifier, [credentials.proof, context])
      assert @invalid == Artifact.decode_proof(compact, %{})
      assert @invalid == Artifact.check_envelope(%{credentials | proof: compact}, expected)
    end
  end

  defp assert_case(corpus, case_obj) do
    selected = %{corpus | cases: [{"cross-profile", [case_obj]}]}

    assert [{"cross-profile", [%{agree: true}]}] = Runner.run(selected),
           "#{corpus.major} #{case_obj["surface"]} #{case_obj["id"]}"
  end

  defp artifact_control do
    profile =
      File.read!("priv/conformance/application-profiles/detached-artifact/profile.json")
      |> :json.decode()

    values = profile["expected"]

    expected = %Artifact.ExpectedArtifact{
      trusted_issuer: %TrustedIssuer{
        key_id: profile["issuer"]["key_id"],
        public_key: raw(profile["issuer"]["public_key"])
      },
      issuer: values["issuer"],
      audience: values["audience"],
      invocation_id: values["invocation_id"],
      operation: values["operation"],
      cast_arguments: tagged(values["cast_arguments"]),
      artifact_digest: raw(values["artifact_digest"]),
      artifact_format: values["artifact_format"],
      evaluation_time: values["evaluation_time"],
      clock_skew: values["clock_skew"],
      proof_max_age: values["proof_max_age"],
      nonce: :not_required,
      bounds: %{}
    }

    cases =
      File.read!("priv/conformance/application-profiles/detached-artifact/proof-cases.json")
      |> :json.decode()

    control =
      Enum.find(
        cases,
        &(&1["expected"]["verify"] == "valid" and not Map.has_key?(&1, "expected_overrides") and
            not Map.has_key?(&1, "grant_compact"))
      )

    assert control != nil, "independent positive artifact control not found"
    {%Credentials{grant: profile["grant_compact"], proof: control["compact"]}, expected}
  end

  defp raw(value), do: Base.url_decode64!(value, padding: false)

  defp tagged(value) do
    {:ok, tagged} = value |> :json.encode() |> IO.iodata_to_binary() |> Json.decode(%{})
    tagged
  end
end
