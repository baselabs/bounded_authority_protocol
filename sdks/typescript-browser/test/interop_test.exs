defmodule BoundedAuthorityProtocol.TypeScriptBrowserInteropTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer, as: Answer
  alias BoundedAuthorityProtocol.Delegation
  alias BoundedAuthorityProtocol.V1.{Credentials, HistoricalPublicKey, Json, TrustedIssuer}

  @script Path.expand("emit-interop.mjs", __DIR__)
  @nonce {:required, "browser-interop-challenge"}

  setup_all do
    {:ok, %{modules: emit([]), bundle: emit(["--bundle"])}}
  end

  for mode <- [:modules, :bundle] do
    test "Elixir verifies the TypeScript detached device-result proof from #{mode}", context do
      v = Map.fetch!(context, unquote(mode))
      {:ok, artifact_digest} = Artifact.artifact_digest(raw(v["artifactBytes"]), %{})
      assert artifact_digest == raw(v["artifactDigest"])
      {:ok, arguments} = Json.decode(v["argumentsJson"], %{})
      credentials = %Credentials{grant: v["grant"], proof: v["artifact"]}

      expected = %Artifact.ExpectedArtifact{
        trusted_issuer: issuer_key(v),
        issuer: v["issuer"],
        audience: v["audience"],
        invocation_id: v["invocationId"],
        operation: "record.submit",
        cast_arguments: arguments,
        artifact_digest: artifact_digest,
        artifact_format: v["artifactFormat"],
        evaluation_time: 200,
        clock_skew: 0,
        proof_max_age: 30,
        nonce: @nonce,
        bounds: %{}
      }

      assert {:ok, facts} = Artifact.check_envelope(credentials, expected)
      assert facts.artifact_format == "example.device-result.v1"
      assert facts.artifact_digest == artifact_digest
      assert facts.authorization == :not_evaluated

      {:ok, changed_digest} = Artifact.artifact_digest(raw(v["artifactBytes"]) <> "\n", %{})

      assert {:error, :invalid} =
               Artifact.check_envelope(credentials, %{expected | artifact_digest: changed_digest})
    end
  end

  test "Elixir verifies the TypeScript permission answer and its selected option", %{modules: v} do
    {:ok, arguments} = Json.decode(v["argumentsJson"], %{})

    request = %Answer.Request{
      operation: "record.submit",
      cast_arguments: arguments,
      session_id: "session: opaque"
    }

    expected = %Answer.ExpectedAnswer{
      trusted_issuer: issuer_key(v),
      issuer: v["issuer"],
      audience: v["audience"],
      invocation_id: v["invocationId"],
      request: request,
      allowed_options: ["allow-once", "deny"],
      evaluation_time: 200,
      clock_skew: 0,
      proof_max_age: 30,
      nonce: @nonce,
      bounds: %{}
    }

    envelope = %Answer.Envelope{
      grant: v["grant"],
      proof: v["answer"],
      selected_option: "allow-once"
    }

    assert {:ok, facts} = Answer.check_envelope(envelope, expected)
    assert facts.selected_option == "allow-once"
    assert facts.authorization == :not_evaluated

    assert {:error, :invalid} =
             Answer.check_envelope(%{envelope | selected_option: "deny"}, expected)
  end

  test "Elixir verifies the TypeScript depth-one link and rejects reuse as a second link", %{
    modules: v
  } do
    chain = %Delegation.Chain{
      grants: [v["grant"], v["delegated"]],
      withdrawal_assertion: v["withdrawalAssertion"],
      withdrawal_content: raw(v["withdrawalContent"])
    }

    expected = %Delegation.Expected{
      root_keys: [
        %HistoricalPublicKey{
          key_id: v["keyId"],
          public_key: raw(v["rootPublicKey"]),
          valid_from: 0,
          valid_before: :unbounded
        }
      ],
      issuer: v["issuer"],
      audience: v["audience"],
      max_depth: 1,
      max_withdrawal_age: 30,
      evaluation_time: 200,
      clock_skew: 0,
      bounds: %{}
    }

    assert {:ok, facts} = Delegation.check_chain(chain, expected)
    assert facts.depth == 1
    assert facts.holder_thumbprint == raw(v["leafThumbprint"])
    assert facts.authorization == :not_evaluated
    repeated = %{chain | grants: chain.grants ++ [v["delegated"]]}
    assert {:error, :invalid} = Delegation.check_chain(repeated, %{expected | max_depth: 2})
  end

  defp issuer_key(v) do
    %TrustedIssuer{key_id: v["keyId"], public_key: raw(v["rootPublicKey"])}
  end

  defp emit(args) do
    {output, status} = System.cmd("node", [@script | args])
    assert status == 0, "TypeScript vector producer #{inspect(args)} exited with status #{status}"
    :json.decode(output)
  end

  defp raw(value), do: Base.url_decode64!(value, padding: false)
end
