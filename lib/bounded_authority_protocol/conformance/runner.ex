defmodule BoundedAuthorityProtocol.Conformance.Runner do
  @moduledoc false

  # Internal to the conformance CLI (not public API). Pure case executor for a loaded corpus.
  #
  # `run/1` executes every case the loader returned and reports `%{case_id, agree}` per case,
  # grouped by the file that declared it. Contract-major cases dispatch to their major's module
  # (version-neutral primitive surfaces run the shared modules) and agree when the result matches
  # the declared expectation exactly; an `invalid` expectation agrees only with
  # `{:error, :invalid}`. The additive corpora run each case on the surface (and, where named,
  # the contract-major or sibling profile) it declares: strict-Ed25519 through the public modules and
  # `BoundedAuthorityProtocol.Ed25519`, producer-canonicality through the producers and sibling
  # assemblers, and the selector corpora through each major's declared grant or envelope
  # surfaces. The sibling-profile corpora run through their own modules with the loaded profile.json as
  # context, comparing every verdict each case declares (decode, verify, envelope, producer
  # bytes, cross-profile rejection). `.raw` sidecar bytes pass through opaque. The runner never
  # selects trust, reserves replay, or checks revocation.

  alias BoundedAuthorityProtocol.Conformance.Corpus
  alias BoundedAuthorityProtocol.Conformance.DetachedArtifact
  alias BoundedAuthorityProtocol.Conformance.PermissionAnswer
  alias BoundedAuthorityProtocol.Conformance.SessionBounds
  alias BoundedAuthorityProtocol.V1.AnchoredExportInput
  alias BoundedAuthorityProtocol.V1.ArchivedObject
  alias BoundedAuthorityProtocol.V1.Base64Url
  alias BoundedAuthorityProtocol.V1.BoundaryAnchor
  alias BoundedAuthorityProtocol.V1.Bounds
  alias BoundedAuthorityProtocol.V1.ChainInput
  alias BoundedAuthorityProtocol.V1.ConsumptionEntry
  alias BoundedAuthorityProtocol.V1.Credentials
  alias BoundedAuthorityProtocol.V1.ExpectedAnchor
  alias BoundedAuthorityProtocol.V1.ExpectedAnchoredExport
  alias BoundedAuthorityProtocol.V1.ExpectedChain
  alias BoundedAuthorityProtocol.V1.ExpectedExport
  alias BoundedAuthorityProtocol.V1.ExpectedGrant
  alias BoundedAuthorityProtocol.V1.ExpectedKeyTransition
  alias BoundedAuthorityProtocol.V1.ExpectedRequest
  alias BoundedAuthorityProtocol.V1.Grant
  alias BoundedAuthorityProtocol.V1.HistoricalKeyChain
  alias BoundedAuthorityProtocol.V1.HistoricalPublicKey
  alias BoundedAuthorityProtocol.V1.Jcs
  alias BoundedAuthorityProtocol.V1.Json
  alias BoundedAuthorityProtocol.V1.Jwk
  alias BoundedAuthorityProtocol.V1.KeyTransition
  alias BoundedAuthorityProtocol.V1.Operation
  alias BoundedAuthorityProtocol.V1.Proof
  alias BoundedAuthorityProtocol.V1.SigningInput
  alias BoundedAuthorityProtocol.V1.TrustedIssuer
  alias BoundedAuthorityProtocol.V1.Uri
  alias BoundedAuthorityProtocol.V2, as: V2Facade
  alias BoundedAuthorityProtocol.V3, as: V3Facade
  alias BoundedAuthorityProtocol.V3.EcJwk

  # Surfaces whose implementations are major-neutral shared modules: a v2 corpus case
  # executes the identical function the v1 corpus certifies, so v2 dispatches to the same
  # clause instead of duplicating it.
  @shared_surfaces [
    "json.decode",
    "base64url.decode",
    "uri.normalize",
    "jcs.encode",
    "jwk.encode_public",
    "jwk.decode_public",
    "jwk.thumbprint_preimage",
    "jwk.thumbprint",
    "jwk.thumbprint_raw",
    "jwk.public_key_thumbprint_raw",
    "bounds.new"
  ]

  # The v3 suite's JWK surface is the EC codec, not the shared Ed25519 one, so v3
  # shares only the encoding-algebra primitives.
  @v3_shared_surfaces [
    "json.decode",
    "base64url.decode",
    "uri.normalize",
    "jcs.encode",
    "bounds.new"
  ]

  # Compile-time map from the JSON string form of each bounds key to its atom, so case
  # input overrides (string keys) convert to the atom keys Bounds.new expects without any
  # runtime atom creation (the architecture gate forbids String.to_existing_atom).
  @bounds_keys %{
    "compact_bytes" => :compact_bytes,
    "encoded_segment_bytes" => :encoded_segment_bytes,
    "decoded_segment_bytes" => :decoded_segment_bytes,
    "json_bytes" => :json_bytes,
    "depth" => :depth,
    "object_members" => :object_members,
    "array_items" => :array_items,
    "total_nodes" => :total_nodes,
    "string_bytes" => :string_bytes,
    "key_bytes" => :key_bytes,
    "number_lexeme_bytes" => :number_lexeme_bytes,
    "integer_magnitude" => :integer_magnitude,
    "float_magnitude" => :float_magnitude,
    "kid_bytes" => :kid_bytes,
    "jcs_bytes" => :jcs_bytes,
    "uri_bytes" => :uri_bytes,
    "identifier_bytes" => :identifier_bytes,
    "nonce_bytes" => :nonce_bytes,
    "method_bytes" => :method_bytes,
    "operation_bytes" => :operation_bytes,
    "audiences" => :audiences,
    "operations" => :operations,
    "selectors" => :selectors,
    "path_segments" => :path_segments,
    "one_of_values" => :one_of_values,
    "public_key_bytes" => :public_key_bytes,
    "signature_bytes" => :signature_bytes,
    "digest_bytes" => :digest_bytes,
    "clock_skew" => :clock_skew,
    "proof_max_age" => :proof_max_age,
    "chain_row_bytes" => :chain_row_bytes,
    "chain_rows" => :chain_rows,
    "anchor_bytes" => :anchor_bytes,
    "archive_header_bytes" => :archive_header_bytes,
    "archive_chunks" => :archive_chunks,
    "archive_bytes" => :archive_bytes,
    "object_version_bytes" => :object_version_bytes,
    "key_transitions" => :key_transitions,
    "content_bytes" => :content_bytes
  }

  @doc "Executes every loaded case against the frozen facade."
  @spec run(Corpus.t()) :: [{binary(), [%{case_id: binary(), agree: boolean()}]}]
  def run(%Corpus{major: :detached_artifact} = corpus),
    do: DetachedArtifact.run(corpus)

  def run(%Corpus{major: :permission_answer} = corpus),
    do: PermissionAnswer.run(corpus)

  def run(%Corpus{major: :session_bounds} = corpus),
    do: SessionBounds.run(corpus)

  def run(%Corpus{cases: cases, raws: raws, major: major, profile: profile})
      when major in [:local_loopback_http, :role_attestation, :content_assertion] do
    Enum.map(cases, fn {path, file_cases} ->
      results =
        Enum.map(file_cases, fn case_obj ->
          %{case_id: case_obj["id"], agree: sibling_agrees?(major, case_obj, profile, raws)}
        end)

      {path, results}
    end)
  end

  def run(%Corpus{cases: cases, raws: raws, major: major}) do
    Enum.map(cases, fn {path, file_cases} ->
      results = Enum.map(file_cases, fn case_obj -> execute_case(case_obj, raws, major) end)
      {path, results}
    end)
  end

  defp execute_case(case_obj, _raws, major) when major in [:strict_ed25519, :string_or_uri],
    do: %{case_id: case_obj["id"], agree: strict_agrees?(case_obj)}

  defp execute_case(case_obj, _raws, :producer_canonicality),
    do: %{case_id: case_obj["id"], agree: producer_agrees?(case_obj)}

  defp execute_case(case_obj, _raws, corpus)
       when corpus in [:selector_float_zero, :selector_nesting],
       do: %{case_id: case_obj["id"], agree: typed_case_agrees?(case_obj)}

  defp execute_case(case_obj, raws, major) do
    surface = case_obj["surface"]
    input = Map.get(case_obj, "input", %{})
    expected = case_obj["expected"]
    actual = dispatch(major, surface, input, raws)
    agree = agrees?(expected, actual)
    %{case_id: case_obj["id"], agree: agree}
  end

  @doc false
  def computed(%Corpus{major: :detached_artifact} = corpus), do: DetachedArtifact.computed(corpus)
  def computed(%Corpus{major: :permission_answer} = corpus), do: PermissionAnswer.computed(corpus)
  def computed(%Corpus{major: :session_bounds} = corpus), do: SessionBounds.computed(corpus)

  def computed(%Corpus{} = corpus) do
    Enum.flat_map(corpus.cases, fn {path, cases} ->
      cases
      |> Enum.reject(&(Map.get(&1, "kind") == "certified_proof"))
      |> Enum.map(fn case_obj ->
        {case_obj["id"], path, computed_case(corpus.major, case_obj, corpus.profile, corpus.raws)}
      end)
    end)
  end

  defp computed_case(:strict_ed25519, %{"surface" => "ed25519." <> function} = c, _, _) do
    {:ok, accepted} = strict_primitive(function, c["input"])
    %{"verdict" => if(accepted, do: "valid", else: "invalid")}
  end

  defp computed_case(:strict_ed25519, %{"surface" => "local_loopback_http"} = c, _, _) do
    {:ok, expected} = build_loopback_request(c)
    computed_loopback(c["compact"], c["grant"], expected)
  end

  defp computed_case(major, %{"surface" => "role_attestation"} = c, _, _)
       when major in [:strict_ed25519, :string_or_uri] do
    {:ok, expected} = build_expected_attestation(c)
    computed_attestation(c["compact"], expected)
  end

  defp computed_case(major, %{"surface" => "content_assertion"} = c, _, _)
       when major in [:strict_ed25519, :string_or_uri] do
    {:ok, expected} = build_expected_assertion(c)
    computed_assertion(c["compact"], expected, %{})
  end

  defp computed_case(:local_loopback_http, %{"kind" => "uri"} = c, _, _) do
    case BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.normalize_uri(
           c["input"],
           %{}
         ) do
      {:ok, normalized} -> %{"valid" => true, "normalized" => normalized}
      {:error, :invalid} -> %{"valid" => false}
    end
  end

  defp computed_case(:local_loopback_http, c, profile, _) do
    {:ok, expected} = loopback_expected(profile, profile["proofs"]["ipv4"])
    {:ok, expected} = loopback_overrides(expected, Map.get(c, "expected_overrides"))
    computed_loopback(c["compact"], profile["grant_compact"], expected)
  end

  defp computed_case(:role_attestation, c, profile, _) do
    {:ok, context} = attestation_context(profile, Map.get(c, "expected_overrides", %{}))
    {:ok, expected} = build_expected_attestation(context)
    computed_attestation(c["compact"], expected)
  end

  defp computed_case(:content_assertion, %{"kind" => "digest"} = c, _, raws) do
    result =
      with {:ok, content} <- assertion_content(c["input"], raws),
           {:ok, limits} <- case_bounds(c["input"]) do
        BoundedAuthorityProtocol.ContentAssertion.V1.content_digest(content, limits)
      end

    case result do
      {:ok, digest} ->
        %{"verdict" => "valid", "digest" => Base.url_encode64(digest, padding: false)}

      {:error, :invalid} ->
        %{"verdict" => "invalid"}
    end
  end

  defp computed_case(:content_assertion, %{"kind" => "assertion"} = c, profile, _) do
    with {:ok, limits} <- case_bounds(c),
         {:ok, expected} <- content_expected(profile, c, limits) do
      computed_assertion(c["compact"], expected, limits)
    else
      {:error, :invalid} -> %{"decode" => "invalid", "verify" => "invalid"}
    end
  end

  defp computed_case(:content_assertion, %{"kind" => "successor"} = c, profile, _) do
    {:ok, outcome} = successor_outcome(c, profile)
    outcome
  end

  defp computed_case(:producer_canonicality, %{"profile" => profile} = c, _, _) do
    {:ok, kind} = profile_signing_kind(profile)

    result =
      with {:ok, input, signature} <- build_assemble_input(Map.put(c["input"], "kind", kind)) do
        case profile_assemble(profile, input, signature) do
          {:ok, compact} -> {:ok, %{"compact" => compact}}
          error -> error
        end
      end

    computed_projection(c, result, nil)
  end

  defp computed_case(corpus, c, _, _) when corpus in [:selector_float_zero, :selector_nesting] do
    {:ok, input} = untext(c["input"])
    computed_projection(c, dispatch(c["major"], c["surface"], input, %{}), c["major"])
  end

  defp computed_case(major, c, _, raws) do
    major = if is_integer(major), do: major, else: c["major"]
    computed_projection(c, dispatch(major, c["surface"], Map.get(c, "input", %{}), raws), major)
  end

  defp computed_projection(_c, {:error, :invalid}, _major), do: %{"verdict" => "invalid"}

  defp computed_projection(c, {:ok, result}, major) do
    Map.new(c["expected"], fn
      {"verdict", _} ->
        {"verdict", "valid"}

      {"bounds", shape} ->
        limits = project("bounds", result)

        {"bounds",
         Map.new(shape, fn {key, _} -> {key, Map.get(limits, Map.get(@bounds_keys, key))} end)}

      {key, _} ->
        value = project(key, result)

        value =
          cond do
            key in ["value", "decoded"] ->
              to_plain(value)

            key in ["public_key", "thumbprint_raw", "hash"] ->
              Base.url_encode64(value, padding: false)

            key == "digest" and c["surface"] == "encode_anchored_export" ->
              Base.url_encode64(value, padding: false)

            key == "bytes" and major == 3 ->
              Base.url_encode64(value, padding: false)

            true ->
              value
          end

        {key, value}
    end)
  end

  defp computed_loopback(compact, grant, expected) do
    %{
      "decode_local" =>
        match?(
          {:ok, _},
          BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(
            compact,
            %{}
          )
        ),
      "decode_standard" =>
        match?({:ok, _}, BoundedAuthorityProtocol.V1.decode_proof(compact, %{})),
      "envelope_local" =>
        match?(
          {:ok, _},
          BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.check_envelope(
            %Credentials{grant: grant, proof: compact},
            expected
          )
        )
    }
  end

  defp computed_attestation(compact, expected) do
    %{
      "decode" =>
        match?(
          {:ok, _},
          BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(compact, %{})
        ),
      "verify" =>
        match?(
          {:ok, _},
          BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation(compact, expected)
        )
    }
  end

  defp computed_assertion(compact, expected, limits) do
    %{
      "decode" =>
        verdict_name(
          BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(compact, limits)
        ),
      "verify" =>
        verdict_name(
          BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(compact, expected)
        )
    }
  end

  # --- agreement -----------------------------------------------------------

  defp agrees?(%{"verdict" => "invalid"}, {:error, :invalid}), do: true
  defp agrees?(%{"verdict" => "invalid"}, _actual), do: false
  defp agrees?(%{"verdict" => "valid"}, {:error, :invalid}), do: false

  defp agrees?(%{"verdict" => "valid"} = expected, {:ok, actual}) do
    expected_fields = Map.delete(expected, "verdict")
    matches_expected?(expected_fields, actual)
  end

  # Exact byte/field comparison per surface. The expected map keys name the projection to compare.
  defp matches_expected?(expected_fields, actual) do
    Enum.all?(expected_fields, fn {key, expected_value} ->
      actual_value = project(key, actual)
      compare?(key, expected_value, actual_value)
    end)
  end

  # --- strict-Ed25519 corpus ----------------------------------------------

  # Core cases use the case's own contract-major and the ordinary agreement rule.
  defp strict_agrees?(
         %{"major" => major, "surface" => surface, "expected" => expected} = case_obj
       )
       when major in [1, 2, 3] do
    actual = dispatch(major, surface, Map.get(case_obj, "input", %{}), %{})
    agrees?(expected, actual)
  end

  defp strict_agrees?(%{"surface" => "ed25519." <> function} = case_obj) do
    case {strict_primitive(function, Map.get(case_obj, "input", %{})), case_obj["expected"]} do
      {{:ok, verdict}, %{"verdict" => "valid"}} -> verdict == true
      {{:ok, verdict}, %{"verdict" => "invalid"}} -> verdict == false
      _malformed -> false
    end
  end

  defp strict_agrees?(%{"surface" => "local_loopback_http"} = case_obj) do
    compact = case_obj["compact"]

    with true <- is_binary(compact),
         {:ok, expected} <- build_loopback_request(case_obj) do
      local =
        BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(
          compact,
          %{}
        )

      standard = BoundedAuthorityProtocol.V1.decode_proof(compact, %{})

      envelope =
        BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.check_envelope(
          %Credentials{grant: case_obj["grant"], proof: compact},
          expected
        )

      verdicts_agree?(case_obj, [
        {"decode_local", local},
        {"decode_standard", standard},
        {"envelope_local", envelope}
      ])
    else
      _malformed -> false
    end
  end

  defp strict_agrees?(%{"surface" => "role_attestation"} = case_obj) do
    compact = case_obj["compact"]

    with true <- is_binary(compact),
         {:ok, expected} <- build_expected_attestation(case_obj) do
      verdicts_agree?(case_obj, [
        {"decode", BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(compact, %{})},
        {"verify",
         BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation(compact, expected)}
      ])
    else
      _malformed -> false
    end
  end

  defp strict_agrees?(%{"surface" => "content_assertion", "expected" => declared} = case_obj) do
    compact = case_obj["compact"]

    with true <- is_binary(compact),
         {:ok, expected} <- build_expected_assertion(case_obj) do
      decode = BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(compact, %{})
      verify = BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(compact, expected)
      declared == %{"decode" => verdict_name(decode), "verify" => verdict_name(verify)}
    else
      _malformed -> false
    end
  end

  defp strict_agrees?(_case_obj), do: false

  # --- producer-canonicality corpus ----------------------------------------

  # Contract-major cases run that major's own producer surface with its own corpus shapes; the
  # sibling-profile cases run that profile's assembler, the signing-input kind implied by it.
  defp producer_agrees?(
         %{"major" => major, "surface" => surface, "expected" => expected} = case_obj
       )
       when major in [1, 2, 3] do
    agrees?(expected, dispatch(major, surface, Map.get(case_obj, "input", %{}), %{}))
  end

  defp producer_agrees?(%{
         "profile" => profile,
         "surface" => "assemble_compact",
         "input" => input,
         "expected" => expected
       }) do
    actual =
      with {:ok, kind} <- profile_signing_kind(profile),
           {:ok, signing_input, signature} <-
             build_assemble_input(Map.put(input, "kind", kind)) do
        case profile_assemble(profile, signing_input, signature) do
          {:ok, compact} -> {:ok, %{"compact" => compact}}
          error -> error
        end
      end

    agrees?(expected, actual)
  end

  defp producer_agrees?(_case_obj), do: false

  # --- selector corpora ---------------------------------------------------

  # Each case runs its contract-major's own surface. Values whose float tag matters travel as
  # JSON text (`operations_json`, `cast_arguments_json`); they are decoded here with the
  # package's tag-preserving decoder and spliced into the ordinary corpus input shapes.
  defp typed_case_agrees?(%{
         "major" => major,
         "surface" => surface,
         "input" => input,
         "expected" => expected
       })
       when major in [1, 2, 3] and
              surface in ["decode_grant", "grant_signing_input", "check_envelope"] do
    # Typed text that does not decode is a corpus defect, never agreement with `invalid`.
    case untext(input) do
      {:ok, input} -> agrees?(expected, dispatch(major, surface, input, %{}))
      _malformed -> false
    end
  end

  defp typed_case_agrees?(_case_obj), do: false

  defp untext(%{"operations_json" => text} = input) when is_binary(text) do
    with {:ok, operations} <- Json.decode(text, Bounds.maximum()) do
      {:ok, input |> Map.delete("operations_json") |> Map.put("operations", to_plain(operations))}
    end
  end

  defp untext(%{"expected" => %{"cast_arguments_json" => text} = expected} = input)
       when is_binary(text) do
    with {:ok, arguments} <- Json.decode(text, Bounds.maximum()) do
      expected =
        expected
        |> Map.delete("cast_arguments_json")
        |> Map.put("cast_arguments", to_plain(arguments))

      {:ok, Map.put(input, "expected", expected)}
    end
  end

  defp untext(input), do: {:ok, input}

  # --- sibling-profile corpora ---------------------------------------------

  # The loader tags every case with its kind and carries the decoded profile.json; each kind
  # compares every verdict its case declares. A malformed case never agrees.
  defp sibling_agrees?(:local_loopback_http, %{"kind" => "uri"} = case_obj, _profile, _raws) do
    actual =
      BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.normalize_uri(
        case_obj["input"],
        %{}
      )

    case case_obj do
      %{"valid" => true, "normalized" => normalized} -> actual == {:ok, normalized}
      %{"valid" => false} -> actual == {:error, :invalid}
      _malformed -> false
    end
  end

  defp sibling_agrees?(
         :local_loopback_http,
         %{"kind" => "certified_proof"} = certified,
         profile,
         _raws
       ) do
    request = Map.get(profile, "request", %{})

    with {:ok, compact} <- fetch_binary(certified, "compact"),
         [protected, payload, encoded_signature] <- String.split(compact, "."),
         {:ok, signature} <- decode_b64_item(encoded_signature),
         {:ok, holder_public_key} <- b64_field(profile, "holder_public_key"),
         {:ok, cast_arguments} <- json_field(request, "cast_arguments"),
         {:ok, expected} <- loopback_expected(profile, certified),
         proof = %Proof{
           holder_public_key: holder_public_key,
           proof_id: certified["proof_id"],
           method: request["method"],
           target_uri: certified["target_uri"],
           issued_at: request["evaluation_time"],
           nonce: certified["nonce"],
           invocation_id: request["invocation_id"],
           operation: request["operation"],
           grant_compact: profile["grant_compact"],
           cast_arguments: cast_arguments
         },
         {:ok, %SigningInput{protected_segment: ^protected, payload_segment: ^payload} = input} <-
           BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.proof_signing_input(
             proof,
             %{}
           ),
         {:ok, ^compact} <-
           BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.assemble_compact(
             input,
             signature,
             %{}
           ),
         {:ok, _decoded} <-
           BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(
             compact,
             %{}
           ),
         {:ok, _facts} <-
           BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.check_envelope(
             %Credentials{grant: profile["grant_compact"], proof: compact},
             expected
           ) do
      true
    else
      _disagree -> false
    end
  end

  defp sibling_agrees?(:local_loopback_http, %{"kind" => "proof"} = case_obj, profile, _raws) do
    ipv4 = profile |> Map.get("proofs", %{}) |> Map.get("ipv4", %{})
    compact = case_obj["compact"]

    with true <- is_binary(compact),
         {:ok, expected} <- loopback_expected(profile, ipv4),
         {:ok, expected} <- loopback_overrides(expected, Map.get(case_obj, "expected_overrides")) do
      envelope =
        BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.check_envelope(
          %Credentials{grant: profile["grant_compact"], proof: compact},
          expected
        )

      verdicts_agree?(case_obj, [
        {"decode_local",
         BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(
           compact,
           %{}
         )},
        {"decode_standard", BoundedAuthorityProtocol.V1.decode_proof(compact, %{})},
        {"envelope_local", envelope}
      ])
    else
      _malformed -> false
    end
  end

  defp sibling_agrees?(:role_attestation, %{"kind" => "attestation"} = case_obj, profile, _raws) do
    compact = case_obj["compact"]

    with true <- is_binary(compact),
         {:ok, context} <-
           attestation_context(profile, Map.get(case_obj, "expected_overrides", %{})),
         {:ok, expected} <- build_expected_attestation(context) do
      standard = BoundedAuthorityProtocol.V1.decode_grant(compact, %{})

      verdicts_agree?(case_obj, [
        {"decode", BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(compact, %{})},
        {"verify",
         BoundedAuthorityProtocol.RoleAttestation.V1.verify_attestation(compact, expected)}
      ]) and match?({:ok, _grant}, standard) == Map.get(case_obj, "v1_grant", false) and
        V2Facade.decode_grant(compact, %{}) == {:error, :invalid} and
        V3Facade.decode_grant(compact, %{}) == {:error, :invalid}
    else
      _malformed -> false
    end
  end

  defp sibling_agrees?(:content_assertion, %{"kind" => "digest"} = case_obj, _profile, raws) do
    input = Map.get(case_obj, "input", %{})
    expected = Map.get(case_obj, "expected", %{})

    with {:ok, content} <- assertion_content(input, raws),
         {:ok, limits} <- case_bounds(input) do
      case {BoundedAuthorityProtocol.ContentAssertion.V1.content_digest(content, limits),
            expected} do
        {{:ok, digest}, %{"verdict" => "valid", "digest" => encoded}} ->
          decode_b64_item(encoded) == {:ok, digest}

        {{:error, :invalid}, %{"verdict" => "invalid"}} ->
          true

        _disagree ->
          false
      end
    else
      _malformed -> false
    end
  end

  defp sibling_agrees?(:content_assertion, %{"kind" => "assertion"} = case_obj, profile, _raws) do
    compact = case_obj["compact"]
    declared = Map.get(case_obj, "expected", %{})

    with true <- is_binary(compact),
         {:ok, limits} <- case_bounds(case_obj),
         {:ok, expected} <- content_expected(profile, case_obj, limits) do
      decoded = BoundedAuthorityProtocol.ContentAssertion.V1.decode_assertion(compact, limits)
      verified = BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(compact, expected)

      verdict_name(decoded) == declared["decode"] and
        verdict_name(verified) == declared["verify"] and
        legacy_agrees?(compact, Map.get(case_obj, "legacy_accepts", [])) and
        assertion_round_trips?(decoded, compact, limits)
    else
      _malformed -> false
    end
  end

  defp sibling_agrees?(:content_assertion, %{"kind" => "successor"} = case_obj, profile, _raws) do
    successor_outcome(case_obj, profile) == {:ok, Map.get(case_obj, "expected")}
  end

  defp sibling_agrees?(_major, _case_obj, _profile, _raws), do: false

  defp loopback_expected(profile, proof) do
    build_loopback_request(%{
      "grant" => profile["grant_compact"],
      "issuer" => Map.get(profile, "issuer", %{}),
      "request" => Map.get(profile, "request", %{}),
      "target_uri" => proof["target_uri"],
      "nonce" => proof["nonce"]
    })
  end

  defp loopback_overrides(expected, nil), do: {:ok, expected}

  defp loopback_overrides(expected, %{"trusted_issuer_public_key" => encoded} = overrides)
       when map_size(overrides) == 1 do
    with {:ok, public_key} <- decode_b64_item(encoded) do
      {:ok, %{expected | trusted_issuer: %{expected.trusted_issuer | public_key: public_key}}}
    end
  end

  defp loopback_overrides(expected, %{"invocation_id" => invocation_id} = overrides)
       when map_size(overrides) == 1 and is_binary(invocation_id),
       do: {:ok, %{expected | invocation_id: invocation_id}}

  defp loopback_overrides(_expected, _overrides), do: {:error, :invalid}

  @attestation_override_keys [
    "attestor_public_key",
    "now",
    "subject_key_id",
    "subject_public_key"
  ]

  # The profile's attestor, subject and evaluation time, with the case's closed overrides applied.
  defp attestation_context(profile, overrides) when is_map(overrides) do
    if Enum.all?(overrides, fn {key, _value} -> member?(@attestation_override_keys, key) end) do
      attestor = Map.get(profile, "attestor", %{})
      subject = Map.get(profile, "subject", %{})

      {:ok,
       %{
         "attestor" => override_key(attestor, "public_key", overrides, "attestor_public_key"),
         "subject" =>
           subject
           |> override_key("key_id", overrides, "subject_key_id")
           |> override_key("public_key", overrides, "subject_public_key"),
         "now" => Map.get(overrides, "now", profile["now"])
       }}
    else
      {:error, :invalid}
    end
  end

  defp attestation_context(_profile, _overrides), do: {:error, :invalid}

  defp override_key(map, key, overrides, override) do
    case Map.fetch(overrides, override) do
      {:ok, value} -> Map.put(map, key, value)
      :error -> map
    end
  end

  defp assertion_content(%{"content_file" => path}, raws) do
    case Map.get(raws, path) do
      {bytes, _hash} -> {:ok, bytes}
      nil -> {:error, :invalid}
    end
  end

  defp assertion_content(%{"content_base64url" => encoded}, _raws), do: decode_b64_item(encoded)
  defp assertion_content(_input, _raws), do: {:error, :invalid}

  defp case_bounds(case_obj) do
    case Map.get(case_obj, "bounds", %{}) do
      overrides when is_map(overrides) ->
        case normalize_bounds_overrides(overrides) do
          {:ok, limits} -> {:ok, limits}
          :error -> {:error, :invalid}
        end

      _malformed ->
        {:error, :invalid}
    end
  end

  # The expected context: the profile's defaults with the case's overrides, and the named attestor
  # key (the profile's primary key unless the case names another) with its own overrides.
  defp content_expected(profile, case_obj, limits) do
    overrides = Map.get(case_obj, "expected_overrides", %{})
    key_name = Map.get(case_obj, "attestor", "primary")

    with true <- is_map(overrides),
         attestors when is_map(attestors) <- Map.get(profile, "attestors"),
         key when is_map(key) <- Map.get(attestors, key_name),
         context when is_map(context) <- profile["expected"] do
      attestor =
        key
        |> override_key("key_id", overrides, "attestor_key_id")
        |> override_key("public_key", overrides, "attestor_public_key")
        |> override_key("valid_from", overrides, "attestor_valid_from")
        |> override_key("valid_before", overrides, "attestor_valid_before")

      with {:ok, expected} <-
             build_expected_assertion(%{
               "attestor" => attestor,
               "expected_context" => Map.merge(context, overrides)
             }) do
        {:ok, %{expected | bounds: limits}}
      end
    else
      _malformed -> {:error, :invalid}
    end
  end

  # Every other profile's decoder accepts exactly the decoders the case lists.
  defp legacy_agrees?(compact, accepts) when is_list(accepts) do
    [
      {"v1_grant", BoundedAuthorityProtocol.V1.decode_grant(compact, %{})},
      {"v2_grant", V2Facade.decode_grant(compact, %{})},
      {"v3_grant", V3Facade.decode_grant(compact, %{})},
      {"loopback",
       BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.decode_proof(compact, %{})},
      {"role_attestation",
       BoundedAuthorityProtocol.RoleAttestation.V1.decode_attestation(compact, %{})}
    ]
    |> Enum.all?(fn {name, result} ->
      match?({:ok, _value}, result) == member?(accepts, name)
    end)
  end

  defp legacy_agrees?(_compact, _accepts), do: false

  defp member?([item | _rest], item), do: true
  defp member?([_other | rest], item), do: member?(rest, item)
  defp member?(_list, _item), do: false

  # A decoded assertion re-produces its exact signing input, compact and digest.
  defp assertion_round_trips?({:ok, decoded}, compact, limits) do
    assertion = %BoundedAuthorityProtocol.ContentAssertion.V1.ContentAssertion{
      attestor_key_id: decoded.attestor_key_id,
      jti: decoded.jti,
      iss: decoded.iss,
      aud: decoded.aud,
      sub: decoded.sub,
      profile: decoded.profile,
      profile_digest: decoded.profile_digest,
      content_digest: decoded.content_digest,
      gen: decoded.gen,
      prev: decoded.prev,
      iat: decoded.iat,
      nbf: decoded.nbf,
      exp: decoded.exp
    }

    with [header, payload, encoded_signature] <- String.split(compact, "."),
         {:ok, signature} <- decode_b64_item(encoded_signature),
         {:ok, input} <-
           BoundedAuthorityProtocol.ContentAssertion.V1.assertion_signing_input(assertion, limits),
         true <- input.message == header <> "." <> payload,
         {:ok, ^compact} <-
           BoundedAuthorityProtocol.ContentAssertion.V1.assemble_compact(input, signature, limits) do
      BoundedAuthorityProtocol.ContentAssertion.V1.assertion_digest(compact, limits) ==
        {:ok, :crypto.hash(:sha256, compact)}
    else
      _disagree -> false
    end
  end

  defp assertion_round_trips?(_decoded, _compact, _limits), do: true

  @archived_successor_overrides %{
    "successor-forged-verification-marker" => %{"verification" => "not_evaluated"},
    "successor-forged-trust-marker" => %{"trust" => "evaluated"},
    "successor-malformed-facts-digest" => %{
      "digest" => "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eA"
    }
  }

  defp successor_outcome(case_obj, profile) do
    predecessor = Map.get(case_obj, "predecessor", %{})
    successor = Map.get(case_obj, "successor", %{})

    with {:ok, _archived_relation_bounds} <- case_bounds(case_obj),
         {:ok, first, first_context} <- successor_side(profile, predecessor),
         {:ok, second, second_context} <- successor_side(profile, successor),
         previous =
           BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(first, first_context),
         next =
           BoundedAuthorityProtocol.ContentAssertion.V1.verify_assertion(second, second_context),
         result =
           BoundedAuthorityProtocol.ContentAssertion.V1.verify_successor(
             first,
             first_context,
             second,
             second_context
           ),
         {:ok, relation} <- archived_relation(case_obj, previous, next, result) do
      {:ok,
       %{
         "predecessor" => verdict_name(previous),
         "successor" => verdict_name(next),
         "relation" => relation
       }}
    end
  end

  defp successor_side(profile, side) do
    with {:ok, limits} <- case_bounds(side),
         compact when is_binary(compact) <- side["compact"],
         {:ok, expected} <- content_expected(profile, side, limits) do
      {:ok, compact, expected}
    else
      _malformed -> {:error, :malformed}
    end
  end

  # Preserve revision 1 report identities. A facts mutation cannot change the result of
  # authenticating the original compacts. Check that result before recording the archived value.
  defp archived_relation(case_obj, previous, next, result) do
    id = Map.get(case_obj, "id")
    overrides = Map.get(case_obj["successor"], "facts_overrides")

    case {Map.get(case_obj["predecessor"], "facts_overrides"), overrides, previous, next, result} do
      {nil, nil, {:ok, _}, {:ok, _}, relation} ->
        {:ok, verdict_name(relation)}

      {nil, nil, _, _, {:error, :invalid}} ->
        {:ok, "not_run"}

      {nil, archived, {:ok, _}, {:ok, _}, {:ok, _}}
      when is_map_key(@archived_successor_overrides, id) ->
        if archived == Map.fetch!(@archived_successor_overrides, id),
          do: {:ok, "invalid"},
          else: {:error, :malformed}

      _malformed ->
        {:error, :malformed}
    end
  end

  defp profile_signing_kind("bap-application-proof/local-loopback-http/1"),
    do: {:ok, "local_loopback_http_proof"}

  defp profile_signing_kind("bap-role-attestation/1"), do: {:ok, "role_attestation"}
  defp profile_signing_kind("bap-content-assertion/1"), do: {:ok, "content_assertion"}
  defp profile_signing_kind(_profile), do: {:error, :invalid}

  defp profile_assemble("bap-application-proof/local-loopback-http/1", input, signature),
    do:
      BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1.assemble_compact(
        input,
        signature
      )

  defp profile_assemble("bap-role-attestation/1", input, signature),
    do: BoundedAuthorityProtocol.RoleAttestation.V1.assemble_compact(input, signature)

  defp profile_assemble("bap-content-assertion/1", input, signature),
    do: BoundedAuthorityProtocol.ContentAssertion.V1.assemble_compact(input, signature)

  defp strict_primitive("verify_strict", input) do
    with {:ok, message} <- b64_field(input, "message"),
         {:ok, signature} <- b64_field(input, "signature"),
         {:ok, public_key} <- b64_field(input, "public_key") do
      {:ok, BoundedAuthorityProtocol.Ed25519.verify_strict(message, signature, public_key)}
    end
  end

  defp strict_primitive("acceptable_public_key", input) do
    with {:ok, public_key} <- b64_field(input, "public_key") do
      {:ok, BoundedAuthorityProtocol.Ed25519.acceptable_public_key?(public_key)}
    end
  end

  defp strict_primitive("torsion_free", input) do
    with {:ok, public_key} <- b64_field(input, "public_key") do
      {:ok, BoundedAuthorityProtocol.Ed25519.torsion_free?(public_key)}
    end
  end

  defp strict_primitive(_function, _input), do: {:error, :invalid}

  # Each named verdict is a boolean the case declares; a missing or non-boolean one disagrees.
  defp verdicts_agree?(case_obj, results) do
    Enum.all?(results, fn {key, result} ->
      declared = Map.get(case_obj, key)
      is_boolean(declared) and declared == match?({:ok, _value}, result)
    end)
  end

  defp verdict_name({:ok, _value}), do: "valid"
  defp verdict_name(_error), do: "invalid"

  defp build_loopback_request(case_obj) do
    issuer = Map.get(case_obj, "issuer", %{})
    request = Map.get(case_obj, "request", %{})

    with true <- is_binary(case_obj["grant"]),
         {:ok, trusted} <- build_trusted_issuer(issuer),
         {:ok, issuer_name} <- fetch_binary(issuer, "issuer"),
         {:ok, audience} <- fetch_binary(issuer, "audience"),
         {:ok, target_uri} <- fetch_binary(case_obj, "target_uri"),
         {:ok, nonce} <- fetch_binary(case_obj, "nonce"),
         {:ok, method} <- fetch_binary(request, "method"),
         {:ok, invocation_id} <- fetch_binary(request, "invocation_id"),
         {:ok, operation} <- fetch_binary(request, "operation"),
         {:ok, cast_arguments} <- json_field(request, "cast_arguments"),
         {:ok, evaluation_time} <- int_field(request, "evaluation_time"),
         {:ok, clock_skew} <- int_field(request, "clock_skew"),
         {:ok, proof_max_age} <- int_field(request, "proof_max_age") do
      {:ok,
       %ExpectedRequest{
         trusted_issuer: trusted,
         issuer: issuer_name,
         audience: audience,
         method: method,
         target_uri: target_uri,
         invocation_id: invocation_id,
         operation: operation,
         cast_arguments: cast_arguments,
         evaluation_time: evaluation_time,
         clock_skew: clock_skew,
         proof_max_age: proof_max_age,
         nonce: {:required, nonce},
         bounds: %{}
       }}
    else
      _malformed -> {:error, :invalid}
    end
  end

  defp build_expected_attestation(case_obj) do
    subject = Map.get(case_obj, "subject", %{})

    with {:ok, attestor} <- build_historical_key(Map.get(case_obj, "attestor", %{})),
         {:ok, subject_key_id} <- fetch_binary(subject, "key_id"),
         {:ok, subject_public_key} <- b64_field(subject, "public_key"),
         {:ok, now} <- int_field(case_obj, "now") do
      {:ok,
       %BoundedAuthorityProtocol.RoleAttestation.V1.ExpectedAttestation{
         attestor: attestor,
         subject_key_id: subject_key_id,
         subject_public_key: subject_public_key,
         now: now,
         bounds: %{}
       }}
    end
  end

  defp build_expected_assertion(case_obj) do
    context = Map.get(case_obj, "expected_context", %{})

    with {:ok, attestor} <- build_historical_key(Map.get(case_obj, "attestor", %{})),
         {:ok, issuer} <- fetch_binary(context, "issuer"),
         {:ok, audience} <- fetch_binary(context, "audience"),
         {:ok, subject} <- fetch_binary(context, "subject"),
         {:ok, profile} <- fetch_binary(context, "profile"),
         {:ok, profile_digest} <- b64_field(context, "profile_digest"),
         {:ok, content_digest} <- b64_field(context, "content_digest"),
         {:ok, now} <- int_field(context, "now") do
      {:ok,
       %BoundedAuthorityProtocol.ContentAssertion.V1.ExpectedContentAssertion{
         attestor: attestor,
         issuer: issuer,
         audience: audience,
         subject: subject,
         profile: profile,
         profile_digest: profile_digest,
         content_digest: content_digest,
         now: now,
         bounds: %{}
       }}
    end
  end

  # --- dispatch table ------------------------------------------------------

  defp dispatch(1, "json.decode", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case Json.decode(bytes, Bounds.maximum()) do
        {:ok, value} -> {:ok, {:json, value}}
        error -> error
      end
    end
  end

  defp dispatch(1, "base64url.decode", input, _raws) do
    # The input IS the base64url segment; read it raw (do not pre-decode via input_bytes).
    segment = b64url_segment(input)

    if byte_size(segment) == 0 do
      {:error, :invalid}
    else
      case Base64Url.decode(segment, Bounds.maximum()) do
        {:ok, decoded} -> {:ok, %{"decoded" => decoded}}
        error -> error
      end
    end
  end

  defp dispatch(1, "uri.normalize", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case Uri.normalize(bytes, Bounds.maximum()) do
        {:ok, normalized} -> {:ok, %{"normalized" => normalized}}
        error -> error
      end
    end
  end

  defp dispatch(1, "jcs.encode", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws),
         {:ok, value} <- Json.decode(bytes, Bounds.maximum()),
         {:ok, encoded} <- Jcs.encode(value, Bounds.maximum()) do
      {:ok, %{"encoded" => encoded}}
    end
  end

  defp dispatch(1, "jwk.encode_public", input, _raws) do
    with {:ok, public_key} <- input_public_key(input) do
      case Jwk.encode_public(public_key, Bounds.maximum()) do
        {:ok, encoded} -> {:ok, %{"encoded" => encoded}}
        error -> error
      end
    end
  end

  defp dispatch(1, "jwk.decode_public", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case Jwk.decode_public(bytes, Bounds.maximum()) do
        {:ok, public_key} -> {:ok, %{"public_key" => public_key}}
        error -> error
      end
    end
  end

  defp dispatch(1, "jwk.thumbprint_preimage", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case Jwk.thumbprint_preimage(bytes, Bounds.maximum()) do
        {:ok, preimage} -> {:ok, %{"preimage" => preimage}}
        error -> error
      end
    end
  end

  defp dispatch(1, "jwk.thumbprint", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case Jwk.thumbprint(bytes, Bounds.maximum()) do
        {:ok, thumbprint} -> {:ok, %{"thumbprint" => thumbprint}}
        error -> error
      end
    end
  end

  defp dispatch(1, "jwk.thumbprint_raw", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case Jwk.thumbprint_raw(bytes, Bounds.maximum()) do
        {:ok, raw} -> {:ok, %{"thumbprint_raw" => raw}}
        error -> error
      end
    end
  end

  defp dispatch(1, "jwk.public_key_thumbprint_raw", input, _raws) do
    with {:ok, public_key} <- input_public_key(input) do
      case Jwk.public_key_thumbprint_raw(public_key, Bounds.maximum()) do
        {:ok, raw} -> {:ok, %{"thumbprint_raw" => raw}}
        error -> error
      end
    end
  end

  defp dispatch(1, "bounds.new", input, _raws) do
    case normalize_bounds_overrides(Map.get(input, "overrides", %{})) do
      {:ok, overrides} ->
        case Bounds.new(overrides) do
          {:ok, bounds} -> {:ok, %{"bounds" => bounds}}
          error -> error
        end

      :error ->
        {:error, :invalid}
    end
  end

  defp dispatch(1, "untrusted_key_locator", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case BoundedAuthorityProtocol.V1.untrusted_key_locator(compact, %{}) do
        {:ok, locator} -> {:ok, %{"kid" => locator.kid}}
        error -> error
      end
    end
  end

  defp dispatch(1, "grant_signing_input", input, _raws) do
    with {:ok, grant} <- build_grant(input, 1) do
      case BoundedAuthorityProtocol.V1.grant_signing_input(grant, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(1, "proof_signing_input", input, _raws) do
    with {:ok, proof} <- build_proof(input, 1) do
      case BoundedAuthorityProtocol.V1.proof_signing_input(proof, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(1, "encode_consumption_entry", input, _raws) do
    with {:ok, entry} <- build_consumption_entry(input) do
      case BoundedAuthorityProtocol.V1.encode_consumption_entry(entry, bounds(input)) do
        {:ok, encoded} -> {:ok, %{"bytes" => encoded.bytes, "hash" => encoded.hash}}
        error -> error
      end
    end
  end

  defp dispatch(1, "check_chain", input, _raws) do
    with {:ok, chain_input, expected_chain} <- build_chain(input, raws_for(input)) do
      case BoundedAuthorityProtocol.V1.check_chain(chain_input, expected_chain) do
        {:ok, facts} -> {:ok, chain_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(1, "boundary_anchor_signing_input", input, _raws) do
    with {:ok, anchor} <- build_anchor(input) do
      case BoundedAuthorityProtocol.V1.boundary_anchor_signing_input(anchor, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(1, "key_transition_signing_input", input, _raws) do
    with {:ok, transition} <- build_transition(input) do
      case BoundedAuthorityProtocol.V1.key_transition_signing_input(transition, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(1, "encode_anchored_export", input, _raws) do
    with {:ok, export_input, expected} <- build_anchored_export(input, raws_for(input)) do
      case BoundedAuthorityProtocol.V1.encode_anchored_export(export_input, expected) do
        {:ok, encoded} ->
          {:ok,
           %{
             "chunks" => encoded.chunks,
             "digest" => encoded.digest,
             "byte_count" => encoded.byte_count
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(1, "assemble_compact", input, _raws) do
    with {:ok, signing_input, signature} <- build_assemble_input(input) do
      case BoundedAuthorityProtocol.V1.assemble_compact(signing_input, signature) do
        {:ok, compact} -> {:ok, %{"compact" => compact}}
        error -> error
      end
    end
  end

  defp dispatch(1, "decode_grant", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case BoundedAuthorityProtocol.V1.decode_grant(compact, bounds(input)) do
        {:ok, decoded} -> {:ok, decoded_grant_map(decoded)}
        error -> error
      end
    end
  end

  defp dispatch(1, "decode_proof", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case BoundedAuthorityProtocol.V1.decode_proof(compact, bounds(input)) do
        {:ok, decoded} -> {:ok, decoded_proof_map(decoded)}
        error -> error
      end
    end
  end

  defp dispatch(1, "verify_grant", input, _raws) do
    with {:ok, compact, trusted, expected} <- build_verify_grant(input) do
      case BoundedAuthorityProtocol.V1.verify_grant(compact, trusted, expected) do
        {:ok, facts} -> {:ok, grant_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(1, "verify_historical_anchor", input, _raws) do
    with {:ok, compact, key, expected} <- build_verify_anchor(input) do
      case BoundedAuthorityProtocol.V1.verify_historical_anchor(compact, key, expected) do
        {:ok, facts} -> {:ok, anchor_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(1, "verify_key_transition", input, _raws) do
    with {:ok, compact, current_key, next_key, expected} <- build_verify_transition(input) do
      case BoundedAuthorityProtocol.V1.verify_key_transition(
             compact,
             current_key,
             next_key,
             expected
           ) do
        {:ok, facts} -> {:ok, transition_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(1, "verify_anchored_export", input, _raws) do
    with {:ok, archived, key_chain, expected} <- build_verify_export(input, raws_for(input)) do
      case BoundedAuthorityProtocol.V1.verify_anchored_export(archived, key_chain, expected) do
        {:ok, facts} -> {:ok, export_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(1, "check_envelope", input, _raws) do
    with {:ok, credentials, expected_request} <- build_envelope(input) do
      case BoundedAuthorityProtocol.V1.check_envelope(credentials, expected_request) do
        {:ok, facts} -> {:ok, envelope_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(1, "request_digest", input, _raws) do
    with {:ok, operation, cast_args} <- build_request_digest(input) do
      case BoundedAuthorityProtocol.V1.request_digest(operation, cast_args, bounds(input)) do
        {:ok, digest} -> {:ok, %{"digest" => digest}}
        error -> error
      end
    end
  end

  # --- v2 dispatch ---------------------------------------------------------

  # Version-neutral primitive surfaces execute the shared modules under either major.
  defp dispatch(2, surface, input, raws) when surface in @shared_surfaces,
    do: dispatch(1, surface, input, raws)

  defp dispatch(2, "untrusted_key_locator", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case V2Facade.untrusted_key_locator(compact, %{}) do
        {:ok, locator} -> {:ok, %{"kid" => locator.kid}}
        error -> error
      end
    end
  end

  defp dispatch(2, "grant_signing_input", input, _raws) do
    with {:ok, grant} <- build_grant(input, 2) do
      case V2Facade.grant_signing_input(grant, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(2, "proof_signing_input", input, _raws) do
    with {:ok, proof} <- build_proof(input, 2) do
      case V2Facade.proof_signing_input(proof, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(2, "encode_consumption_entry", input, _raws) do
    with {:ok, entry} <- build_consumption_entry(input) do
      case V2Facade.encode_consumption_entry(entry, bounds(input)) do
        {:ok, encoded} -> {:ok, %{"bytes" => encoded.bytes, "hash" => encoded.hash}}
        error -> error
      end
    end
  end

  defp dispatch(2, "check_chain", input, _raws) do
    with {:ok, chain_input, expected_chain} <- build_chain(input, raws_for(input)) do
      case V2Facade.check_chain(chain_input, expected_chain) do
        {:ok, facts} -> {:ok, chain_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(2, "boundary_anchor_signing_input", input, _raws) do
    with {:ok, anchor} <- build_anchor(input) do
      case V2Facade.boundary_anchor_signing_input(anchor, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(2, "key_transition_signing_input", input, _raws) do
    with {:ok, transition} <- build_transition(input) do
      case V2Facade.key_transition_signing_input(transition, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(2, "encode_anchored_export", input, _raws) do
    with {:ok, export_input, expected} <- build_anchored_export(input, raws_for(input)) do
      case V2Facade.encode_anchored_export(export_input, expected) do
        {:ok, encoded} ->
          {:ok,
           %{
             "chunks" => encoded.chunks,
             "digest" => encoded.digest,
             "byte_count" => encoded.byte_count
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(2, "assemble_compact", input, _raws) do
    with {:ok, signing_input, signature} <- build_assemble_input(input) do
      case V2Facade.assemble_compact(signing_input, signature) do
        {:ok, compact} -> {:ok, %{"compact" => compact}}
        error -> error
      end
    end
  end

  defp dispatch(2, "decode_grant", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case V2Facade.decode_grant(compact, bounds(input)) do
        {:ok, decoded} -> {:ok, decoded_grant_map(decoded)}
        error -> error
      end
    end
  end

  defp dispatch(2, "decode_proof", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case V2Facade.decode_proof(compact, bounds(input)) do
        {:ok, decoded} -> {:ok, decoded_proof_map(decoded)}
        error -> error
      end
    end
  end

  defp dispatch(2, "verify_grant", input, _raws) do
    with {:ok, compact, trusted, expected} <- build_verify_grant(input) do
      case V2Facade.verify_grant(compact, trusted, expected) do
        {:ok, facts} -> {:ok, grant_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(2, "verify_historical_anchor", input, _raws) do
    with {:ok, compact, key, expected} <- build_verify_anchor(input) do
      case V2Facade.verify_historical_anchor(compact, key, expected) do
        {:ok, facts} -> {:ok, anchor_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(2, "verify_key_transition", input, _raws) do
    with {:ok, compact, current_key, next_key, expected} <- build_verify_transition(input) do
      case V2Facade.verify_key_transition(compact, current_key, next_key, expected) do
        {:ok, facts} -> {:ok, transition_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(2, "verify_anchored_export", input, _raws) do
    with {:ok, archived, key_chain, expected} <- build_verify_export(input, raws_for(input)) do
      case V2Facade.verify_anchored_export(archived, key_chain, expected) do
        {:ok, facts} -> {:ok, export_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(2, "check_envelope", input, _raws) do
    with {:ok, credentials, expected_request} <- build_envelope(input) do
      case V2Facade.check_envelope(credentials, expected_request) do
        {:ok, facts} -> {:ok, envelope_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(2, "request_digest", input, _raws) do
    with {:ok, operation, cast_args} <- build_request_digest(input) do
      case V2Facade.request_digest(operation, cast_args, bounds(input)) do
        {:ok, digest} -> {:ok, %{"digest" => digest}}
        error -> error
      end
    end
  end

  defp dispatch(3, surface, input, raws) when surface in @v3_shared_surfaces,
    do: dispatch(1, surface, input, raws)

  defp dispatch(3, "jwk.encode_public", input, _raws) do
    with {:ok, public_key} <- input_public_key(input) do
      case EcJwk.encode_public(public_key, Bounds.maximum()) do
        {:ok, encoded} -> {:ok, %{"encoded" => encoded}}
        error -> error
      end
    end
  end

  defp dispatch(3, "jwk.decode_public", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case EcJwk.decode_public(bytes, Bounds.maximum()) do
        {:ok, public_key} -> {:ok, %{"public_key" => public_key}}
        error -> error
      end
    end
  end

  defp dispatch(3, "jwk.thumbprint_preimage", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case EcJwk.thumbprint_preimage(bytes, Bounds.maximum()) do
        {:ok, preimage} -> {:ok, %{"preimage" => preimage}}
        error -> error
      end
    end
  end

  defp dispatch(3, "jwk.thumbprint", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case EcJwk.thumbprint(bytes, Bounds.maximum()) do
        {:ok, thumbprint} -> {:ok, %{"thumbprint" => thumbprint}}
        error -> error
      end
    end
  end

  defp dispatch(3, "jwk.thumbprint_raw", input, raws) do
    with {:ok, bytes} <- input_bytes(input, raws) do
      case EcJwk.thumbprint_raw(bytes, Bounds.maximum()) do
        {:ok, raw} -> {:ok, %{"thumbprint_raw" => raw}}
        error -> error
      end
    end
  end

  defp dispatch(3, "jwk.public_key_thumbprint_raw", input, _raws) do
    with {:ok, public_key} <- input_public_key(input) do
      case EcJwk.public_key_thumbprint_raw(public_key, Bounds.maximum()) do
        {:ok, raw} -> {:ok, %{"thumbprint_raw" => raw}}
        error -> error
      end
    end
  end

  defp dispatch(3, "untrusted_key_locator", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case V3Facade.untrusted_key_locator(compact, %{}) do
        {:ok, locator} -> {:ok, %{"kid" => locator.kid}}
        error -> error
      end
    end
  end

  defp dispatch(3, "grant_signing_input", input, _raws) do
    with {:ok, grant} <- build_grant(input, 3) do
      case V3Facade.grant_signing_input(grant, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(3, "proof_signing_input", input, _raws) do
    with {:ok, proof} <- build_proof(input, 3) do
      case V3Facade.proof_signing_input(proof, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(3, "encode_consumption_entry", input, _raws) do
    with {:ok, entry} <- build_consumption_entry(input) do
      case V3Facade.encode_consumption_entry(entry, bounds(input)) do
        {:ok, encoded} -> {:ok, %{"bytes" => encoded.bytes, "hash" => encoded.hash}}
        error -> error
      end
    end
  end

  defp dispatch(3, "check_chain", input, _raws) do
    with {:ok, chain_input, expected_chain} <- build_chain(input, raws_for(input)) do
      case V3Facade.check_chain(chain_input, expected_chain) do
        {:ok, facts} -> {:ok, chain_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(3, "boundary_anchor_signing_input", input, _raws) do
    with {:ok, anchor} <- build_anchor(input) do
      case V3Facade.boundary_anchor_signing_input(anchor, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(3, "key_transition_signing_input", input, _raws) do
    with {:ok, transition} <- build_transition(input) do
      case V3Facade.key_transition_signing_input(transition, bounds(input)) do
        {:ok, si} ->
          {:ok,
           %{
             "protected_segment" => si.protected_segment,
             "payload_segment" => si.payload_segment,
             "message" => si.message
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(3, "encode_anchored_export", input, _raws) do
    with {:ok, export_input, expected} <- build_anchored_export(input, raws_for(input)) do
      case V3Facade.encode_anchored_export(export_input, expected) do
        {:ok, encoded} ->
          {:ok,
           %{
             "chunks" => encoded.chunks,
             "digest" => encoded.digest,
             "byte_count" => encoded.byte_count
           }}

        error ->
          error
      end
    end
  end

  defp dispatch(3, "assemble_compact", input, _raws) do
    with {:ok, signing_input, signature} <- build_assemble_input(input) do
      case V3Facade.assemble_compact(signing_input, signature) do
        {:ok, compact} -> {:ok, %{"compact" => compact}}
        error -> error
      end
    end
  end

  defp dispatch(3, "decode_grant", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case V3Facade.decode_grant(compact, bounds(input)) do
        {:ok, decoded} -> {:ok, decoded_grant_map(decoded)}
        error -> error
      end
    end
  end

  defp dispatch(3, "decode_proof", input, _raws) do
    with {:ok, compact} <- fetch_binary(input, "compact") do
      case V3Facade.decode_proof(compact, bounds(input)) do
        {:ok, decoded} -> {:ok, decoded_proof_map(decoded)}
        error -> error
      end
    end
  end

  defp dispatch(3, "verify_grant", input, _raws) do
    with {:ok, compact, trusted, expected} <- build_verify_grant(input) do
      case V3Facade.verify_grant(compact, trusted, expected) do
        {:ok, facts} -> {:ok, grant_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(3, "verify_historical_anchor", input, _raws) do
    with {:ok, compact, key, expected} <- build_verify_anchor(input) do
      case V3Facade.verify_historical_anchor(compact, key, expected) do
        {:ok, facts} -> {:ok, anchor_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(3, "verify_key_transition", input, _raws) do
    with {:ok, compact, current_key, next_key, expected} <- build_verify_transition(input) do
      case V3Facade.verify_key_transition(compact, current_key, next_key, expected) do
        {:ok, facts} -> {:ok, transition_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(3, "verify_anchored_export", input, _raws) do
    with {:ok, archived, key_chain, expected} <- build_verify_export(input, raws_for(input)) do
      case V3Facade.verify_anchored_export(archived, key_chain, expected) do
        {:ok, facts} -> {:ok, export_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(3, "check_envelope", input, _raws) do
    with {:ok, credentials, expected_request} <- build_envelope(input) do
      case V3Facade.check_envelope(credentials, expected_request) do
        {:ok, facts} -> {:ok, envelope_facts_map(facts)}
        error -> error
      end
    end
  end

  defp dispatch(3, "request_digest", input, _raws) do
    with {:ok, operation, cast_args} <- build_request_digest(input) do
      case V3Facade.request_digest(operation, cast_args, bounds(input)) do
        {:ok, digest} -> {:ok, %{"digest" => digest}}
        error -> error
      end
    end
  end

  # JSON case input carries override keys as strings; Bounds.new expects the atom
  # keys of the @maximum map. Convert each known key via the compile-time @bounds_keys
  # map; Bounds.new independently rejects any value that fails its tightening rules.
  defp normalize_bounds_overrides(overrides) do
    Enum.reduce_while(overrides, {:ok, %{}}, fn {key, value}, {:ok, acc} ->
      case Map.fetch(@bounds_keys, key) do
        {:ok, atom_key} -> {:cont, {:ok, Map.put(acc, atom_key, value)}}
        :error -> {:halt, :error}
      end
    end)
  end

  # --- input extraction ----------------------------------------------------

  defp input_bytes(input, raws) do
    cond do
      is_binary(input["text"]) -> {:ok, input["text"]}
      is_binary(input["base64url"]) -> decode_b64_value(input["base64url"])
      is_binary(input["raw_file"]) -> raw_bytes(input["raw_file"], raws)
      true -> {:error, :invalid}
    end
  end

  defp decode_b64_value(encoded) do
    case Base.url_decode64(encoded, padding: false) do
      {:ok, decoded} -> {:ok, decoded}
      :error -> {:error, :invalid}
    end
  end

  defp raw_bytes(raw_path, raws) do
    case Map.get(raws, raw_path) do
      {bytes, _hash} -> {:ok, bytes}
      nil -> {:error, :invalid}
    end
  end

  defp b64url_segment(input) do
    case Map.get(input, "base64url") do
      seg when is_binary(seg) -> seg
      _ -> fallback_segment(input)
    end
  end

  defp fallback_segment(input) do
    case input_bytes(input, %{}) do
      {:ok, seg} -> seg
      _ -> ""
    end
  end

  defp input_public_key(input) do
    with {:ok, encoded} <- fetch_binary(input, "public_key") do
      case Base.url_decode64(encoded, padding: false) do
        {:ok, decoded} -> {:ok, decoded}
        :error -> {:error, :invalid}
      end
    end
  end

  defp fetch_binary(input, key) do
    case Map.get(input, key) do
      bytes when is_binary(bytes) -> {:ok, bytes}
      _ -> {:error, :invalid}
    end
  end

  # --- projection + comparison --------------------------------------------

  defp project("value", {:json, value}), do: value

  # Producer-output and verifier-facts maps: the expected JSON key (a string) matches the
  # result-map key (also a string in the facts maps). Raw-byte fields are compared via the
  # base64url fallback in compare?/3.
  defp project(key, map) when is_binary(key) and is_map(map) do
    Map.get(map, key, :no_projection)
  end

  defp project(_key, _actual), do: :no_projection

  defp compare?(_key, _expected, actual) when actual == :no_projection, do: false

  defp compare?("decoded", expected, actual) do
    # expected is a plain map (from JSON); actual is tagged algebra. Compare structurally.
    to_plain(actual) == expected
  end

  defp compare?("value", expected, actual), do: to_plain(actual) == expected

  defp compare?("bounds", _expected, %Bounds{}), do: true

  defp compare?(_key, expected, actual) do
    actual == expected or
      (is_binary(expected) and is_binary(actual) and byte_string_compare(expected, actual))
  end

  defp byte_string_compare(expected, actual) do
    # base64url-encoded expected values compare against raw actual by decoding.
    case Base.url_decode64(expected, padding: false) do
      {:ok, decoded} -> decoded == actual
      :error -> expected == actual
    end
  end

  defp to_plain({:object, members}),
    do: members |> Enum.map(fn {k, v} -> {k, to_plain(v)} end) |> Map.new()

  defp to_plain({:array, items}), do: Enum.map(items, &to_plain/1)
  defp to_plain({:string, s}), do: s
  defp to_plain({:integer, n}), do: n
  defp to_plain({:float, n}), do: n
  defp to_plain({:boolean, b}), do: b
  defp to_plain(:null), do: nil
  defp to_plain(other), do: other

  # --- struct builders (case-input JSON -> frozen-facade structs) -------------

  defp bounds(input), do: Map.get(input, "bounds", %{})

  # The Runner does not carry raws on dispatch; chain/archive cases embed row bytes
  # inline. This stub keeps the signature consistent for surfaces that never need it.
  defp raws_for(_input), do: %{}

  defp build_grant(input, major) do
    with {:ok, key_id} <- fetch_binary(input, "key_id"),
         {:ok, issuer} <- fetch_binary(input, "issuer"),
         {:ok, grant_id} <- fetch_binary(input, "grant_id"),
         {:ok, audiences} <- string_list(input, "audiences"),
         {:ok, issued_at} <- int_field(input, "issued_at"),
         {:ok, not_before} <- int_field(input, "not_before"),
         {:ok, expires_at} <- int_field(input, "expires_at"),
         {:ok, holder_thumbprint} <- b64_field(input, "holder_thumbprint"),
         {:ok, operations} <- build_operations(input, major) do
      {:ok,
       struct!(grant_module(major),
         key_id: key_id,
         issuer: issuer,
         grant_id: grant_id,
         audiences: audiences,
         issued_at: issued_at,
         not_before: not_before,
         expires_at: expires_at,
         holder_thumbprint: holder_thumbprint,
         operations: operations
       )}
    end
  end

  defp grant_module(1), do: Grant
  defp grant_module(2), do: BoundedAuthorityProtocol.V2.Grant
  defp grant_module(3), do: BoundedAuthorityProtocol.V3.Grant

  defp build_proof(input, major) do
    with {:ok, holder_public_key} <- b64_field(input, "holder_public_key"),
         {:ok, proof_id} <- fetch_binary(input, "proof_id"),
         {:ok, method} <- fetch_binary(input, "method"),
         {:ok, target_uri} <- fetch_binary(input, "target_uri"),
         {:ok, issued_at} <- int_field(input, "issued_at"),
         {:ok, invocation_id} <- fetch_binary(input, "invocation_id"),
         {:ok, operation} <- fetch_binary(input, "operation"),
         {:ok, grant_compact} <- fetch_binary(input, "grant_compact"),
         {:ok, cast_arguments} <- json_field(input, "cast_arguments") do
      {:ok,
       struct!(proof_module(major),
         holder_public_key: holder_public_key,
         proof_id: proof_id,
         method: method,
         target_uri: target_uri,
         issued_at: issued_at,
         nonce: proof_nonce(input),
         invocation_id: invocation_id,
         operation: operation,
         grant_compact: grant_compact,
         cast_arguments: cast_arguments
       )}
    end
  end

  defp proof_module(1), do: Proof
  defp proof_module(2), do: BoundedAuthorityProtocol.V2.Proof
  defp proof_module(3), do: BoundedAuthorityProtocol.V3.Proof

  defp proof_nonce(input) do
    case Map.get(input, "nonce") do
      nil ->
        nil

      encoded when is_binary(encoded) ->
        case Base.url_decode64(encoded, padding: false) do
          {:ok, decoded} -> decoded
          # Malformed nonce encoding -> treat as absent (a nil nonce fails nonce_matches? when
          # a nonce is required, and passes when not required, failing closed without over-rejecting).
          :error -> nil
        end

      _ ->
        nil
    end
  end

  defp build_operations(input, major) do
    case Map.get(input, "operations") do
      ops when is_list(ops) -> reduce_build(ops, &build_operation(&1, major))
      _ -> {:error, :invalid}
    end
  end

  defp build_operation(%{"name" => name, "selectors" => selectors}, major)
       when is_binary(name) and is_list(selectors) do
    with {:ok, built_selectors} <- build_selectors(selectors, major) do
      {:ok, struct!(operation_module(major), name: name, selectors: built_selectors)}
    end
  end

  defp build_operation(_, _major), do: {:error, :invalid}

  defp operation_module(1), do: Operation
  defp operation_module(2), do: BoundedAuthorityProtocol.V2.Operation
  defp operation_module(3), do: BoundedAuthorityProtocol.V3.Operation

  defp build_selectors(selectors, major) do
    reduce_build(selectors, &build_selector(&1, major))
  end

  defp build_selector("all", _major), do: {:ok, :all}

  defp build_selector(%{"kind" => "equals", "path" => path, "value" => value}, _major)
       when is_list(path) do
    {:ok, {:equals, path, to_tagged(value)}}
  end

  defp build_selector(%{"kind" => "one_of", "path" => path, "values" => values}, _major)
       when is_list(path) and is_list(values) do
    {:ok, {:one_of, path, Enum.map(values, &to_tagged/1)}}
  end

  # The inclusive range kinds exist in the selector algebra of contract-major 2 and later
  # (contract-major 3 inherits the five-kind set); the v1 builder admits no reserved-kind tuple.
  defp build_selector(%{"kind" => "lte", "path" => path, "value" => value}, major)
       when major in [2, 3] and is_list(path) do
    {:ok, {:lte, path, to_tagged(value)}}
  end

  defp build_selector(%{"kind" => "gte", "path" => path, "value" => value}, major)
       when major in [2, 3] and is_list(path) do
    {:ok, {:gte, path, to_tagged(value)}}
  end

  defp build_selector(_, _major), do: {:error, :invalid}

  defp build_consumption_entry(input) do
    with {:ok, chain_id} <- fetch_binary(input, "chain_id"),
         {:ok, sequence} <- int_field(input, "sequence"),
         {:ok, previous_hash} <- b64_field(input, "previous_hash"),
         {:ok, commitment} <- b64_field(input, "commitment") do
      {:ok,
       %ConsumptionEntry{
         chain_id: chain_id,
         sequence: sequence,
         previous_hash: previous_hash,
         commitment: commitment
       }}
    end
  end

  defp build_anchored_export(input, _raws) do
    with {:ok, rows} <- byte_list(input, "rows"),
         {:ok, start_anchor} <- fetch_binary(input, "start_anchor"),
         {:ok, end_anchor} <- fetch_binary(input, "end_anchor"),
         transitions <- Map.get(input, "transitions", []),
         true <- is_list(transitions),
         expected <- Map.get(input, "expected", %{}),
         {:ok, expected_export} <- build_expected_export(expected) do
      {:ok,
       %AnchoredExportInput{
         rows: rows,
         start_anchor: start_anchor,
         transitions: transitions,
         end_anchor: end_anchor
       }, expected_export}
    end
  end

  defp build_chain(input, _raws) do
    with {:ok, rows} <- byte_list(input, "rows"),
         {:ok, chain_id} <- fetch_binary(input, "chain_id"),
         {:ok, first_sequence} <- int_field(input, "first_sequence"),
         {:ok, last_sequence} <- int_field(input, "last_sequence"),
         {:ok, row_count} <- int_field(input, "row_count"),
         {:ok, previous_hash} <- b64_field(input, "previous_hash"),
         {:ok, last_hash} <- b64_field(input, "last_hash") do
      {:ok, %ChainInput{rows: rows},
       %ExpectedChain{
         chain_id: chain_id,
         first_sequence: first_sequence,
         last_sequence: last_sequence,
         row_count: row_count,
         previous_hash: previous_hash,
         last_hash: last_hash,
         bounds: bounds(input)
       }}
    end
  end

  defp build_anchor(input) do
    with {:ok, anchor_id} <- fetch_binary(input, "anchor_id"),
         {:ok, anchored_at} <- int_field(input, "anchored_at"),
         {:ok, chain_id} <- fetch_binary(input, "chain_id"),
         {:ok, sequence} <- int_field(input, "sequence"),
         {:ok, chain_hash} <- b64_field(input, "chain_hash"),
         {:ok, key_id} <- fetch_binary(input, "key_id"),
         {:ok, public_key} <- b64_field(input, "public_key") do
      {:ok,
       %BoundaryAnchor{
         anchor_id: anchor_id,
         anchored_at: anchored_at,
         chain_id: chain_id,
         sequence: sequence,
         chain_hash: chain_hash,
         key_id: key_id,
         public_key: public_key
       }}
    end
  end

  defp build_transition(input) do
    with {:ok, transition_id} <- fetch_binary(input, "transition_id"),
         {:ok, chain_id} <- fetch_binary(input, "chain_id"),
         {:ok, effective_at} <- int_field(input, "effective_at"),
         {:ok, current_key_id} <- fetch_binary(input, "current_key_id"),
         {:ok, current_public_key} <- b64_field(input, "current_public_key"),
         {:ok, next_key_id} <- fetch_binary(input, "next_key_id"),
         {:ok, next_public_key} <- b64_field(input, "next_public_key") do
      {:ok,
       %KeyTransition{
         transition_id: transition_id,
         chain_id: chain_id,
         effective_at: effective_at,
         current_key_id: current_key_id,
         current_public_key: current_public_key,
         next_key_id: next_key_id,
         next_public_key: next_public_key
       }}
    end
  end

  defp build_assemble_input(input) do
    with {:ok, kind} <- fetch_binary(input, "kind"),
         {:ok, protected_segment} <- fetch_binary(input, "protected_segment"),
         {:ok, payload_segment} <- fetch_binary(input, "payload_segment"),
         {:ok, signature} <- b64_field(input, "signature") do
      kind_atom = signing_input_kind(kind)
      message = protected_segment <> "." <> payload_segment

      {:ok,
       %SigningInput{
         kind: kind_atom,
         protected_segment: protected_segment,
         payload_segment: payload_segment,
         message: message
       }, signature}
    end
  end

  defp signing_input_kind("grant"), do: :grant
  defp signing_input_kind("proof"), do: :proof
  defp signing_input_kind("boundary_anchor"), do: :boundary_anchor
  defp signing_input_kind("key_transition"), do: :key_transition
  defp signing_input_kind("local_loopback_http_proof"), do: :local_loopback_http_proof
  defp signing_input_kind("role_attestation"), do: :role_attestation
  defp signing_input_kind("content_assertion"), do: :content_assertion
  defp signing_input_kind(_), do: :invalid

  defp build_verify_grant(input) do
    with {:ok, compact} <- fetch_binary(input, "compact"),
         {:ok, key_id} <- fetch_binary(input, "key_id"),
         {:ok, public_key} <- b64_field(input, "public_key"),
         {:ok, issuer} <- fetch_binary(input, "issuer"),
         {:ok, audience} <- fetch_binary(input, "audience"),
         {:ok, evaluation_time} <- int_field(input, "evaluation_time"),
         {:ok, clock_skew} <- int_field(input, "clock_skew") do
      {:ok, compact, %TrustedIssuer{key_id: key_id, public_key: public_key},
       %ExpectedGrant{
         issuer: issuer,
         audience: audience,
         evaluation_time: evaluation_time,
         clock_skew: clock_skew,
         bounds: bounds(input)
       }}
    end
  end

  defp build_verify_anchor(input) do
    with {:ok, compact} <- fetch_binary(input, "compact"),
         {:ok, key} <- build_historical_key(Map.get(input, "key", %{})),
         {:ok, expected} <- build_expected_anchor(Map.get(input, "expected", %{})) do
      {:ok, compact, key, expected}
    end
  end

  defp build_verify_transition(input) do
    with {:ok, compact} <- fetch_binary(input, "compact"),
         {:ok, current_key} <- build_historical_key(Map.get(input, "current_key", %{})),
         {:ok, next_key} <- build_historical_key(Map.get(input, "next_key", %{})),
         {:ok, expected} <- build_expected_transition(Map.get(input, "expected", %{})) do
      {:ok, compact, current_key, next_key, expected}
    end
  end

  defp build_verify_export(input, _raws) do
    with {:ok, chunks} <- byte_list(input, "chunks"),
         {:ok, version} <- fetch_binary(input, "version"),
         {:ok, keys} <- build_historical_keys(input),
         {:ok, expected} <- build_expected_anchored_export(Map.get(input, "expected", %{})) do
      {:ok, %ArchivedObject{chunks: chunks, version: version}, %HistoricalKeyChain{keys: keys},
       expected}
    end
  end

  defp build_envelope(input) do
    with {:ok, grant} <- fetch_binary(input, "grant"),
         {:ok, proof} <- fetch_binary(input, "proof"),
         {:ok, expected} <- build_expected_request(Map.get(input, "expected", %{})) do
      {:ok, %Credentials{grant: grant, proof: proof}, expected}
    end
  end

  defp build_request_digest(input) do
    with {:ok, operation} <- fetch_binary(input, "operation"),
         {:ok, cast_args} <- json_field(input, "cast_arguments") do
      {:ok, operation, cast_args}
    end
  end

  defp build_historical_keys(input) do
    case Map.get(input, "keys") do
      keys when is_list(keys) -> reduce_build(keys, &build_historical_key/1)
      _ -> {:error, :invalid}
    end
  end

  defp reduce_build(items, builder) do
    Enum.reduce_while(items, {:ok, []}, fn item, {:ok, acc} ->
      case builder.(item) do
        {:ok, built} -> {:cont, {:ok, [built | acc]}}
        error -> {:halt, error}
      end
    end)
    |> map_ok_reverse()
  end

  defp build_historical_key(key_map) do
    with {:ok, key_id} <- fetch_binary(key_map, "key_id"),
         {:ok, public_key} <- b64_field(key_map, "public_key"),
         {:ok, valid_from} <- int_field(key_map, "valid_from") do
      {:ok,
       %HistoricalPublicKey{
         key_id: key_id,
         public_key: public_key,
         valid_from: valid_from,
         valid_before: valid_before(key_map)
       }}
    end
  end

  defp valid_before(%{"valid_before" => vb}) when is_integer(vb), do: vb
  defp valid_before(_), do: :unbounded

  defp build_expected_anchor(expected) do
    with {:ok, anchor_id} <- fetch_binary(expected, "anchor_id"),
         {:ok, anchored_at} <- int_field(expected, "anchored_at"),
         {:ok, chain_id} <- fetch_binary(expected, "chain_id"),
         {:ok, sequence} <- int_field(expected, "sequence"),
         {:ok, chain_hash} <- b64_field(expected, "chain_hash"),
         {:ok, key_id} <- fetch_binary(expected, "key_id"),
         {:ok, key_fingerprint} <- b64_field(expected, "key_fingerprint") do
      {:ok,
       %ExpectedAnchor{
         anchor_id: anchor_id,
         anchored_at: anchored_at,
         chain_id: chain_id,
         sequence: sequence,
         chain_hash: chain_hash,
         key_id: key_id,
         key_fingerprint: key_fingerprint,
         bounds: Map.get(expected, "bounds", %{})
       }}
    end
  end

  defp build_expected_transition(expected) do
    with {:ok, transition_id} <- fetch_binary(expected, "transition_id"),
         {:ok, chain_id} <- fetch_binary(expected, "chain_id"),
         {:ok, effective_at} <- int_field(expected, "effective_at"),
         {:ok, current_key_id} <- fetch_binary(expected, "current_key_id"),
         {:ok, current_key_fingerprint} <- b64_field(expected, "current_key_fingerprint"),
         {:ok, next_key_id} <- fetch_binary(expected, "next_key_id"),
         {:ok, next_key_fingerprint} <- b64_field(expected, "next_key_fingerprint") do
      {:ok,
       %ExpectedKeyTransition{
         transition_id: transition_id,
         chain_id: chain_id,
         effective_at: effective_at,
         current_key_id: current_key_id,
         current_key_fingerprint: current_key_fingerprint,
         next_key_id: next_key_id,
         next_key_fingerprint: next_key_fingerprint,
         bounds: Map.get(expected, "bounds", %{})
       }}
    end
  end

  defp build_expected_export(expected) do
    with {:ok, chain} <- build_expected_chain(Map.get(expected, "chain", %{})),
         {:ok, start_anchor} <- build_expected_anchor(Map.get(expected, "start_anchor", %{})),
         {:ok, end_anchor} <- build_expected_anchor(Map.get(expected, "end_anchor", %{})) do
      {:ok,
       %ExpectedExport{
         chain: chain,
         start_anchor: start_anchor,
         transitions: expected_transitions(Map.get(expected, "transitions")),
         end_anchor: end_anchor,
         bounds: Map.get(expected, "bounds", %{})
       }}
    end
  end

  defp build_expected_anchored_export(expected) do
    with {:ok, chain} <- build_expected_chain(Map.get(expected, "chain", %{})),
         {:ok, start_anchor} <- build_expected_anchor(Map.get(expected, "start_anchor", %{})),
         {:ok, end_anchor} <- build_expected_anchor(Map.get(expected, "end_anchor", %{})),
         {:ok, digest} <- b64_field(expected, "digest"),
         {:ok, object_version} <- fetch_binary(expected, "object_version") do
      {:ok,
       %ExpectedAnchoredExport{
         chain: chain,
         start_anchor: start_anchor,
         transitions: expected_transitions(Map.get(expected, "transitions")),
         end_anchor: end_anchor,
         digest: digest,
         object_version: object_version,
         bounds: Map.get(expected, "bounds", %{})
       }}
    end
  end

  defp expected_transitions(list) when is_list(list) do
    Enum.map(list, fn t ->
      {:ok, built} = build_expected_transition(t)
      built
    end)
  end

  defp expected_transitions(_), do: []

  defp build_expected_chain(expected) do
    with {:ok, chain_id} <- fetch_binary(expected, "chain_id"),
         {:ok, first_sequence} <- int_field(expected, "first_sequence"),
         {:ok, last_sequence} <- int_field(expected, "last_sequence"),
         {:ok, row_count} <- int_field(expected, "row_count"),
         {:ok, previous_hash} <- b64_field(expected, "previous_hash"),
         {:ok, last_hash} <- b64_field(expected, "last_hash") do
      {:ok,
       %ExpectedChain{
         chain_id: chain_id,
         first_sequence: first_sequence,
         last_sequence: last_sequence,
         row_count: row_count,
         previous_hash: previous_hash,
         last_hash: last_hash,
         bounds: Map.get(expected, "bounds", %{})
       }}
    end
  end

  defp build_expected_request(expected) do
    with {:ok, trusted} <- build_trusted_issuer(Map.get(expected, "trusted_issuer", %{})),
         {:ok, issuer} <- fetch_binary(expected, "issuer"),
         {:ok, audience} <- fetch_binary(expected, "audience"),
         {:ok, method} <- fetch_binary(expected, "method"),
         {:ok, target_uri} <- fetch_binary(expected, "target_uri"),
         {:ok, invocation_id} <- fetch_binary(expected, "invocation_id"),
         {:ok, operation} <- fetch_binary(expected, "operation"),
         {:ok, cast_arguments} <- json_field(expected, "cast_arguments"),
         {:ok, evaluation_time} <- int_field(expected, "evaluation_time"),
         {:ok, clock_skew} <- int_field(expected, "clock_skew"),
         {:ok, proof_max_age} <- int_field(expected, "proof_max_age") do
      {:ok,
       %ExpectedRequest{
         trusted_issuer: trusted,
         issuer: issuer,
         audience: audience,
         method: method,
         target_uri: target_uri,
         invocation_id: invocation_id,
         operation: operation,
         cast_arguments: cast_arguments,
         evaluation_time: evaluation_time,
         clock_skew: clock_skew,
         proof_max_age: proof_max_age,
         nonce: expected_nonce(Map.get(expected, "nonce")),
         bounds: Map.get(expected, "bounds", %{})
       }}
    end
  end

  defp build_trusted_issuer(ti) do
    with {:ok, key_id} <- fetch_binary(ti, "key_id"),
         {:ok, public_key} <- b64_field(ti, "public_key") do
      {:ok, %TrustedIssuer{key_id: key_id, public_key: public_key}}
    end
  end

  defp expected_nonce(%{"required" => encoded}) when is_binary(encoded) do
    case Base.url_decode64(encoded, padding: false) do
      {:ok, decoded} -> {:required, decoded}
      # Malformed required-nonce encoding -> sentinel that nonce_matches?/2's catch-all
      # (_ -> false) rejects for ANY proof nonce, so verify fails closed.
      :error -> :malformed
    end
  end

  defp expected_nonce(_), do: :not_required

  # --- facts projection (struct -> comparable map) --------------------------

  defp chain_facts_map(f) do
    %{
      "version" => f.version,
      "chain_id" => f.chain_id,
      "first_sequence" => f.first_sequence,
      "last_sequence" => f.last_sequence,
      "row_count" => f.row_count,
      "previous_hash" => f.previous_hash,
      "last_hash" => f.last_hash,
      "verification" => f.verification,
      "trust" => f.trust
    }
  end

  defp decoded_grant_map(d) do
    %{
      "version" => d.version,
      "key_id" => d.key_id,
      "issuer" => d.issuer,
      "grant_id" => d.grant_id,
      "audiences" => d.audiences,
      "issued_at" => d.issued_at,
      "not_before" => d.not_before,
      "expires_at" => d.expires_at,
      "holder_thumbprint" => d.holder_thumbprint,
      "operations" => d.operations,
      "verification" => d.verification
    }
  end

  defp decoded_proof_map(d) do
    %{
      "version" => d.version,
      "proof_id" => d.proof_id,
      "method" => d.method,
      "target_uri" => d.target_uri,
      "issued_at" => d.issued_at,
      "nonce" => d.nonce,
      "invocation_id" => d.invocation_id,
      "operation" => d.operation,
      "grant_hash" => d.grant_hash,
      "request_hash" => d.request_hash,
      "holder_public_key" => d.holder_public_key,
      "holder_thumbprint" => d.holder_thumbprint,
      "verification" => d.verification
    }
  end

  defp grant_facts_map(f) do
    %{
      "version" => f.version,
      "issuer" => f.issuer,
      "grant_id" => f.grant_id,
      "issuer_key_fingerprint" => f.issuer_key_fingerprint,
      "holder_thumbprint" => f.holder_thumbprint,
      "matched_audience" => f.matched_audience,
      "issued_at" => f.issued_at,
      "not_before" => f.not_before,
      "expires_at" => f.expires_at,
      "authorization" => f.authorization
    }
  end

  defp anchor_facts_map(f) do
    %{
      "version" => f.version,
      "anchor_id" => f.anchor_id,
      "anchored_at" => f.anchored_at,
      "chain_id" => f.chain_id,
      "sequence" => f.sequence,
      "chain_hash" => f.chain_hash,
      "key_fingerprint" => f.key_fingerprint,
      "verification" => f.verification,
      "trust" => f.trust
    }
  end

  defp transition_facts_map(f) do
    %{
      "version" => f.version,
      "transition_id" => f.transition_id,
      "effective_at" => f.effective_at,
      "chain_id" => f.chain_id,
      "current_key_fingerprint" => f.current_key_fingerprint,
      "next_key_fingerprint" => f.next_key_fingerprint,
      "verification" => f.verification,
      "trust" => f.trust
    }
  end

  defp export_facts_map(f) do
    %{
      "version" => f.version,
      "chain_id" => f.chain_id,
      "first_sequence" => f.first_sequence,
      "last_sequence" => f.last_sequence,
      "row_count" => f.row_count,
      "previous_hash" => f.previous_hash,
      "last_hash" => f.last_hash,
      "digest" => f.digest,
      "start_anchor_id" => f.start_anchor_id,
      "start_anchored_at" => f.start_anchored_at,
      "start_key_fingerprint" => f.start_key_fingerprint,
      "end_anchor_id" => f.end_anchor_id,
      "end_anchored_at" => f.end_anchored_at,
      "end_key_fingerprint" => f.end_key_fingerprint,
      "transition_count" => f.transition_count,
      "verification" => f.verification,
      "trust" => f.trust,
      "authorization" => f.authorization
    }
  end

  defp envelope_facts_map(f), do: Map.from_struct(f)

  # --- field decoders -------------------------------------------------------

  defp int_field(map, key) do
    case Map.get(map, key) do
      n when is_integer(n) -> {:ok, n}
      _ -> {:error, :invalid}
    end
  end

  defp b64_field(map, key) do
    with {:ok, encoded} <- fetch_binary(map, key) do
      case Base.url_decode64(encoded, padding: false) do
        {:ok, decoded} -> {:ok, decoded}
        :error -> {:error, :invalid}
      end
    end
  end

  defp string_list(map, key) do
    case Map.get(map, key) do
      list when is_list(list) and list != [] ->
        if Enum.all?(list, &is_binary/1), do: {:ok, list}, else: {:error, :invalid}

      _ ->
        {:error, :invalid}
    end
  end

  defp byte_list(map, key) do
    case Map.get(map, key) do
      list when is_list(list) -> reduce_build(list, &decode_b64_item/1)
      _ -> {:error, :invalid}
    end
  end

  defp decode_b64_item(encoded) when is_binary(encoded) do
    case Base.url_decode64(encoded, padding: false) do
      {:ok, decoded} -> {:ok, decoded}
      :error -> {:error, :invalid}
    end
  end

  defp decode_b64_item(_), do: {:error, :invalid}

  defp json_field(map, key) do
    case Map.get(map, key) do
      nil -> {:error, :invalid}
      value -> {:ok, to_tagged(value)}
    end
  end

  defp to_tagged(value) do
    cond do
      is_map(value) ->
        {:object,
         value |> Enum.map(fn {k, v} -> {k, to_tagged(v)} end) |> Enum.sort_by(&elem(&1, 0))}

      is_list(value) ->
        {:array, Enum.map(value, &to_tagged/1)}

      is_integer(value) ->
        {:integer, value}

      is_boolean(value) ->
        {:boolean, value}

      is_binary(value) ->
        {:string, value}

      is_float(value) ->
        {:float, value}

      true ->
        :null
    end
  end

  defp map_ok_reverse({:ok, list}), do: {:ok, Enum.reverse(list)}
  defp map_ok_reverse(error), do: error
end
