# SPDX-License-Identifier: Apache-2.0

defmodule BoundedAuthorityProtocol.Conformance.ApprovalDocumentCorpusTest do
  use ExUnit.Case, async: true

  alias BoundedAuthorityProtocol.{ApprovalDocument, EffectStatement, V1, V2, V3}

  alias BoundedAuthorityProtocol.ApprovalDocument.{
    Answer,
    Cap,
    Challenge,
    Context,
    Credential,
    Document,
    ExpectedAnswer,
    GrantTerms
  }

  alias BoundedAuthorityProtocol.ApprovalDocument.V2, as: TermsApproval
  alias BoundedAuthorityProtocol.EffectStatement.{Expected, Statement}
  alias BoundedAuthorityProtocol.V1.{HistoricalPublicKey, Jcs, Json}

  @root "priv/conformance/application-profiles"

  test "approval documents, invocation digests, challenges and passkey answers agree with the corpus" do
    for row <- cases("approval-document") do
      assert_approval(row)
    end
  end

  test "effect statements bind exact content, assertion, document and trusted attestor" do
    for row <- cases("effect-statement") do
      document = raw(row["document"])
      assertion = row["assertion"]
      content = raw(row["content"])
      expectation = expected_statement(row)
      result = EffectStatement.verify(document, assertion, content, expectation)
      id = row["id"]
      output = row["expected"]

      if output["verdict"] == "valid" do
        assert {:ok, facts} = result, id
        assert facts.trust == :not_evaluated, id
        assert facts.attestor_key_id == output["key_id"], id
        assert facts.assertion_digest == raw(output["assertion_digest"]), id
        assert facts.document_digest == raw(output["document_digest"]), id
        assert EffectStatement.profile_digest() == raw(output["profile_digest"]), id
        assert {:ok, statement} = EffectStatement.decode(content, %{}), id
        assert EffectStatement.encode(statement, %{}) == {:ok, content}, id
        assert {:ok, terms} = ApprovalDocument.decode(document, %{}), id

        assert EffectStatement.grant_digest(terms.grant, %{}) ==
                 {:ok, raw(output["grant_digest"])},
               id

        refute String.contains?(inspect(facts), facts.effect), id
      else
        assert result == {:error, :invalid}, id
      end
    end
  end

  test "documents with host terms, their answers and effects agree with the corpus" do
    for row <- cases("approval-document-v2") do
      assert_terms(row, raw(row["document"]))
    end
  end

  test "host terms need a digest of the right type, size and value" do
    row = row("approval-document-v2", "es256-approve")
    bytes = raw(row["document"])
    answer = raw(row["answer"])
    expected = expected_terms_answer(row)
    terms_digest = expected.terms_digest

    assert {:ok, document} = TermsApproval.decode(bytes, %{})
    assert {:ok, facts} = TermsApproval.verify_answer(bytes, answer, expected)
    assert facts.version == 2
    assert facts.terms_digest == terms_digest
    assert {:ok, _} = TermsApproval.grant_signing_input(bytes, terms_digest, "issuer-1", %{})

    for malformed <- [nil, :invalid, 1, "", <<0::256>>, <<1::248>>, terms_digest <> <<0>>] do
      label = inspect(malformed)
      changed = %{document | terms_digest: malformed}
      assert TermsApproval.encode(changed, %{}) == {:error, :invalid}, label

      changed = %{expected | terms_digest: malformed}
      assert TermsApproval.verify_answer(bytes, answer, changed) == {:error, :invalid}, label

      assert TermsApproval.grant_signing_input(bytes, malformed, "issuer-1", %{}) ==
               {:error, :invalid},
             label
    end
  end

  test "neither revision accepts the other's documents or expected values" do
    row = row("approval-document-v2", "es256-approve")
    bytes = raw(row["document"])
    answer = raw(row["answer"])
    {:ok, document} = TermsApproval.decode(bytes, %{})
    {:ok, earlier} = ApprovalDocument.decode(document("one-v2-aud-array"), %{})

    assert ApprovalDocument.encode(document, %{}) == {:error, :invalid}
    assert TermsApproval.encode(earlier, %{}) == {:error, :invalid}

    for expected <- [expected_answer(row), expected_terms_answer(row)] do
      assert ApprovalDocument.verify_answer(bytes, answer, expected) == {:error, :invalid}
    end

    assert TermsApproval.verify_answer(bytes, answer, expected_answer(row)) == {:error, :invalid}
  end

  test "grant payload producers share the major's exact payload serialization" do
    for {major, grant, operation} <- [
          {V1, V1.Grant, V1.Operation},
          {V2, V2.Grant, V2.Operation},
          {V3, V3.Grant, V3.Operation}
        ] do
      producer =
        struct!(grant,
          key_id: "key-1",
          issuer: "issuer",
          grant_id: "grant",
          audiences: ["example"],
          issued_at: 100,
          not_before: 100,
          expires_at: 200,
          holder_thumbprint: :crypto.hash(:sha256, "holder"),
          operations: [struct!(operation, name: "read", selectors: [:all])]
        )

      assert {:ok, signing} = major.grant_signing_input(producer, %{})
      assert ApprovalDocument.grant_payload(producer, %{}) == {:ok, raw(signing.payload_segment)}
    end
  end

  test "the passkey how-to produces and verifies the independently signed document" do
    row = Enum.find(cases("approval-document"), &(&1["id"] == "how-to-passkey"))
    fields = row["answer_expected"]
    {:ok, answer} = ApprovalDocument.decode_answer(raw(row["answer"]), %{})
    {_, signer} = :crypto.generate_key(:eddsa, :ed25519)

    variables = [
      holder_public_key: raw(row["holder_public_key"]),
      ceremony_time: 100,
      issuer_key_id: "issuer-1",
      new_grant_id: "grant-42",
      ceremony: %{
        requester: "requester-1",
        initiator: "initiator-1",
        profile_revision: "policy-1",
        case_id: fields["case_id"],
        revision: fields["revision"],
        slot: fields["slot"],
        role: fields["role"],
        action: :approve,
        nonce: raw(fields["nonce"])
      },
      assigned_approver: fields["person"],
      verification_time: fields["time"],
      registered_credential: credential(fields["credential"]),
      rp_id: fields["rp_id"],
      origin: fields["origin"],
      browser_assertion: answer,
      issuer_sign: fn message ->
        {:ok, :crypto.sign(:eddsa, :none, message, [signer, :ed25519])}
      end
    ]

    path = "documentation/how-to/approve-a-grant-with-a-passkey.md"
    blocks = Regex.scan(~r/```elixir\n(.*?)```/s, File.read!(path), capture: :all_but_first)

    # The two stand-in blocks are the reader's service state and software passkey. The independent
    # corpus row supplies those values here instead.
    assert [[module], [service_state], [prepare], [software_passkey], [verify], [issue]] = blocks
    assert service_state =~ "ceremony = %{"
    assert software_passkey =~ "browser_assertion = %{"
    # DocsSamplesTest defines the guide's own module in the same VM, so use another name here.
    code =
      [module, prepare, verify, issue]
      |> Enum.join("\n")
      |> String.replace("PasskeyGrant", "CorpusPasskeyGrant")

    {3, binding} = Code.eval_string(code, variables, file: path)
    compact = binding[:compact_grant]

    assert binding[:prepared].document == raw(row["document"])
    assert binding[:prepared].challenge == raw(row["expected"]["challenge"])
    assert binding[:facts].action == :approve
    assert Enum.at(String.split(compact, "."), 1) == binding[:input].payload_segment
  end

  test "document members of the wrong JSON type are refused" do
    document = document("one-v2-aud-array")
    assert {:ok, _} = ApprovalDocument.decode(document, %{})

    for {member, value} <- [
          {"context", :null},
          {"basis", :null},
          {"grant", :null},
          {"form", :null},
          {"effects", {:array, [:null]}},
          {"form",
           {:object, [{"kind", {:string, "one_operation"}}, {"invocation", {:integer, 1}}]}}
        ] do
      changed = replace(document, member, value)
      assert ApprovalDocument.decode(changed, %{}) == {:error, :invalid}, member
    end
  end

  test "a count-only cap and a statement effect survive decoding and encoding" do
    cap =
      {:object,
       [
         {"window_seconds", {:integer, 60}},
         {"max_count", {:integer, 3}},
         {"sum_path", :null},
         {"max_sum", :null},
         {"distinct_path", :null},
         {"max_distinct", :null},
         {"release_on_final_result", {:boolean, false}}
       ]}

    bytes =
      replace(
        document("statement-entry-control"),
        "form",
        {:object, [{"kind", {:string, "standing"}}, {"cap", cap}]}
      )

    assert {:ok, document} = ApprovalDocument.decode(bytes, %{})
    assert [{"read", {:statement, <<_::256>>}}] = document.effects

    assert document.form ==
             {:standing,
              %Cap{
                window_seconds: 60,
                max_count: 3,
                sum_path: nil,
                max_sum: nil,
                distinct_path: nil,
                max_distinct: nil,
                release_on_final_result: false
              }}

    assert ApprovalDocument.encode(document, %{}) == {:ok, bytes}
  end

  test "malformed caller terms are refused without raising" do
    {:ok, document} = ApprovalDocument.decode(document("one-v2-aud-array"), %{})
    malformed = %{document | effects: [:malformed]}
    assert ApprovalDocument.encode(malformed, %{}) == {:error, :invalid}

    arguments = {:object, [{"a", :null} | :improper]}

    assert ApprovalDocument.invocation_digest(document.grant, "read", arguments, %{}) ==
             {:error, :invalid}

    for grant <- [V1.Grant, V2.Grant, V3.Grant] do
      assert ApprovalDocument.grant_payload(struct(grant), %{}) == {:error, :invalid},
             inspect(grant)
    end

    statement = struct(Statement, request: {:other, <<1::256>>}, target: {"record-42", "7"})
    assert EffectStatement.encode(statement, %{}) == {:error, :invalid}
  end

  test "an all selector beside an equality is not a one-operation grant" do
    {:ok, document} = ApprovalDocument.decode(document("one-v2-aud-array"), %{})

    equals =
      {:object,
       [
         {"kind", {:string, "equals"}},
         {"path", {:array, [{:string, "id"}]}},
         {"value", {:string, "42"}}
       ]}

    all = {:object, [{"kind", {:string, "all"}}]}
    arguments = {:object, [{"id", {:string, "42"}}]}

    digest = fn selectors ->
      operation = {:object, [{"name", {:string, "read"}}, {"selectors", {:array, selectors}}]}
      grant = replace(document.grant, "operations", {:array, [operation]})
      ApprovalDocument.invocation_digest(grant, "read", arguments, %{})
    end

    assert {:ok, <<_::256>>} = digest.([equals])
    assert digest.([equals, all]) == {:error, :invalid}
  end

  test "an unknown separation rule refuses an otherwise valid answer" do
    row = row("approval-document", "es256-approve")
    expected = expected_answer(row)
    verify = &ApprovalDocument.verify_answer(raw(row["document"]), raw(row["answer"]), &1)

    assert {:ok, _} = verify.(expected)
    assert verify.(%{expected | separation: :unknown}) == {:error, :invalid}
  end

  test "hostile RSA moduli and signatures are refused without raising" do
    row = row("approval-document", "rs256-2048")
    expected = expected_answer(row)
    {:ok, answer} = ApprovalDocument.decode_answer(raw(row["answer"]), %{})
    {:rs256, genuine, 65_537} = expected.credential.public_key

    moduli = [genuine, :binary.copy(<<255>>, 256), <<128, 0::2032, 1>>]
    signatures = [answer.signature, :binary.copy(<<255>>, 256), <<0::2048>>, <<1::2048>>]

    for modulus <- moduli, signature <- signatures do
      {:ok, bytes} = ApprovalDocument.encode_answer(%{answer | signature: signature}, %{})
      credential = %{expected.credential | public_key: {:rs256, modulus, 65_537}}
      expected = %{expected | credential: credential}
      result = ApprovalDocument.verify_answer(raw(row["document"]), bytes, expected)

      if modulus == genuine and signature == answer.signature,
        do: assert({:ok, _} = result),
        else: assert(result == {:error, :invalid})
    end
  end

  test "an effect statement names an invocation or a grant" do
    content = raw(row("effect-statement", "invocation")["content"])
    assert {:ok, %{request: {:invocation, digest}}} = EffectStatement.decode(content, %{})

    request = fn kind ->
      encoded = {:string, Base.url_encode64(digest, padding: false)}
      replace(content, "request", {:object, [{"kind", {:string, kind}}, {"digest", encoded}]})
    end

    assert {:ok, %{request: {:grant, ^digest}}} = EffectStatement.decode(request.("grant"), %{})
    assert EffectStatement.decode(request.("other"), %{}) == {:error, :invalid}
  end

  test "approval and effect values never print their contents" do
    for module <- [
          Answer,
          Cap,
          Challenge,
          Context,
          Credential,
          Document,
          ExpectedAnswer,
          GrantTerms,
          Expected,
          Statement,
          TermsApproval.AnswerFacts,
          TermsApproval.Document,
          TermsApproval.ExpectedAnswer
        ] do
      fields = module |> struct() |> Map.from_struct() |> Map.keys()
      value = struct(module, Map.new(fields, &{&1, "sentinel-value"}))
      assert inspect(value) == "##{inspect(module)}<redacted>"
    end
  end

  defp row(profile, id), do: Enum.find(cases(profile), &(&1["id"] == id))
  defp document(id), do: raw(row("approval-document", id)["document"])

  defp replace(bytes, member, value) do
    {:ok, {:object, members}} = Json.decode(bytes, %{})
    members = List.keyreplace(members, member, 0, {member, value})
    {:ok, changed} = Jcs.encode({:object, members}, %{})
    changed
  end

  defp assert_approval(%{"surface" => "document"} = row) do
    id = row["id"]
    bytes = raw(row["document"])
    limits = limits(row)
    output = row["expected"]

    if output["verdict"] == "valid" do
      assert {:ok, doc} = ApprovalDocument.decode(bytes, limits), id
      assert doc.grant == raw(output["grant_payload"]), id
      assert ApprovalDocument.encode(doc, limits) == {:ok, bytes}, id
      assert ApprovalDocument.digest(bytes, limits) == {:ok, raw(output["digest"])}, id
      assert {:ok, terms} = ApprovalDocument.decode_grant(bytes, limits), id
      assert terms.grant_id == "grant-1", id

      assert {:ok, signing} = ApprovalDocument.grant_signing_input(bytes, row["key_id"], limits),
             id

      assert signing.message == output["signing_input"], id
      assert raw(signing.payload_segment) == doc.grant, id

      if output["invocation"] do
        args = tag(row["arguments"])

        assert ApprovalDocument.invocation_digest(doc.grant, "read", args, limits) ==
                 {:ok, raw(output["invocation"])},
               id
      end
    else
      assert ApprovalDocument.decode(bytes, limits) == {:error, :invalid}, id
      assert ApprovalDocument.decode_grant(bytes, limits) == {:error, :invalid}, id
      assert ApprovalDocument.digest(bytes, limits) == {:error, :invalid}, id

      assert ApprovalDocument.grant_signing_input(bytes, "issuer-1", limits) == {:error, :invalid},
             id
    end
  end

  defp assert_approval(%{"surface" => "invocation"} = row) do
    result =
      ApprovalDocument.invocation_digest(
        raw(row["grant_payload"]),
        row["operation"],
        tag(row["arguments"]),
        %{}
      )

    assert result == verdict(row, "invocation"), row["id"]
  end

  defp assert_approval(%{"surface" => "challenge"} = row) do
    fields = row["inputs"]
    input = challenge(fields)
    input = if Map.has_key?(fields, "extra"), do: Map.put(input, :extra, 1), else: input
    assert ApprovalDocument.challenge(input, %{}) == verdict(row, "challenge"), row["id"]
  end

  defp assert_approval(%{"surface" => "verify_answer"} = row) do
    input = expected_answer(row)
    bytes = raw(row["answer"])
    result = ApprovalDocument.verify_answer(raw(row["document"]), bytes, input)
    id = row["id"]

    if row["expected"]["verdict"] == "valid" do
      output = row["expected"]["facts"]
      assert {:ok, facts} = result, id
      assert facts.document_digest == raw(output["digest"]), id
      assert facts.action == action(output["action"]), id
      assert facts.sign_count == output["sign_count"], id
      assert facts.backup_eligible == output["backup_eligible"], id
      assert facts.backed_up == output["backed_up"], id
      assert facts.trust == :not_evaluated, id
      assert {:ok, answer} = ApprovalDocument.decode_answer(bytes, %{}), id
      assert ApprovalDocument.encode_answer(answer, %{}) == {:ok, bytes}, id
      refute String.contains?(inspect(facts), input.person), id
    else
      assert result == {:error, :invalid}, id
    end
  end

  defp assert_terms(%{"surface" => "document"} = row, bytes) do
    id = row["id"]
    limits = limits(row)
    output = row["expected"]
    host_digest = raw(row["terms_digest"])

    results = [
      TermsApproval.decode(bytes, limits),
      TermsApproval.decode_grant(bytes, limits),
      TermsApproval.digest(bytes, limits),
      TermsApproval.grant_signing_input(bytes, host_digest, "issuer-1", limits)
    ]

    if output["verdict"] == "valid" do
      assert [{:ok, document}, {:ok, terms}, {:ok, digest}, {:ok, signing}] = results, id
      assert document.grant == raw(output["grant_payload"]), id
      assert document.terms_digest == raw(output["terms_digest"]), id
      assert terms.grant_id == "grant-1", id
      assert digest == raw(output["digest"]), id
      assert signing.message == output["signing_input"], id
      assert TermsApproval.encode(document, limits) == {:ok, bytes}, id

      assert ApprovalDocument.challenge(challenge(row["inputs"]), limits) ==
               {:ok, raw(output["challenge"])},
             id

      if output["invocation"] do
        arguments = tag(row["arguments"])

        assert ApprovalDocument.invocation_digest(document.grant, "read", arguments, limits) ==
                 {:ok, raw(output["invocation"])},
               id
      end
    else
      assert Enum.uniq(results) == [{:error, :invalid}], id
    end
  end

  defp assert_terms(%{"surface" => "signing_input"} = row, bytes) do
    id = row["id"]
    host_digest = row["terms_digest"] && raw(row["terms_digest"])
    assert {:ok, _} = TermsApproval.decode(bytes, %{}), id
    result = TermsApproval.grant_signing_input(bytes, host_digest, row["key_id"], %{})

    if row["expected"]["verdict"] == "valid" do
      assert {:ok, signing} = result, id
      assert signing.message == row["expected"]["signing_input"], id
    else
      assert result == {:error, :invalid}, id
    end
  end

  defp assert_terms(%{"surface" => "verify_answer"} = row, bytes) do
    id = row["id"]
    result = TermsApproval.verify_answer(bytes, raw(row["answer"]), expected_terms_answer(row))

    if row["expected"]["verdict"] == "valid" do
      output = row["expected"]["facts"]
      assert {:ok, facts} = result, id
      assert facts.version == 2, id
      assert facts.terms_digest == raw(output["terms_digest"]), id
      assert facts.document_digest == raw(output["digest"]), id
      assert facts.action == action(output["action"]), id
      assert facts.sign_count == output["sign_count"], id
      assert facts.backup_eligible == output["backup_eligible"], id
      assert facts.backed_up == output["backed_up"], id
      assert facts.trust == :not_evaluated, id
    else
      assert result == {:error, :invalid}, id
    end
  end

  defp assert_terms(%{"surface" => "verify_effect"} = row, bytes) do
    id = row["id"]

    result =
      TermsApproval.verify_effect_statement(
        bytes,
        row["assertion"],
        raw(row["content"]),
        expected_statement(row)
      )

    if row["expected"]["verdict"] == "valid" do
      assert {:ok, facts} = result, id
      assert facts.assertion_digest == raw(row["expected"]["assertion_digest"]), id
      assert facts.document_digest == raw(row["expected"]["document_digest"]), id
      assert facts.attestor_key_id == row["expected"]["key_id"], id
    else
      assert result == {:error, :invalid}, id
    end
  end

  defp assert_terms(%{"surface" => "revision_1_document"} = row, bytes) do
    limits = limits(row)

    assert_refusal_or_ok(row, [
      ApprovalDocument.decode(bytes, limits),
      ApprovalDocument.decode_grant(bytes, limits),
      ApprovalDocument.digest(bytes, limits),
      ApprovalDocument.grant_signing_input(bytes, row["key_id"], limits)
    ])
  end

  defp assert_terms(%{"surface" => "revision_1_answer"} = row, bytes) do
    answer = raw(row["answer"])
    result = ApprovalDocument.verify_answer(bytes, answer, expected_answer(row))
    assert_refusal_or_ok(row, [result])
  end

  defp assert_terms(%{"surface" => "revision_1_effect"} = row, bytes) do
    content = raw(row["content"])
    expected = expected_statement(row)
    result = EffectStatement.verify(bytes, row["assertion"], content, expected)
    assert_refusal_or_ok(row, [result])
  end

  defp assert_refusal_or_ok(row, results) do
    for result <- results do
      if row["expected"]["verdict"] == "valid",
        do: assert({:ok, _} = result, row["id"]),
        else: assert(result == {:error, :invalid}, row["id"])
    end
  end

  defp expected_terms_answer(row) do
    terms_digest = row["answer_expected"]["terms_digest"]
    fields = Map.from_struct(expected_answer(row))

    struct(
      TermsApproval.ExpectedAnswer,
      Map.put(fields, :terms_digest, terms_digest && raw(terms_digest))
    )
  end

  defp challenge(fields) do
    struct(Challenge,
      document_digest: raw(fields["digest"]),
      case_id: fields["case_id"],
      revision: fields["revision"],
      slot: fields["slot"],
      role: fields["role"],
      action: action(fields["action"]),
      nonce: raw(fields["nonce"])
    )
  end

  defp limits(row) do
    Map.new(row["limits"] || %{}, fn {key, value} -> {String.to_existing_atom(key), value} end)
  end

  defp expected_answer(row) do
    fields = row["answer_expected"]

    struct(ExpectedAnswer,
      context: context(fields["context"]),
      case_id: fields["case_id"],
      revision: fields["revision"],
      slot: fields["slot"],
      role: fields["role"],
      action: action(fields["action"]),
      person: fields["person"],
      nonce: raw(fields["nonce"]),
      rp_id: fields["rp_id"],
      origin: fields["origin"],
      time: fields["time"],
      separation: if(fields["separation"] == "required", do: :required, else: :not_required),
      credential: credential(fields["credential"]),
      bounds: %{}
    )
  end

  defp expected_statement(row) do
    expected = row["statement_expected"]
    attestor = expected["attestor"]

    key = %HistoricalPublicKey{
      key_id: attestor["key_id"],
      public_key: raw(attestor["public_key"]),
      valid_from: attestor["valid_from"],
      valid_before: attestor["valid_before"]
    }

    struct(Expected,
      document_digest: raw(expected["document_digest"]),
      attestor: key,
      issuer: expected["issuer"],
      audience: expected["audience"],
      purpose: expected["purpose"],
      time: expected["time"],
      bounds: %{}
    )
  end

  defp verdict(row, field) do
    if row["expected"]["verdict"] == "valid",
      do: {:ok, raw(row["expected"][field])},
      else: {:error, :invalid}
  end

  defp cases(profile) do
    root = Path.join(@root, profile)
    index = root |> Path.join("index.json") |> File.read!() |> JSON.decode!()
    bytes = root |> Path.join("cases.json") |> File.read!()
    assert [%{"path" => "cases.json", "bytes" => size, "sha256" => digest}] = index["files"]
    assert byte_size(bytes) == size
    assert Base.encode16(:crypto.hash(:sha256, bytes), case: :lower) == digest
    rows = JSON.decode!(bytes)
    assert length(rows) == index["case_count"]
    assert length(Enum.uniq_by(rows, & &1["id"])) == length(rows)
    assert Enum.frequencies_by(rows, & &1["expected"]["verdict"]) == index["counts"]
    rows
  end

  defp context(fields) do
    struct(Context,
      domain: fields["domain"],
      environment: fields["environment"],
      realm: fields["realm"],
      application: fields["application"]
    )
  end

  defp credential(nil), do: nil

  defp credential(fields) do
    public = fields["public_key"]

    key =
      case public["algorithm"] do
        "es256" -> {:es256, raw(public["point"])}
        "rs256" -> {:rs256, raw(public["modulus"]), public["exponent"]}
      end

    struct(Credential,
      credential_id: raw(fields["credential_id"]),
      person: fields["person"],
      public_key: key,
      valid_from: fields["valid_from"],
      valid_before: fields["valid_before"] || :unbounded
    )
  end

  defp action("approve"), do: :approve
  defp action("refuse"), do: :refuse
  defp action(_), do: :invalid

  defp tag(value) do
    {:ok, tagged} = value |> JSON.encode!() |> Json.decode(%{})
    tagged
  end

  defp raw(value), do: Base.url_decode64!(value, padding: false)
end
