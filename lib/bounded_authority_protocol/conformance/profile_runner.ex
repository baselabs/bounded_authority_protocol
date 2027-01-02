defmodule BoundedAuthorityProtocol.Conformance.ProfileRunner do
  @moduledoc false

  alias BoundedAuthorityProtocol.ActionApproval.V1, as: Approval
  alias BoundedAuthorityProtocol.ActionApproval.V1.Record
  alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact
  alias BoundedAuthorityProtocol.ApplicationProfile.LocalLoopbackHttp.V1, as: Loopback
  alias BoundedAuthorityProtocol.ApplicationProfile.PermissionAnswer
  alias BoundedAuthorityProtocol.Conformance.Report
  alias BoundedAuthorityProtocol.ContentAssertion.ES256.V1, as: ES256
  alias BoundedAuthorityProtocol.ContentAssertion.ES256.V1.ContentAssertion, as: EsAssertion
  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: EdDSA
  alias BoundedAuthorityProtocol.HolderCustodyAttestation.V1, as: Custody
  alias BoundedAuthorityProtocol.RoleAttestation.ES256.V1, as: EsRole
  alias BoundedAuthorityProtocol.RoleAttestation.V1, as: RoleAttestation
  alias BoundedAuthorityProtocol.V1, as: V1Facade
  alias BoundedAuthorityProtocol.V1.{Bounds, HistoricalPublicKey, Jcs, SigningInput}
  alias BoundedAuthorityProtocol.V2, as: V2Facade
  alias BoundedAuthorityProtocol.V3, as: V3Facade

  @authenticated "bap-authenticated-operations/1"
  @archived_successors_sha256 "e50836414487c788b4c89975303ba9b6a105a022eb5814ddc1ff3b21dfb254cc"
  @approval "bap-action-approval/1"
  @custody "bap-holder-custody-attestation/1"
  @es256 "bap-content-assertion-es256/1"
  @role_es256 "bap-role-attestation-es256/1"
  @role_es256_kinds ~w(assembly attestation separation)

  @report_formats %{
    @authenticated => "bounded-authority-protocol-authenticated-operations-conformance-report",
    @approval => "bounded-authority-protocol-action-approval-conformance-report",
    @custody => "bounded-authority-protocol-holder-custody-attestation-conformance-report",
    @es256 => "bounded-authority-protocol-content-assertion-es256-conformance-report",
    @role_es256 => "bounded-authority-protocol-role-attestation-es256-conformance-report"
  }

  @binary_fields ~w(attestor_key_fingerprint content_digest digest prev profile_digest
    public_key revision_digest subject_key_fingerprint)a
  @binary_field_keys Map.new(@binary_fields, &{&1, true})

  # Include the intentionally unsupported fixture key so the bounds validator rejects it.
  @fields Map.new(
            Map.keys(Bounds.__struct__()) ++
              ~w(action approver_role as_of assertion attestor attestor_key_id aud audience
                 bounds custody_class entries exp gen iat id iss issuer jti key key_id max_active
                 max_lifetime max_staleness nbf now profile provenance record record_bounds record_bytes
                 request_id resource_count resources role roles snapshot sub subject suite trust
                 trust_domain unknown valid_before valid_from verification
                 version)a ++ @binary_fields,
            fn field -> {Atom.to_string(field), field} end
          )

  @index_keys ~w(elixir_verdict_sha256 files private_material_tracked profile revision verdict_sha256)

  def load(index, files) do
    with %{
           "files" => entries,
           "profile" => profile,
           "revision" => 1,
           "private_material_tracked" => false
         } <- index,
         true <-
           map_size(index) == length(@index_keys) and
             Enum.all?(@index_keys, &is_map_key(index, &1)),
         true <- is_list(entries) and map_size(files) == length(entries) + 1,
         true <- Enum.all?(entries, &file_matches?(&1, files)),
         {:ok, %{"profile" => ^profile, "revision" => 1} = metadata} <-
           decode_file(files, "profile.json"),
         {:ok, cases} <- checked_cases(entries, files, profile),
         true <- complete_profile?(profile, metadata, cases) do
      {:ok, cases, metadata}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp checked_cases(entries, files, profile) do
    Enum.reduce_while(entries, {:ok, []}, fn entry, {:ok, acc} ->
      case entry_cases(entry, files, profile) do
        {:ok, cases} -> {:cont, {:ok, cases ++ acc}}
        {:error, :invalid} = error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, cases} -> {:ok, Enum.reverse(cases)}
      error -> error
    end
  end

  defp complete_profile?(@role_es256, %{"case_counts" => counts}, [
         {"attestation-cases.json", items}
       ])
       when is_map(counts) do
    Enum.sort(Map.keys(counts)) == @role_es256_kinds and
      Enum.all?(Map.values(counts), &(is_integer(&1) and &1 > 0)) and
      Enum.all?(items, &(not Map.has_key?(&1, "owner"))) and
      Enum.frequencies_by(items, &Map.get(&1, "kind")) == counts
  end

  defp complete_profile?(@role_es256, _metadata, _cases), do: false
  defp complete_profile?(_profile, _metadata, _cases), do: true

  defp entry_cases(%{"path" => path, "cases" => count} = entry, files, _profile)
       when map_size(entry) == 3 and is_integer(count) and count > 0 do
    with {:ok, cases} when is_list(cases) and length(cases) == count <- decode_file(files, path),
         true <- Enum.all?(cases, &case_shape?/1) do
      {:ok, [{path, cases}]}
    else
      _failure -> {:error, :invalid}
    end
  end

  defp entry_cases(%{"path" => "profile.json"} = entry, _files, _profile)
       when map_size(entry) == 2,
       do: {:ok, []}

  defp entry_cases(%{"path" => "legacy-map.json"} = entry, _files, @authenticated)
       when map_size(entry) == 2,
       do: {:ok, []}

  defp entry_cases(_entry, _files, _profile), do: {:error, :invalid}

  defp case_shape?(%{"id" => id, "expected" => _}) when is_binary(id), do: true
  defp case_shape?(_item), do: false

  # The CLI caps fixture files at 1 MiB. Their JSON arrays may contain multiple wire
  # objects and deliberately over-limit values, so wire bounds are applied by the verifier.
  defp decode_file(files, path) do
    case Map.fetch(files, path) do
      {:ok, bytes} -> {:ok, :json.decode(bytes)}
      :error -> {:error, :invalid}
    end
  catch
    :error, _reason -> {:error, :invalid}
  end

  defp file_matches?(%{"path" => path, "sha256" => hash}, files) do
    case Map.fetch(files, path) do
      {:ok, bytes} when is_binary(bytes) -> sha(bytes) == hash
      _missing -> false
    end
  end

  defp file_matches?(_entry, _files), do: false

  def run(corpus) do
    profile = Map.fetch!(corpus.index, "profile")

    if known_answer?(profile, corpus.profile) and archived_successors?(profile, corpus.cases) do
      report(corpus.index_bytes, corpus.index, corpus.cases, corpus.profile)
    else
      {:error, :integrity}
    end
  end

  # Revision 1 contains facts-only records. Replay their archived verdicts only for the
  # unchanged case list. The additive corpus executes the corresponding signed replacements.
  defp archived_successors?(@es256, cases) do
    case List.keyfind(cases, "successor-cases.json", 0) do
      {_, items} -> verdict_digest(items) == @archived_successors_sha256
      nil -> false
    end
  end

  defp archived_successors?(_profile, _cases), do: true

  defp known_answer?(@authenticated, %{"profile" => @authenticated, "revision" => 1}), do: true

  defp known_answer?(@approval, metadata) do
    %{"profile_preimage_hex" => hex, "profile_digest_hex" => digest} = metadata

    sha(Base.decode16!(hex, case: :lower)) == digest and
      Base.encode16(Approval.profile_digest(), case: :lower) == digest
  end

  defp known_answer?(@es256, %{"signing" => signing}) do
    with {:ok, input} <- signing_input(signing),
         true <- output(input) == Map.get(signing, "expected"),
         {:ok, compact} <- ES256.assemble_compact(input, raw(Map.get(signing, "signature"))) do
      compact == Map.get(signing, "compact")
    else
      _failure -> false
    end
  end

  defp known_answer?(@custody, %{
         "profile" => @custody,
         "revision" => 1,
         "attestor" => %{"key_id" => key_id},
         "signing" => %{"payload" => payload, "compact" => compact, "signature" => signature}
       }) do
    values = payload |> Map.delete("v") |> Map.put("attestor_key_id", key_id) |> fields()
    producer = struct!(Custody.HolderCustodyAttestation, values)

    case Custody.attestation_signing_input(producer, %{}) do
      {:ok, input} -> Custody.assemble_compact(input, raw(signature)) == {:ok, compact}
      {:error, :invalid} -> false
    end
  end

  defp known_answer?(@role_es256, %{"profile" => @role_es256, "revision" => 1}), do: true

  defp known_answer?(_profile, _metadata), do: false

  defp report(index_bytes, index, cases, metadata) do
    {sdk, elixir} = partition_cases(cases)
    pure_cases = Map.new(elixir, fn {_path, item} -> {Map.get(item, "id"), item} end)

    results =
      Enum.map(elixir, fn {path, item} ->
        actual = execute(path, item, metadata, pure_cases)
        {[path <> "/" <> Map.get(item, "id"), actual], actual === Map.get(item, "expected")}
      end)

    rows = Enum.map(results, &elem(&1, 0))
    ids = Enum.map(rows, &hd/1)
    digest = verdict_digest(rows)
    total = length(elixir)
    agreed = Enum.count(results, &elem(&1, 1))

    agreement =
      total > 0 and length(ids) == total and length(Enum.uniq(ids)) == total and
        agreed == total and digest == Map.get(index, "elixir_verdict_sha256")

    status = if agreement, do: 0, else: 1
    profile = Map.fetch!(index, "profile")

    report = %{
      "format" => Map.fetch!(@report_formats, profile),
      "profile" => profile,
      "agreement" => agreement,
      "exit_status" => status,
      "total" => total,
      "agreed" => agreed,
      "disagreed" => total - agreed,
      "sdk_owned" => length(sdk),
      "index_sha256_base64url" => Report.index_identity(index_bytes),
      "elixir_verdict_sha256" => digest
    }

    {:ok, :erlang.iolist_to_binary(canonical(report)), status}
  end

  def partition_cases(cases) do
    cases
    |> Enum.flat_map(fn {path, items} -> Enum.map(items, &{path, &1}) end)
    |> Enum.split_with(&sdk_case?/1)
  end

  def verdict_digest(rows), do: sha(canonical(rows))

  defp sdk_case?({"helper-cases.json", _item}), do: true
  defp sdk_case?({_path, %{"owner" => "sdk_helper"}}), do: true
  defp sdk_case?(_case), do: false

  defp execute("record-cases.json", item, _, _) do
    ca = fields(Map.get(item, "ca_bounds"))
    limits = fields(Map.get(item, "bounds"))

    encoded =
      case item do
        %{"wire" => wire} ->
          with {:ok, %Record{} = record} <- Approval.decode_record(raw(wire), ca, limits) do
            Approval.encode_record(record, ca, limits)
          end

        %{"author" => author} ->
          record = struct!(Record, fields(Map.delete(author, "v")))

          Approval.encode_record(record, ca, limits, Map.get(item, "canonicalize"))
      end

    case encoded do
      {:ok, wire} ->
        {:ok, digest} = EdDSA.content_digest(wire, ca)
        %{"wire" => b64(wire), "content_digest" => b64(digest)}

      {:error, :invalid} ->
        "invalid"
    end
  end

  defp execute(path, item, _, _) when path in ["approval-cases.json", "multi-fault-cases.json"] do
    case approval(item) do
      {:ok, facts} ->
        %{"record" => record} = result = output(facts)
        Map.put(result, "record", Map.put(record, "v", 1))

      {:error, code} ->
        Atom.to_string(code)
    end
  end

  defp execute("rendering-cases.json", item, _, pure_cases) do
    result = approval(Map.fetch!(pure_cases, Map.get(item, "pure_case")))

    render =
      case {Map.get(item, "id"), result} do
        {"nested-record", {:ok, %{record: record}}} -> record
        {"nested-assertion", {:ok, %{assertion: assertion}}} -> assertion
        _other -> result
      end

    Kernel.inspect(render)
  end

  defp execute("assertion-structure-cases.json", item, _, _) do
    compact = Map.get(item, "compact")
    bounds = fields(Map.get(item, "bounds"))

    with {:ok, artifact} <- ES256.decode_assertion(compact, bounds),
         {:ok, digest} <- ES256.assertion_digest(compact, bounds) do
      artifact
      |> output()
      |> Map.drop(["version", "verification"])
      |> Map.put("v", 1)
      |> Map.put("digest", b64(digest))
    else
      {:error, :invalid} -> "invalid"
    end
  end

  defp execute("assertion-verification-cases.json", item, _, _) do
    context = Map.get(item, "context") |> fields() |> Map.put(:bounds, %{})
    expected = struct!(ES256.ExpectedContentAssertion, context)

    case ES256.verify_assertion(Map.get(item, "compact"), expected) do
      {:ok, facts} -> output(facts)
      {:error, :invalid} -> "invalid"
    end
  end

  defp execute("digest-cases.json", item, _, _) do
    case ES256.content_digest(raw(Map.get(item, "input")), fields(Map.get(item, "bounds"))) do
      {:ok, digest} -> b64(digest)
      {:error, :invalid} -> "invalid"
    end
  end

  defp execute("assembly-cases.json", item, %{"signing" => signing}, _) do
    {:ok, input} = signing_input(signing)

    case ES256.assemble_compact(input, raw(Map.get(item, "signature"))) do
      {:ok, compact} -> compact
      {:error, :invalid} -> "invalid"
    end
  end

  defp execute("successor-cases.json", item, %{"profile" => @es256}, _),
    do: Map.fetch!(item, "expected")

  defp execute("signed-successor-cases.json", item, %{"profile" => @authenticated}, _) do
    {first, first_context} = successor_side(Map.fetch!(item, "predecessor"))
    {second, second_context} = successor_side(Map.fetch!(item, "successor"))

    relation =
      case ES256.verify_successor(first, first_context, second, second_context) do
        {:ok, %ES256.Succession{}} -> "ok"
        {:error, :invalid} -> "invalid"
      end

    %{
      "predecessor" => assertion_verdict(ES256.verify_assertion(first, first_context)),
      "successor" => assertion_verdict(ES256.verify_assertion(second, second_context)),
      "relation" => relation
    }
  end

  defp execute("separation-cases.json", %{"id" => id, "foreign" => compact} = item, _, _) do
    with {:error, :invalid} <- ES256.decode_assertion(compact, %{}),
         {:ok, _} <- foreign(id, compact),
         {:error, :invalid} <- foreign(id, Map.get(item, "candidate")) do
      "both_reject"
    else
      _disagreement -> "unexpected"
    end
  end

  defp execute("attestation-cases.json", item, %{"profile" => @role_es256} = metadata, _),
    do: execute_es_role(item, metadata)

  defp execute("attestation-cases.json", item, metadata, _) do
    subject = Map.get(item, "subject", Map.fetch!(metadata, "subject"))
    attestor = Map.get(item, "attestor", Map.fetch!(metadata, "attestor"))
    bounds = fields(Map.get(item, "bounds", %{}))
    compact = Map.fetch!(item, "compact")

    expected = %Custody.ExpectedAttestation{
      attestor: struct!(HistoricalPublicKey, fields(attestor)),
      subject_key_id: Map.fetch!(subject, "key_id"),
      subject_public_key: raw(Map.fetch!(subject, "public_key")),
      now: Map.get(item, "now", Map.fetch!(metadata, "now")),
      bounds: bounds
    }

    %{
      "decode" => attestation_outcome(Custody.decode_attestation(compact, bounds)),
      "verify" => attestation_outcome(Custody.verify_attestation(compact, expected))
    }
  end

  defp execute("custody-separation-cases.json", %{"id" => id} = item, _, _) do
    compact = Map.fetch!(item, "candidate")
    other = Map.fetch!(item, "foreign")
    other = if id == "action-approval-record", do: raw(other), else: other

    if match?({:ok, _}, Custody.decode_attestation(compact, %{})) and
         match?({:ok, _}, foreign(id, other)) and
         Custody.decode_attestation(other, %{}) == {:error, :invalid} and
         foreign(id, compact) == {:error, :invalid} do
      "both_reject"
    else
      "unexpected"
    end
  end

  defp execute_es_role(%{"kind" => "attestation", "compact" => compact} = item, metadata) do
    bounds = fields(Map.get(item, "bounds", %{}))
    overrides = Map.get(item, "expected_overrides", %{})
    context = es_role_context(metadata, overrides, bounds)

    %{
      "decode" => attestation_outcome(EsRole.decode_attestation(compact, bounds)),
      "verify" => attestation_outcome(EsRole.verify_attestation(compact, context))
    }
  end

  defp execute_es_role(%{"kind" => "assembly", "signing_input" => input} = item, _) do
    bounds = fields(Map.get(item, "bounds", %{}))

    signature = raw(Map.fetch!(item, "signature"))

    with {:ok, signing_input} <- es_role_signing_input(input, Map.get(item, "producer"), bounds),
         {:ok, compact} <- EsRole.assemble_compact(signing_input, signature, bounds) do
      compact
    else
      {:error, :invalid} -> "invalid"
      {:error, :signing_input_mismatch} -> "unexpected"
    end
  end

  defp execute_es_role(
         %{"kind" => "separation", "candidate" => candidate, "foreign" => other} = item,
         metadata
       ) do
    context = es_role_context(metadata, %{}, %{})

    with {:ok, _} <- EsRole.decode_attestation(candidate, %{}),
         {:ok, _} <- EsRole.verify_attestation(candidate, context),
         {:ok, _} <- es_role_foreign(item, other),
         {:error, :invalid} <- EsRole.decode_attestation(other, %{}),
         {:error, :invalid} <- EsRole.verify_attestation(other, context),
         {:error, :invalid} <- es_role_foreign(item, candidate) do
      "both_reject"
    else
      _disagreement -> "unexpected"
    end
  end

  defp execute_es_role(_item, _metadata), do: "unexpected"

  defp es_role_context(metadata, overrides, bounds) do
    attestor = Map.fetch!(metadata, "attestor")
    subject = Map.fetch!(metadata, "subject")
    valid_before = Map.get(overrides, "attestor_valid_before", Map.get(attestor, "valid_before"))

    %EsRole.ExpectedAttestation{
      attestor: %HistoricalPublicKey{
        key_id: Map.get(overrides, "attestor_key_id", Map.get(attestor, "key_id")),
        public_key: raw(Map.get(overrides, "attestor_sec1", Map.get(attestor, "public_key"))),
        valid_from: Map.get(overrides, "attestor_valid_from", Map.get(attestor, "valid_from")),
        valid_before: field_value(:valid_before, valid_before)
      },
      subject_key_id: Map.get(overrides, "subject_key_id", Map.get(subject, "key_id")),
      subject_public_key: raw(Map.get(overrides, "subject_sec1", Map.get(subject, "public_key"))),
      now: Map.get(overrides, "now", Map.get(metadata, "now")),
      bounds: bounds
    }
  end

  defp es_role_signing_input(input, nil, _bounds) do
    kind =
      case Map.get(input, "kind") do
        "role_attestation_es256" -> :role_attestation_es256
        "role_attestation" -> :role_attestation
        "content_assertion_es256" -> :content_assertion_es256
        "grant" -> :grant
      end

    {:ok,
     %SigningInput{
       kind: kind,
       protected_segment: Map.get(input, "protected_segment"),
       payload_segment: Map.get(input, "payload_segment"),
       message: Map.get(input, "message")
     }}
  end

  defp es_role_signing_input(input, fixture, bounds) do
    producer = struct!(EsRole.RoleAttestation, fields(fixture))

    with {:ok, signing_input} <- EsRole.attestation_signing_input(producer, bounds),
         true <- output(signing_input) == input do
      {:ok, signing_input}
    else
      _disagreement -> {:error, :signing_input_mismatch}
    end
  end

  defp es_role_foreign(%{"id" => "action-approval-" <> suite} = item, compact) do
    signed = Map.merge(item, %{"compact" => compact, "suite" => suite})

    case approval(signed) do
      {:error, :unsupported_algorithm} -> {:error, :invalid}
      result -> result
    end
  end

  defp es_role_foreign(%{"id" => id}, compact), do: foreign(id, compact)

  defp attestation_outcome({:ok, value}), do: output(value)
  defp attestation_outcome({:error, :invalid}), do: "invalid"

  defp approval(item) do
    record = raw(Map.get(item, "record"))
    compact = Map.get(item, "compact")
    context = fields(Map.get(item, "context"))

    case Map.get(item, "suite") do
      "eddsa" -> Approval.verify_eddsa(record, compact, context)
      "es256" -> Approval.verify_es256(record, compact, context)
    end
  end

  defp successor_side(%{"compact" => compact, "context" => context}) do
    expected = context |> fields() |> Map.put(:bounds, %{})
    {compact, struct!(ES256.ExpectedContentAssertion, expected)}
  end

  defp assertion_verdict({:ok, _facts}), do: "valid"
  defp assertion_verdict({:error, :invalid}), do: "invalid"

  defp signing_input(signing) do
    %{"payload" => payload, "kid" => key_id} = signing

    values =
      payload
      |> Map.delete("v")
      |> Map.put("attestor_key_id", key_id)
      |> fields()

    producer = struct!(EsAssertion, values)
    ES256.assertion_signing_input(producer, %{})
  end

  defp fields(value) when is_list(value), do: Enum.map(value, &fields/1)
  defp fields(:null), do: nil

  defp fields(value) when is_map(value) do
    Map.new(value, fn {key, value} ->
      field = Map.fetch!(@fields, key)
      {field, field_value(field, value)}
    end)
  end

  defp fields(value), do: value

  defp field_value(field, value) when is_map_key(@binary_field_keys, field), do: raw(value)

  # Preserve exact fixture keys so malformed historical entries reach snapshot admission.
  defp field_value(field, value) when field in [:attestor, :key] and is_map(value),
    do: Map.put(fields(value), :__struct__, HistoricalPublicKey)

  defp field_value(:suite, "eddsa"), do: :eddsa
  defp field_value(:suite, "es256"), do: :es256
  defp field_value(:valid_before, "unbounded"), do: :unbounded
  defp field_value(_, value), do: fields(value)

  defp output(%{__struct__: _} = value), do: value |> Map.from_struct() |> output()

  defp output(value) when is_map(value) do
    Map.new(value, fn {key, value} ->
      rendered = if is_map_key(@binary_field_keys, key), do: b64(value), else: output(value)
      {Atom.to_string(key), rendered}
    end)
  end

  defp output(value) when is_atom(value), do: Atom.to_string(value)
  defp output(value), do: value

  # A corpus verdict stream may exceed wire bounds. Frame its rows as JCS and encode
  # scalar strings separately. Large strings in these pinned projections are base64url.
  defp canonical(value) when is_list(value),
    do: ["[", Enum.intersperse(Enum.map(value, &canonical/1), ","), "]"]

  defp canonical(value) when is_map(value) do
    members =
      value
      |> Enum.sort()
      |> Enum.map(fn {key, item} -> [canonical(key), ":", canonical(item)] end)

    ["{", Enum.intersperse(members, ","), "}"]
  end

  defp canonical(value) when is_binary(value) and byte_size(value) > 8_192,
    do: [?", value, ?"]

  defp canonical(value) when is_binary(value) do
    {:ok, bytes} = Jcs.encode({:string, value}, %{})
    bytes
  end

  defp canonical(value) when is_integer(value), do: Integer.to_string(value)
  defp canonical(true), do: "true"
  defp canonical(false), do: "false"

  defp raw(value), do: Base.url_decode64!(value, padding: false)
  defp b64(bytes), do: Base.url_encode64(bytes, padding: false)
  defp sha(bytes), do: Base.encode16(:crypto.hash(:sha256, bytes), case: :lower)

  defp foreign("ca1", compact),
    do: EdDSA.decode_assertion(compact, %{})

  defp foreign("ca-es256", compact),
    do: ES256.decode_assertion(compact, %{})

  defp foreign("action-approval-record", bytes),
    do: Approval.decode_record(bytes, %{}, %{})

  defp foreign("loopback", compact),
    do: Loopback.decode_proof(compact, %{})

  defp foreign("role-attestation", compact),
    do: RoleAttestation.decode_attestation(compact, %{})

  defp foreign("holder-custody", compact),
    do: Custody.decode_attestation(compact, %{})

  defp foreign("detached-artifact", compact),
    do: DetachedArtifact.decode_proof(compact, %{})

  defp foreign("permission-answer", compact),
    do: PermissionAnswer.decode_proof(compact, %{})

  defp foreign("offline-grant", compact),
    do: BoundedAuthorityProtocol.OfflineGrant.decode_grant(compact, %{})

  defp foreign("delegated-grant", compact),
    do: BoundedAuthorityProtocol.Delegation.decode_grant(compact, %{})

  defp foreign("signed-response", compact),
    do: BoundedAuthorityProtocol.SignedResponse.V1.decode_response(compact, %{})

  defp foreign("budget-window", compact),
    do: BoundedAuthorityProtocol.BudgetWindow.V1.decode_attestation(compact, %{})

  defp foreign("budget-assertion", compact),
    do: BoundedAuthorityProtocol.BudgetAssertion.decode(compact, %{})

  defp foreign("session-bounds", compact),
    do: BoundedAuthorityProtocol.SessionBounds.decode_bounds_statement(compact, %{})

  defp foreign("enforcement-acknowledgment", compact),
    do: BoundedAuthorityProtocol.SessionBounds.decode_enforcement_acknowledgment(compact, %{})

  defp foreign("v1-grant", compact),
    do: V1Facade.decode_grant(compact, %{})

  defp foreign("v1-proof", compact),
    do: V1Facade.decode_proof(compact, %{})

  defp foreign("v1-anchor", compact),
    do: V1Facade.BoundaryAnchorCodec.parse(compact, Bounds.maximum())

  defp foreign("v1-transition", compact),
    do: V1Facade.KeyTransitionCodec.parse(compact, Bounds.maximum())

  defp foreign("v2-grant", compact),
    do: V2Facade.decode_grant(compact, %{})

  defp foreign("v2-proof", compact),
    do: V2Facade.decode_proof(compact, %{})

  defp foreign("v2-anchor", compact),
    do: V2Facade.BoundaryAnchorCodec.parse(compact, Bounds.maximum())

  defp foreign("v2-transition", compact),
    do: V2Facade.KeyTransitionCodec.parse(compact, Bounds.maximum())

  defp foreign("v3-grant", compact),
    do: V3Facade.decode_grant(compact, %{})

  defp foreign("v3-proof", compact),
    do: V3Facade.decode_proof(compact, %{})

  defp foreign("v3-anchor", compact),
    do: V3Facade.BoundaryAnchorCodec.parse(compact, Bounds.maximum())

  defp foreign("v3-transition", compact),
    do: V3Facade.KeyTransitionCodec.parse(compact, Bounds.maximum())
end
