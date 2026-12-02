# Run from the source checkout with mix run documentation/how-to/examples/request-admission.exs.
# All keys, challenges, databases, and effects are disposable example data.
defmodule RequestAdmissionExample do
  @moduledoc false

  # Mix may prune the Mnesia code path. Only the standalone children execute Mnesia calls.
  unless Code.ensure_loaded?(:mnesia) do
    @compile {:no_warn_undefined, :mnesia}
  end

  alias BoundedAuthorityProtocol.V1

  alias V1.{
    ChainInput,
    ConsumptionEntry,
    Credentials,
    ExpectedChain,
    ExpectedRequest,
    Grant,
    Operation,
    Proof,
    TrustedIssuer
  }

  @issuer "https://issuer.example"
  @audience "https://services.example"
  @target "https://services.example/restart"
  @kid "issuer-key"
  @operation "restart_service"
  @chain "service-restarts"
  @genesis {0, <<0::256>>}
  @now 1_000
  @expires 2_000
  @max_skew 10
  @proof_max_age 30
  @interrupted 75

  @tables [
    challenges: [:nonce, :scope, :invocation],
    proof_uses: [:identity, :nonce, :retain_until],
    challenge_uses: [:nonce, :retain_until],
    invocations: [:identity, :intent],
    revoked: [:identity, :revoked],
    chain_head: [:chain, :head],
    applied: [:id, :effect]
  ]

  def launch!, do: run_child(["--run-scenarios"], 0)

  def run! do
    :ok = Application.load(:mnesia)
    directory = Path.join(System.tmp_dir!(), "bap-admission-#{random_id()}")
    File.mkdir!(directory)

    try do
      scenario(directory, "replays", &replays/0)
      scenario(directory, "race", &race/0)
      scenario(directory, "revocation", &revocation/0)
      scenario(directory, "store-failure", &store_failure/0)
      recovery_scenarios(directory)
    after
      File.rm_rf!(directory)
    end

    :ok
  end

  defp replays do
    world = world()
    request = request(world, 1, "first-proof")

    # Another signing key uses the same kid. The configured trust domain selects the key.
    other = world()

    unchanged({:error, :invalid}, fn ->
      submit(world.policy, request, credentials(other, request))
    end)

    original = credentials(world, request)
    {:ok, id} = submit(world.policy, request, original)
    deliver("recover")
    assert_ledger([{id, :acknowledged}], 1, [{id, "search"}])

    unchanged({:error, :proof_used}, fn ->
      submit(world.policy, request, original)
    end)

    # Exercise each uniqueness key in the proof ledger independently.
    new_challenge = request(world, 1, request.proof_id)
    same_challenge = %{request | proof_id: "another-proof"}

    for replay <- [new_challenge, same_challenge] do
      unchanged({:error, :proof_used}, fn ->
        submit(world, replay)
      end)
    end

    later = @now + @proof_max_age + @max_skew + 1
    elapsed = %{request | now: later}

    unchanged({:error, :invalid}, fn ->
      submit(world.policy, elapsed, original)
    end)

    fresh = request(world, 1, "fresh-proof", now: later)
    changed = request(world, 1, "changed-proof", service: "indexer", now: later)

    for replay <- [fresh, changed] do
      unchanged({:error, :invocation_used}, fn ->
        submit(world, replay)
      end)
    end

    # Both scopes are authenticated by the host. Only the original scope may read the result.
    other_scope = put_in(world.policy.scope, "operations-secondary")
    outside_scope = request(other_scope, 1, "other-scope-proof", now: later)

    for {context, retry} <- [{other_scope, outside_scope}, {world, changed}] do
      unchanged({:error, :retry_mismatch}, fn ->
        retry(context, retry)
      end)
    end

    {:ok, {^id, :acknowledged}} = retry(world, fresh)

    unchanged({:error, :proof_used}, fn ->
      retry(world, fresh)
    end)

    assert_ledger([{id, :acknowledged}], 2, [{id, "search"}])
  end

  defp race do
    world = world()
    initial = request(world, 1, "initial")
    {:ok, first} = submit(world, initial)
    parent = self()
    ref = make_ref()

    candidates =
      for {number, service} <- [{2, "search"}, {3, "indexer"}] do
        request = request(world, number, "contender-#{number}", service: service)
        {:ok, admission} = verify(world.policy, request, credentials(world, request))
        {request, admission}
      end

    contenders =
      for {request, admission} <- candidates do
        task =
          Task.async(fn ->
            observed = head()
            send(parent, {ref, self(), observed})

            receive do
              {^ref, :start} -> admit(admission, observed)
            after
              5_000 -> raise "Chain race did not start"
            end
          end)

        {task, request, admission.id}
      end

    {1, _} = same_head = head()

    for {task, _, _} <- contenders do
      pid = task.pid

      receive do
        {^ref, ^pid, ^same_head} -> :ok
      after
        5_000 -> raise "Chain worker did not read the common predecessor"
      end
    end

    for {task, _, _} <- contenders, do: send(task.pid, {ref, :start})

    results =
      for {task, request, id} <- contenders, do: {Task.await(task), request, id}

    [{{:ok, winner}, winning_request, winner}] =
      Enum.filter(results, &match?({{:ok, _}, _, _}, &1))

    [{{:error, :head_changed}, losing_request, loser}] =
      Enum.filter(results, &match?({{:error, _}, _, _}, &1))

    assert_ledger(
      [{first, :pending_effect}, {winner, :pending_effect}],
      2,
      []
    )

    {:ok, ^loser} = submit(world, losing_request)
    {:ok, winning_effect} = request_effect(winning_request)
    {:ok, losing_effect} = request_effect(losing_request)
    deliver("recover")

    assert_ledger(
      [{first, :acknowledged}, {winner, :acknowledged}, {loser, :acknowledged}],
      3,
      [{first, "search"}, {winner, winning_effect}, {loser, losing_effect}]
    )
  end

  defp revocation do
    world = world()
    request = request(world, 1, "before-revocation")
    {:ok, admission} = verify(world.policy, request, credentials(world, request))

    # Verification already succeeded. Revocation commits before admission gets its lock.
    :ok = revoke(admission)

    unchanged({:error, :revoked}, fn -> admit(admission, @genesis) end)
    assert_ledger([], 0, [])

    # The other ordering uses a separate grant, with no change to the first grant's status.
    next = world(world.issuer, "another-grant")
    request = request(next, 2, "before-commit")
    {:ok, admitted} = verify(next.policy, request, credentials(next, request))

    parent = self()
    ref = make_ref()

    admitting =
      Task.async(fn ->
        admit(admitted, @genesis, fn ->
          send(parent, {ref, :admission_locked})

          receive do
            {^ref, :commit} -> :ok
          after
            5_000 -> raise "Admission did not get permission to commit"
          end
        end)
      end)

    await_signal(ref, :admission_locked)

    revoking =
      Task.async(fn -> revoke(admitted, fn -> send(parent, {ref, :revocation_started}) end) end)

    await_signal(ref, :revocation_started)
    nil = Task.yield(revoking, 100)
    send(admitting.pid, {ref, :commit})
    {:ok, id} = Task.await(admitting)
    :ok = Task.await(revoking)

    fresh = request(next, 2, "after-commit")
    unchanged({:error, :revoked}, fn -> submit(next, fresh) end)
    unchanged({:error, :revoked}, fn -> retry(next, fresh) end)

    # The host completes the durable intent that won the ordering race.
    deliver("recover")
    assert_ledger([{id, :acknowledged}], 1, [{id, "search"}])
  end

  defp await_signal(ref, phase) do
    receive do
      {^ref, ^phase} -> :ok
    after
      5_000 -> raise "Worker did not reach #{phase}"
    end
  end

  defp store_failure do
    world = world()
    request = request(world, 1, "store-failure")
    {:ok, admission} = verify(world.policy, request, credentials(world, request))

    unchanged({:error, :store_unavailable}, fn ->
      :stopped = :mnesia.stop()

      try do
        admit(admission, @genesis)
      after
        open_store()
      end
    end)

    unchanged({:error, :store_lost}, fn ->
      # Abort after staging all writes, before the transaction can commit.
      admit(admission, @genesis, fn -> refuse(:store_lost) end)
    end)

    assert_ledger([], 0, [])
    {:ok, id} = submit(world, request)
    deliver("recover")
    assert_ledger([{id, :acknowledged}], 1, [{id, "search"}])
  end

  defp recovery_scenarios(directory) do
    for {mode, pending_state, effect_exists?} <- [
          {"before-effect", :pending_effect, false},
          {"after-destination-commit", :pending_effect, true},
          {"before-ack", :effect_committed, true}
        ] do
      scenario(directory, mode, fn ->
        world = world()
        request = request(world, 1, "recoverable")
        {:ok, id} = submit(world, request)
        assert_ledger([{id, :pending_effect}], 1, [])

        worker(mode, @interrupted)
        effects = if effect_exists?, do: [{id, "search"}], else: []
        assert_ledger([{id, pending_state}], 1, effects)

        if effect_exists? do
          unchanged({:error, :effect_exists}, fn ->
            commit(fn -> apply_effect(id, "search") end)
          end)
        end

        worker("recover", 0)
        assert_ledger([{id, :acknowledged}], 1, [{id, "search"}])
      end)
    end
  end

  # The request and authenticated route scope are host inputs. The proof supplies neither.
  defp request(world, number, proof_id, options \\ []) do
    invocation =
      "00000000-0000-4000-8000-#{String.pad_leading(Integer.to_string(number), 12, "0")}"

    challenge = random_id()
    service = Keyword.get(options, :service, "search")

    :ok =
      commit(fn ->
        insert_new({:challenges, challenge, world.policy.scope, invocation}, :challenge_exists)
      end)

    %{
      invocation: invocation,
      challenge: challenge,
      proof_id: proof_id,
      now: Keyword.get(options, :now, @now),
      arguments: {:object, [{"service", {:string, service}}]}
    }
  end

  defp world(issuer \\ signing_backend(), grant_id \\ "restart-grant") do
    holder = signing_backend()
    grant = grant_fields(holder, grant_id)

    %{
      issuer: issuer,
      holder: holder,
      grant:
        sign(V1.grant_signing_input(struct!(Grant, grant), %{}), issuer, &V1.assemble_compact/2),
      policy: %{scope: "operations-primary", keys: %{{@issuer, @kid} => elem(issuer, 0)}}
    }
  end

  defp grant_fields(holder, grant_id) do
    %{
      key_id: @kid,
      issuer: @issuer,
      grant_id: grant_id,
      audiences: [@audience],
      issued_at: 900,
      not_before: 900,
      expires_at: @expires,
      holder_thumbprint: thumbprint(holder),
      operations: [%Operation{name: @operation, selectors: [service_selector()]}]
    }
  end

  defp service_selector,
    do: {:one_of, ["service"], [{:string, "search"}, {:string, "indexer"}]}

  defp signing_backend do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {public, fn bytes -> :crypto.sign(:eddsa, :none, bytes, [private, :ed25519]) end}
  end

  defp thumbprint({public, _sign}) do
    {:ok, jwk} = V1.Jwk.encode_public(public, %{})
    {:ok, encoded} = V1.Jwk.thumbprint(jwk, %{})
    Base.url_decode64!(encoded, padding: false)
  end

  defp sign({:ok, input}, {_public, sign}, assemble) do
    {:ok, compact} = assemble.(input, sign.(input.message))
    compact
  end

  defp credentials(world, request) do
    proof = struct!(Proof, proof_fields(world.holder, world.grant, request))
    compact = sign(V1.proof_signing_input(proof, %{}), world.holder, &V1.assemble_compact/2)
    %Credentials{grant: world.grant, proof: compact}
  end

  defp proof_fields({public, _sign}, grant, request) do
    %{
      holder_public_key: public,
      proof_id: request.proof_id,
      method: "POST",
      target_uri: @target,
      issued_at: request.now,
      nonce: request.challenge,
      invocation_id: request.invocation,
      operation: @operation,
      grant_compact: grant,
      cast_arguments: request.arguments
    }
  end

  defp expected(policy, request, grant) do
    # Look up the hint in the registry of this host trust domain and configured issuer.
    with {:ok, %{kid: kid}} <- V1.untrusted_key_locator(grant),
         {:ok, public} <- Map.fetch(policy.keys, {@issuer, kid}),
         :ok <- check_challenge(policy, request) do
      {:ok,
       %ExpectedRequest{
         trusted_issuer: %TrustedIssuer{key_id: kid, public_key: public},
         issuer: @issuer,
         audience: @audience,
         method: "POST",
         target_uri: @target,
         invocation_id: request.invocation,
         operation: @operation,
         cast_arguments: request.arguments,
         evaluation_time: request.now,
         clock_skew: @max_skew,
         proof_max_age: @proof_max_age,
         nonce: {:required, request.challenge},
         bounds: %{}
       }}
    else
      :error -> {:error, :invalid}
      {:error, _} = error -> error
    end
  end

  defp check_challenge(policy, request) do
    %{scope: scope} = policy
    %{challenge: nonce, invocation: invocation} = request

    transaction(fn ->
      case :mnesia.read(:challenges, nonce) do
        [{:challenges, ^nonce, ^scope, ^invocation}] -> :ok
        _ -> refuse(:invalid)
      end
    end)
  end

  defp verify(policy, request, raw) do
    with {:ok, expected} <- expected(policy, request, raw.grant),
         {:ok, facts} <- V1.check_envelope(raw, expected),
         {:ok, effect} <- request_effect(request) do
      {:ok, admission(facts, policy, request, effect, [expected.method, facts.target_uri])}
    end
  end

  defp request_effect(%{arguments: {:object, [{"service", {:string, service}}]}}),
    do: {:ok, service}

  defp request_effect(_), do: {:error, :invalid}

  defp admission(facts, policy, request, effect, binding) do
    identity = [facts.issuer, facts.grant_id, facts.invocation_id]

    %{
      id: hash(identity),
      issuer: facts.issuer,
      grant: facts.grant_id,
      invocation: facts.invocation_id,
      holder: facts.holder_thumbprint,
      proof: facts.proof_id,
      challenge: request.challenge,
      scope: hash([policy.scope, facts.matched_audience, Base.encode16(facts.holder_thumbprint)]),
      fingerprint: hash([binding, facts.operation, Base.encode16(facts.request_hash)]),
      effect: effect,
      # Keep both replay identities at least through grant expiry plus maximum permitted skew.
      retain_until: facts.expires_at + @max_skew
    }
  end

  defp submit(world, request),
    do: submit(world.policy, request, credentials(world, request))

  defp submit(policy, request, raw) do
    with {:ok, admission} <- verify(policy, request, raw),
         do: submit_verified(admission)
  end

  defp submit_verified(admission) do
    with {:ok, observed} <- read_head(), do: admit(admission, observed)
  end

  defp admit(admission, {sequence, previous} = observed, before_commit \\ fn -> :ok end) do
    commit(fn ->
      # These row locks last through commit, including reads for keys that are absent.
      :ok = check_revocation(admission)
      :ok = use_proof(admission)
      {:ok, entry} = encode_entry(admission, sequence + 1, previous)
      :ok = insert_invocation(admission, sequence + 1, entry)
      :ok = advance_head(observed, {sequence + 1, entry.hash})
      :ok = before_commit.()
      {:ok, admission.id}
    end)
  end

  defp encode_entry(admission, sequence, previous) do
    commitment =
      hash(
        Enum.map(
          [
            admission.id,
            admission.scope,
            admission.fingerprint,
            :crypto.hash(:sha256, admission.effect)
          ],
          &Base.encode16/1
        )
      )

    V1.encode_consumption_entry(
      %ConsumptionEntry{
        chain_id: @chain,
        sequence: sequence,
        previous_hash: previous,
        commitment: commitment
      },
      %{}
    )
  end

  defp insert_invocation(admission, sequence, entry) do
    intent =
      admission
      |> Map.take([:id, :scope, :fingerprint, :effect, :retain_until])
      |> Map.merge(%{
        sequence: sequence,
        row: entry.bytes,
        row_hash: entry.hash,
        state: :pending_effect
      })

    insert_new({:invocations, invocation_key(admission), intent}, :invocation_used)
  end

  defp invocation_key(admission), do: {admission.issuer, admission.grant, admission.invocation}
  defp grant_key(admission), do: {admission.issuer, admission.grant}

  defp advance_head(observed, next) do
    case :mnesia.read(:chain_head, @chain, :write) do
      [{:chain_head, @chain, ^observed}] -> :mnesia.write({:chain_head, @chain, next})
      _ -> refuse(:head_changed)
    end
  end

  defp check_revocation(admission) do
    case :mnesia.read(:revoked, grant_key(admission), :read) do
      [] -> :ok
      [_] -> refuse(:revoked)
    end
  end

  defp revoke(admission, before_write \\ fn -> :ok end) do
    commit(fn ->
      before_write.()
      :mnesia.write({:revoked, grant_key(admission), true})
    end)
  end

  defp use_proof(admission) do
    identity = {admission.issuer, admission.holder, admission.proof}

    :ok =
      insert_new(
        {:proof_uses, identity, admission.challenge, admission.retain_until},
        :proof_used
      )

    insert_new({:challenge_uses, admission.challenge, admission.retain_until}, :proof_used)
  end

  # Retry reads an existing intent under current authenticated context. It adds no intent or effect.
  defp retry(world, request) do
    with {:ok, admission} <- verify(world.policy, request, credentials(world, request)) do
      %{scope: scope, fingerprint: fingerprint} = admission

      commit(fn ->
        :ok = check_revocation(admission)

        case :mnesia.read(:invocations, invocation_key(admission)) do
          [{:invocations, _, %{scope: ^scope, fingerprint: ^fingerprint, state: state}}] ->
            :ok = use_proof(admission)
            {:ok, {admission.id, state}}

          _ ->
            refuse(:retry_mismatch)
        end
      end)
    end
  end

  defp insert_new(record, conflict) do
    case :mnesia.read(elem(record, 0), elem(record, 1), :write) do
      [] -> :mnesia.write(record)
      [_] -> refuse(conflict)
    end
  end

  defp refuse(reason), do: :mnesia.abort({:refused, reason})

  defp transaction(work) do
    case :mnesia.transaction(work) do
      {:atomic, result} -> result
      {:aborted, {:refused, reason}} -> {:error, reason}
      {:aborted, {:node_not_running, _node}} -> {:error, :store_unavailable}
      {:aborted, reason} -> {:error, {:store_failure, reason}}
    end
  end

  defp commit(work) do
    case transaction(work) do
      {:error, _} = error ->
        error

      result ->
        # Flush the local log before returning success or crossing a crash point.
        :ok = :mnesia.sync_log()
        result
    end
  end

  defp worker(mode, expected_status) do
    directory = :mnesia.system_info(:directory)
    vm_args = Path.join(List.to_string(directory), "worker.args")

    # Encode the directory as an Erlang charlist term, including paths with spaces.
    File.write!(vm_args, ["-mnesia dir [", Enum.join(directory, ","), "]\n"])

    # Each VM uses the same local node name and opens the directory exclusively.
    :stopped = :mnesia.stop()

    try do
      run_child(["--worker", mode], expected_status, ["--vm-args", vm_args])
    after
      open_store()
    end
  end

  defp run_child(arguments, expected_status, vm_options \\ []) do
    code_path = Application.app_dir(:bounded_authority_protocol, "ebin")
    args = vm_options ++ ["-pa", code_path, __ENV__.file | arguments]
    {output, status} = System.cmd("elixir", args, stderr_to_stdout: true)

    if status != expected_status,
      do: raise("Admission subprocess #{Enum.join(arguments, " ")} exited #{status}: #{output}")

    :ok
  end

  def run_worker!(mode) do
    open_store()

    try do
      deliver(mode)
    after
      :stopped = :mnesia.stop()
    end
  end

  defp deliver(mode) do
    {:ok, rows} = transaction(fn -> {:ok, intents()} end)

    for {key, intent} <- rows, intent.state != :acknowledged do
      interrupt(mode, "before-effect")

      if intent.state == :pending_effect do
        :ok = confirm_effect(intent.id, intent.effect)
        interrupt(mode, "after-destination-commit")
        :ok = transition(key, :pending_effect, :effect_committed)
      end

      interrupt(mode, "before-ack")
      :ok = transition(key, :effect_committed, :acknowledged)
    end

    :ok
  end

  defp interrupt(point, point), do: :erlang.halt(@interrupted, flush: false)
  defp interrupt(_, _), do: :ok

  defp confirm_effect(id, effect) do
    # The destination commits independently of the invocation state in the host ledger.
    commit(fn ->
      case :mnesia.read(:applied, id, :write) do
        [] -> apply_effect(id, effect)
        [{:applied, ^id, ^effect}] -> :ok
        [_] -> refuse(:effect_mismatch)
      end
    end)
  end

  defp apply_effect(id, effect), do: insert_new({:applied, id, effect}, :effect_exists)

  defp transition(key, from, to) do
    commit(fn ->
      case :mnesia.read(:invocations, key, :write) do
        [{:invocations, ^key, %{state: ^from} = intent}] ->
          :mnesia.write({:invocations, key, %{intent | state: to}})

        _ ->
          refuse(:unexpected_state)
      end
    end)
  end

  defp scenario(directory, name, run) do
    Application.put_env(:mnesia, :dir, String.to_charlist(Path.join(directory, name)))
    :ok = :mnesia.create_schema([node()])
    :ok = :mnesia.start()

    try do
      for {table, attributes} <- @tables do
        {:atomic, :ok} =
          :mnesia.create_table(table, attributes: attributes, disc_copies: [node()])
      end

      :ok = wait_for_store()
      :ok = commit(fn -> :mnesia.write({:chain_head, @chain, @genesis}) end)
      run.()
    after
      :stopped = :mnesia.stop()
    end
  end

  defp open_store do
    :ok = :mnesia.start()
    :ok = wait_for_store()
  end

  defp wait_for_store, do: :mnesia.wait_for_tables(Keyword.keys(@tables), 5_000)

  defp head do
    {:ok, observed} = read_head()
    observed
  end

  defp read_head, do: transaction(fn -> {:ok, stored_head()} end)

  defp stored_head do
    [{:chain_head, @chain, head}] = :mnesia.read(:chain_head, @chain)
    head
  end

  defp unchanged(expected, attempt) do
    before = snapshot()
    ^expected = attempt.()
    ^before = snapshot()
  end

  defp intents do
    :mnesia.match_object({:invocations, :_, :_})
    |> Enum.map(fn {:invocations, key, intent} -> {key, intent} end)
    |> Enum.sort_by(fn {_, intent} -> intent.sequence end)
  end

  defp snapshot do
    {:ok, result} =
      transaction(fn ->
        invocations = intents()
        proofs = :mnesia.match_object({:proof_uses, :_, :_, :_}) |> Enum.sort()
        challenges = :mnesia.match_object({:challenge_uses, :_, :_}) |> Enum.sort()
        effects = :mnesia.match_object({:applied, :_, :_}) |> Enum.sort()
        {:ok, {invocations, proofs, challenges, stored_head(), effects}}
      end)

    result
  end

  defp assert_ledger(invocations, proof_count, effects) do
    {stored, proofs, challenges, {sequence, hash}, applied} = snapshot()
    count = length(invocations)
    ^count = sequence
    ^proof_count = length(proofs)
    retention = @expires + @max_skew

    expected_challenges =
      for {:proof_uses, _, nonce, ^retention} <- proofs, do: {:challenge_uses, nonce, retention}

    ^proof_count = length(expected_challenges)
    ^challenges = Enum.sort(expected_challenges)

    {outcomes, rows} =
      stored
      |> Enum.with_index(1)
      |> Enum.map(fn {{_, intent}, index} ->
        %{retain_until: ^retention, sequence: ^index} = intent
        {{intent.id, intent.state}, {intent.row, intent.row_hash}}
      end)
      |> Enum.unzip()

    ^invocations = outcomes

    expected_effects = effects |> Enum.map(fn {id, effect} -> {:applied, id, effect} end)
    ^applied = Enum.sort(expected_effects)
    assert_chain(rows, hash)
  end

  defp assert_chain([], <<0::256>>), do: :ok

  defp assert_chain(rows, hash) do
    {_, ^hash} = List.last(rows)
    count = length(rows)

    {:ok, _} =
      V1.check_chain(
        %ChainInput{rows: Enum.map(rows, &elem(&1, 0))},
        %ExpectedChain{
          chain_id: @chain,
          first_sequence: 1,
          last_sequence: count,
          row_count: count,
          previous_hash: elem(@genesis, 1),
          last_hash: hash,
          bounds: %{}
        }
      )
  end

  defp hash(fields), do: :crypto.hash(:sha256, :json.encode(fields))
  defp random_id, do: Base.url_encode64(:crypto.strong_rand_bytes(18), padding: false)
end

case System.argv() do
  ["--worker", mode] ->
    RequestAdmissionExample.run_worker!(mode)

  ["--run-scenarios"] ->
    RequestAdmissionExample.run!()

  _ ->
    RequestAdmissionExample.launch!()
end
