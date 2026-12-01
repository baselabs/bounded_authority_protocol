# Run from the source checkout with mix run docs/examples/request-admission.exs.
# All keys, challenges, databases, and effects are disposable example data.
defmodule RequestAdmissionExample do
  @moduledoc false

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

  def run! do
    directory = Path.join(System.tmp_dir!(), "bap-admission-#{random_id()}")
    File.mkdir!(directory)

    try do
      scenario(directory, "replays", &replays/2)
      scenario(directory, "race", &race/2)
      scenario(directory, "revocation", &revocation/2)
      scenario(directory, "store-failure", &store_failure/2)
      recovery_scenarios(directory)
    after
      File.rm_rf!(directory)
    end

    :ok
  end

  defp replays(host, destination) do
    world = world()
    request = request(host, world, 1, "first-proof")

    # Another signing key uses the same kid. The configured trust domain selects the key.
    other = world()

    unchanged(host, destination, {:error, :invalid}, fn ->
      submit(host, world.policy, request, credentials(other, request))
    end)

    original = credentials(world, request)
    {:ok, id} = submit(host, world.policy, request, original)
    deliver(host, destination, "recover")
    assert_ledger(host, destination, [{id, "acknowledged"}], 1, [{id, "search"}])

    unchanged(host, destination, {:error, :proof_used}, fn ->
      submit(host, world.policy, request, original)
    end)

    # Exercise each uniqueness key in the proof ledger independently.
    new_challenge = request(host, world, 1, request.proof_id)
    same_challenge = %{request | proof_id: "another-proof"}

    for replay <- [new_challenge, same_challenge] do
      unchanged(host, destination, {:error, :proof_used}, fn ->
        submit(host, world, replay)
      end)
    end

    later = @now + @proof_max_age + @max_skew + 1
    elapsed = %{request | now: later}

    unchanged(host, destination, {:error, :invalid}, fn ->
      submit(host, world.policy, elapsed, original)
    end)

    fresh = request(host, world, 1, "fresh-proof", now: later)
    changed = request(host, world, 1, "changed-proof", service: "indexer", now: later)

    for replay <- [fresh, changed] do
      unchanged(host, destination, {:error, :invocation_used}, fn ->
        submit(host, world, replay)
      end)
    end

    # Both scopes are authenticated by the host. Only the original scope may read the result.
    other_scope = put_in(world.policy.scope, "operations-secondary")
    outside_scope = request(host, other_scope, 1, "other-scope-proof", now: later)

    for {context, retry} <- [{other_scope, outside_scope}, {world, changed}] do
      unchanged(host, destination, {:error, :retry_mismatch}, fn ->
        retry(host, context, retry)
      end)
    end

    {:ok, {^id, "acknowledged"}} = retry(host, world, fresh)

    unchanged(host, destination, {:error, :proof_used}, fn ->
      retry(host, world, fresh)
    end)

    assert_ledger(host, destination, [{id, "acknowledged"}], 2, [{id, "search"}])
  end

  defp race(host, destination) do
    world = world()
    initial = request(host, world, 1, "initial")
    {:ok, first} = submit(host, world, initial)
    parent = self()
    ref = make_ref()

    candidates =
      for {number, service} <- [{2, "search"}, {3, "indexer"}] do
        request = request(host, world, number, "contender-#{number}", service: service)
        {:ok, admission} = verify(host, world.policy, request, credentials(world, request))
        {request, admission}
      end

    contenders =
      for {request, admission} <- candidates do
        task =
          Task.async(fn ->
            with_db(
              host,
              fn db ->
                observed = head(db)
                send(parent, {ref, self(), observed})

                receive do
                  {^ref, :start} -> admit(db, admission, observed, fn -> :ok end)
                after
                  5_000 -> raise "Chain race did not start"
                end
              end,
              timeout: 2_000
            )
          end)

        {task, request, admission.id}
      end

    {1, _} = same_head = with_db(host, &head/1)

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
      host,
      destination,
      [{first, "pending_effect"}, {winner, "pending_effect"}],
      2,
      []
    )

    {:ok, ^loser} = submit(host, world, losing_request)
    {:ok, winning_effect} = request_effect(winning_request.arguments)
    {:ok, losing_effect} = request_effect(losing_request.arguments)
    deliver(host, destination, "recover")

    assert_ledger(
      host,
      destination,
      [{first, "acknowledged"}, {winner, "acknowledged"}, {loser, "acknowledged"}],
      3,
      [{first, "search"}, {winner, winning_effect}, {loser, losing_effect}]
    )
  end

  defp revocation(host, destination) do
    world = world()
    request = request(host, world, 1, "before-revocation")
    {:ok, admission} = verify(host, world.policy, request, credentials(world, request))

    revocation =
      "INSERT INTO revoked VALUES (#{blob(admission.issuer)}, #{blob(admission.grant)});"

    with_db(host, fn writer ->
      # Verification already succeeded. The revocation commits before admission gets its lock.
      [] = query!(writer, "BEGIN IMMEDIATE;")
      [] = query!(writer, revocation)
      [] = query!(writer, "COMMIT;")

      unchanged(host, destination, {:error, :revoked}, fn ->
        with_db(host, &admit(&1, admission, @genesis, fn -> :ok end))
      end)

      assert_ledger(host, destination, [], 0, [])

      # The other ordering uses a separate grant, with no change to the first grant's status.
      next = world(world.issuer, "another-grant")
      request = request(host, next, 2, "before-commit")
      {:ok, admitted} = verify(host, next.policy, request, credentials(next, request))

      revoke_next =
        "INSERT INTO revoked VALUES (#{blob(admitted.issuer)}, #{blob(admitted.grant)});"

      {:ok, id} =
        with_db(host, fn db ->
          admit(db, admitted, @genesis, fn ->
            {:error, :busy} = query(writer, revoke_next)
            :ok
          end)
        end)

      [] = query!(writer, revoke_next)
      fresh = request(host, next, 2, "after-commit")

      unchanged(host, destination, {:error, :revoked}, fn -> submit(host, next, fresh) end)
      unchanged(host, destination, {:error, :revoked}, fn -> retry(host, next, fresh) end)

      # The host completes the durable intent that won the ordering race.
      deliver(host, destination, "recover")
      assert_ledger(host, destination, [{id, "acknowledged"}], 1, [{id, "search"}])
    end)
  end

  defp store_failure(host, destination) do
    world = world()
    request = request(host, world, 1, "store-failure")
    {:ok, admission} = verify(host, world.policy, request, credentials(world, request))

    with_db(host, fn writer ->
      [] = query!(writer, "BEGIN IMMEDIATE;")

      unchanged(host, destination, {:error, :busy}, fn ->
        with_db(host, &admit(&1, admission, @genesis, fn -> :ok end), timeout: 75)
      end)

      [] = query!(writer, "ROLLBACK;")
    end)

    unchanged(host, destination, {:error, :store_lost}, fn ->
      with_db(host, fn db ->
        admit(db, admission, @genesis, fn ->
          # All writes happened on this connection. EOF rolls them back before COMMIT is sent.
          close_db(db)
          with {:ok, ["1"]} <- query(db, "SELECT 1;"), do: :ok
        end)
      end)
    end)

    assert_ledger(host, destination, [], 0, [])
    {:ok, id} = submit(host, world, request)
    deliver(host, destination, "recover")
    assert_ledger(host, destination, [{id, "acknowledged"}], 1, [{id, "search"}])
  end

  defp recovery_scenarios(directory) do
    for {mode, pending_state, effect_exists?} <- [
          {"before-effect", "pending_effect", false},
          {"after-destination-commit", "pending_effect", true},
          {"before-ack", "effect_committed", true}
        ] do
      scenario(directory, mode, fn host, destination ->
        world = world()
        request = request(host, world, 1, "recoverable")
        {:ok, id} = submit(host, world, request)
        assert_ledger(host, destination, [{id, "pending_effect"}], 1, [])

        worker(host, destination, mode, @interrupted)
        effects = if effect_exists?, do: [{id, "search"}], else: []
        assert_ledger(host, destination, [{id, pending_state}], 1, effects)

        if effect_exists? do
          with_db(destination, fn db ->
            [] =
              query!(db, """
              CREATE TRIGGER refuse_repeat BEFORE INSERT ON applied
              BEGIN SELECT RAISE(ABORT, 'recovery must confirm the existing effect'); END;
              """)
          end)
        end

        worker(host, destination, "recover", 0)
        assert_ledger(host, destination, [{id, "acknowledged"}], 1, [{id, "search"}])
      end)
    end
  end

  # The request and authenticated route scope are host inputs. The proof supplies neither.
  defp request(host, world, number, proof_id, options \\ []) do
    invocation =
      "00000000-0000-4000-8000-#{String.pad_leading(Integer.to_string(number), 12, "0")}"

    challenge = random_id()
    service = Keyword.get(options, :service, "search")

    with_db(host, fn db ->
      [] =
        query!(db, """
        INSERT INTO challenges VALUES (#{blob(challenge)}, #{blob(world.policy.scope)}, #{blob(invocation)});
        """)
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

  defp expected(host, policy, request, grant) do
    # Look up the hint in the registry of this host trust domain and configured issuer.
    with {:ok, %{kid: kid}} <- V1.untrusted_key_locator(grant),
         {:ok, public} <- Map.fetch(policy.keys, {@issuer, kid}),
         :ok <- check_challenge(host, policy, request) do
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

  defp check_challenge(host, policy, request) do
    with_db(host, fn db ->
      case query(db, """
           SELECT 1 FROM challenges WHERE nonce = #{blob(request.challenge)}
             AND scope = #{blob(policy.scope)} AND invocation = #{blob(request.invocation)};
           """) do
        {:ok, ["1"]} -> :ok
        {:ok, []} -> {:error, :invalid}
        {:error, _} = error -> error
      end
    end)
  end

  defp verify(host, policy, request, raw) do
    with {:ok, expected} <- expected(host, policy, request, raw.grant),
         {:ok, facts} <- V1.check_envelope(raw, expected),
         {:ok, effect} <- request_effect(expected.cast_arguments) do
      {:ok, admission(facts, policy, request, effect, [expected.method, facts.target_uri])}
    end
  end

  defp request_effect({:object, [{"service", {:string, service}}]}),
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

  defp submit(host, world, request),
    do: submit(host, world.policy, request, credentials(world, request))

  defp submit(host, policy, request, raw) do
    with {:ok, admission} <- verify(host, policy, request, raw),
         do: submit_verified(host, admission)
  end

  defp submit_verified(host, admission) do
    with_db(host, fn db ->
      with {:ok, observed} <- read_head(db), do: admit(db, admission, observed, fn -> :ok end)
    end)
  end

  defp admit(db, admission, {sequence, previous}, before_commit) do
    transaction(db, fn ->
      # The writer lock covers the fresh revocation and head checks, both replay rows and intent.
      with :ok <- check_revocation(db, admission),
           :ok <- use_proof(db, admission),
           {:ok, entry} <- encode_entry(admission, sequence + 1, previous),
           :ok <- insert_claim(db, admission, sequence + 1, entry),
           :ok <- advance_head(db, sequence, previous, entry.hash),
           :ok <- before_commit.() do
        {:ok, admission.id}
      end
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

  defp insert_claim(db, admission, sequence, entry) do
    insert_one(db, :invocation_used, """
    INSERT INTO claims (issuer, grant_id, invocation, id, scope, fingerprint, effect,
      retain_until, sequence, row, row_hash, state)
    VALUES (#{blob(admission.issuer)}, #{blob(admission.grant)}, #{blob(admission.invocation)},
      #{blob(admission.id)}, #{blob(admission.scope)}, #{blob(admission.fingerprint)},
      #{blob(admission.effect)}, #{admission.retain_until}, #{sequence}, #{blob(entry.bytes)},
      #{blob(entry.hash)}, 'pending_effect')
    ON CONFLICT (issuer, grant_id, invocation) DO NOTHING;
    """)
  end

  defp advance_head(db, sequence, previous, next) do
    insert_one(db, :head_changed, """
    UPDATE chain_head SET sequence = sequence + 1, row_hash = #{blob(next)}
      WHERE sequence = #{sequence} AND row_hash = #{blob(previous)};
    """)
  end

  defp check_revocation(db, admission) do
    case query(db, """
         SELECT 1 FROM revoked
           WHERE issuer = #{blob(admission.issuer)} AND grant_id = #{blob(admission.grant)};
         """) do
      {:ok, []} -> :ok
      {:ok, ["1"]} -> {:error, :revoked}
      {:error, _} = error -> error
    end
  end

  defp use_proof(db, admission) do
    insert_one(db, :proof_used, """
    INSERT INTO proof_uses VALUES (#{blob(admission.issuer)}, #{blob(admission.holder)},
      #{blob(admission.proof)}, #{blob(admission.challenge)}, #{admission.retain_until})
    ON CONFLICT DO NOTHING;
    """)
  end

  # Retry reads an existing intent under current authenticated context. It adds no claim or effect.
  defp retry(host, world, request) do
    with {:ok, admission} <- verify(host, world.policy, request, credentials(world, request)) do
      with_db(host, fn db ->
        transaction(db, fn ->
          with :ok <- check_revocation(db, admission),
               {:ok, [state]} <-
                 query(db, """
                 SELECT state FROM claims WHERE id = #{blob(admission.id)}
                   AND scope = #{blob(admission.scope)}
                   AND fingerprint = #{blob(admission.fingerprint)};
                 """),
               :ok <- use_proof(db, admission) do
            {:ok, {admission.id, state}}
          else
            {:ok, []} -> {:error, :retry_mismatch}
            {:error, _} = error -> error
          end
        end)
      end)
    end
  end

  defp insert_one(db, conflict, sql) do
    case query(db, sql <> "SELECT changes();") do
      {:ok, ["1"]} -> :ok
      {:ok, ["0"]} -> {:error, conflict}
      {:error, _} = error -> error
    end
  end

  defp transaction(db, work) do
    with {:ok, []} <- query(db, "BEGIN IMMEDIATE;") do
      case work.() do
        {:ok, _} = result ->
          case query(db, "COMMIT;") do
            {:ok, []} ->
              result

            {:error, :busy} = error ->
              rollback(db, error)

            {:error, _} ->
              close_db(db)
              {:error, :commit_unknown}
          end

        {:error, _} = error ->
          rollback(db, error)
      end
    end
  end

  defp rollback(db, error) do
    if query(db, "ROLLBACK;") != {:ok, []}, do: close_db(db)
    error
  end

  defp worker(host, destination, mode, expected_status) do
    code_path = Application.app_dir(:bounded_authority_protocol, "ebin")
    args = ["-pa", code_path, __ENV__.file, "--worker", host, destination, mode]
    {output, status} = System.cmd("elixir", args, stderr_to_stdout: true)

    if status != expected_status,
      do: raise("Admission worker #{mode} exited #{status}: #{output}")
  end

  def deliver(host, destination, mode) do
    rows =
      with_db(
        host,
        &query!(&1, """
        SELECT hex(id), hex(effect), state FROM claims WHERE state != 'acknowledged' ORDER BY sequence;
        """)
      )

    for row <- rows do
      [id, bytes, state] = String.split(row, "|")
      identity = id |> Base.decode16!() |> blob()
      effect = bytes |> Base.decode16!() |> blob()

      if mode == "before-effect", do: System.halt(@interrupted)

      if state == "pending_effect" do
        with_db(destination, fn db ->
          {:ok, :confirmed} =
            transaction(db, fn ->
              lookup = "SELECT hex(effect) FROM applied WHERE id = #{identity};"

              case query!(db, lookup) do
                [] -> [] = query!(db, "INSERT INTO applied VALUES (#{identity}, #{effect});")
                [^bytes] -> :ok
              end

              {:ok, :confirmed}
            end)
        end)

        if mode == "after-destination-commit", do: System.halt(@interrupted)
        transition(host, identity, "pending_effect", "effect_committed")
      end

      if mode == "before-ack", do: System.halt(@interrupted)
      transition(host, identity, "effect_committed", "acknowledged")
    end

    :ok
  end

  defp transition(host, identity, from, to) do
    with_db(host, fn db ->
      [] =
        query!(db, """
        UPDATE claims SET state = '#{to}' WHERE id = #{identity} AND state = '#{from}';
        """)
    end)
  end

  defp scenario(directory, name, run) do
    host = Path.join(directory, "#{name}-host.sqlite")
    destination = Path.join(directory, "#{name}-destination.sqlite")

    with_db(host, fn db ->
      [] =
        query!(db, """
        CREATE TABLE challenges (nonce BLOB PRIMARY KEY, scope BLOB NOT NULL, invocation BLOB NOT NULL);
        CREATE TABLE proof_uses (issuer BLOB, holder BLOB, proof_id BLOB, nonce BLOB UNIQUE NOT NULL,
          retain_until INTEGER NOT NULL, PRIMARY KEY (issuer, holder, proof_id)) WITHOUT ROWID;
        CREATE TABLE claims (issuer BLOB, grant_id BLOB, invocation BLOB, id BLOB UNIQUE NOT NULL,
          scope BLOB NOT NULL, fingerprint BLOB NOT NULL, effect BLOB NOT NULL,
          retain_until INTEGER NOT NULL, sequence INTEGER NOT NULL, row BLOB NOT NULL, row_hash BLOB NOT NULL,
          state TEXT NOT NULL CHECK (state IN ('pending_effect', 'effect_committed', 'acknowledged')),
          PRIMARY KEY (issuer, grant_id, invocation)) WITHOUT ROWID;
        CREATE TABLE revoked (issuer BLOB, grant_id BLOB, PRIMARY KEY (issuer, grant_id)) WITHOUT ROWID;
        CREATE TABLE chain_head (sequence INTEGER NOT NULL, row_hash BLOB NOT NULL);
        INSERT INTO chain_head VALUES (0, zeroblob(32));
        """)
    end)

    with_db(destination, fn db ->
      [] =
        query!(db, "CREATE TABLE applied (id BLOB PRIMARY KEY NOT NULL, effect BLOB NOT NULL);")
    end)

    run.(host, destination)
  end

  defp head(db) do
    {:ok, observed} = read_head(db)
    observed
  end

  defp read_head(db) do
    with {:ok, [line]} <- query(db, "SELECT sequence, hex(row_hash) FROM chain_head;") do
      [sequence, hash] = String.split(line, "|")
      {:ok, {String.to_integer(sequence), Base.decode16!(hash)}}
    end
  end

  defp unchanged(host, destination, expected, attempt) do
    before = snapshot(host, destination)
    ^expected = attempt.()
    ^before = snapshot(host, destination)
  end

  defp snapshot(host, destination) do
    with_db(host, fn db ->
      claims =
        query!(db, """
        SELECT hex(id), hex(scope), hex(fingerprint), hex(effect), retain_until, sequence,
          hex(row), hex(row_hash), state FROM claims ORDER BY sequence;
        """)

      proofs =
        query!(db, """
        SELECT hex(issuer), hex(holder), hex(proof_id), hex(nonce), retain_until
          FROM proof_uses ORDER BY issuer, holder, proof_id;
        """)

      effects =
        with_db(destination, &query!(&1, "SELECT hex(id), hex(effect) FROM applied ORDER BY id;"))

      {claims, proofs, head(db), effects}
    end)
  end

  defp assert_ledger(host, destination, claims, proof_count, effects) do
    {stored_claims, proofs, {sequence, hash}, applied} = snapshot(host, destination)
    count = length(claims)
    ^count = sequence
    ^proof_count = length(proofs)
    retention = Integer.to_string(@expires + @max_skew)
    true = Enum.all?(proofs, &String.ends_with?(&1, "|" <> retention))

    {outcomes, rows} =
      stored_claims
      |> Enum.with_index(1)
      |> Enum.map(fn {line, index} ->
        [id, _, _, _, ^retention, position, row, row_hash, state] = String.split(line, "|")
        ^index = String.to_integer(position)
        {{Base.decode16!(id), state}, {Base.decode16!(row), Base.decode16!(row_hash)}}
      end)
      |> Enum.unzip()

    ^claims = outcomes

    expected_effects =
      effects
      |> Enum.map(fn {id, bytes} -> Base.encode16(id) <> "|" <> Base.encode16(bytes) end)
      |> Enum.sort()

    ^expected_effects = applied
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
  defp blob(bytes), do: "X'#{Base.encode16(bytes)}'"

  # Like the approval example, use SQLite over standard I/O and binary SQL literals.
  defp with_db(path, work, options \\ []) do
    executable = System.find_executable("sqlite3") || raise "SQLite CLI is required"
    timeout = Keyword.get(options, :timeout, 0)

    db =
      Port.open({:spawn_executable, executable}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        {:line, 65_536},
        {:args, ["-batch", "-list", "-noheader", "-init", "/dev/null", path]}
      ])

    try do
      true = Port.command(db, ".timeout #{timeout}\n")
      work.(db)
    after
      close_db(db)
    end
  end

  defp close_db(db) do
    if Port.info(db) do
      Port.command(db, ".quit\n")

      receive do
        {^db, {:exit_status, _}} -> :ok
      after
        5_000 -> Port.close(db)
      end
    end
  end

  defp query!(db, sql) do
    {:ok, rows} = query(db, sql)
    rows
  end

  defp query(db, sql) do
    if Port.info(db) do
      true = Port.command(db, [sql, "\n.print bap-sql-end\n"])
      collect(db, [], [], nil)
    else
      {:error, :store_lost}
    end
  end

  defp collect(db, rows, fragments, error) do
    receive do
      {^db, {:data, {:eol, "bap-sql-end"}}} when fragments == [] ->
        if error, do: {:error, error}, else: {:ok, Enum.reverse(rows)}

      {^db, {:data, {:noeol, fragment}}} ->
        collect(db, rows, [fragment | fragments], error)

      {^db, {:data, {:eol, last}}} ->
        line = fragments |> Enum.reverse([last]) |> IO.iodata_to_binary()

        if String.starts_with?(line, ["Runtime error", "Parse error", "Error"]) do
          code = if String.contains?(line, "database is locked"), do: :busy, else: :database
          collect(db, rows, [], code)
        else
          collect(db, [line | rows], [], error)
        end

      {^db, {:exit_status, _}} ->
        {:error, :store_lost}
    after
      5_000 ->
        Port.close(db)
        {:error, :store_timeout}
    end
  end
end

case System.argv() do
  ["--worker", host, destination, mode] ->
    RequestAdmissionExample.deliver(host, destination, mode)

  _ ->
    RequestAdmissionExample.run!()
end
