defmodule BoundedAuthorityProtocol.DelegationFixture do
  @moduledoc false
  alias BoundedAuthorityProtocol.{BudgetAssertion, Delegation, OfflineGrant, V1, V2}
  alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Content

  def key, do: :crypto.generate_key(:eddsa, :ed25519)
  def thumb({public, _}), do: elem(V1.Jwk.public_key_thumbprint_raw(public, %{}), 1)

  def world(options \\ []) do
    root_key = key()
    holder = key()

    limits = %OfflineGrant.Limits{
      count: 3,
      value: 5000,
      currency: "USD",
      window_end: 240,
      freshness: 60
    }

    ordinary = %V2.Grant{
      key_id: "root",
      issuer: "issuer",
      grant_id: "root-grant",
      audiences: ["A", "B"],
      issued_at: 100,
      not_before: 100,
      expires_at: 300,
      holder_thumbprint: thumb(holder),
      operations: [
        %V2.Operation{name: "accept", selectors: [:all, {:gte, ["amount"], {:integer, 0}}]}
      ]
    }

    offline = Keyword.get(options, :offline, true)

    root =
      if offline do
        grant = struct!(OfflineGrant.Grant, Map.put(Map.from_struct(ordinary), :limits, limits))
        {:ok, input} = OfflineGrant.grant_signing_input(grant, %{})
        sign(input, root_key, &OfflineGrant.assemble_compact/2)
      else
        {:ok, input} = V2.grant_signing_input(ordinary, %{})
        sign(input, root_key, &V2.assemble_compact/2)
      end

    expected = %Delegation.Expected{
      root_keys: [
        %V1.HistoricalPublicKey{
          key_id: "root",
          public_key: elem(root_key, 0),
          valid_from: 0,
          valid_before: :unbounded
        }
      ],
      issuer: "issuer",
      audience: "A",
      max_depth: 2,
      max_withdrawal_age: 120,
      evaluation_time: 200,
      clock_skew: 0,
      bounds: %{}
    }

    %{
      root: root,
      root_key: root_key,
      holder: holder,
      ordinary: ordinary,
      limits: if(offline, do: limits),
      expected: expected
    }
  end

  def child_input(world, options \\ []) do
    next = Keyword.get_lazy(options, :holder, &key/0)

    grant =
      struct!(
        Delegation.Grant,
        world.ordinary
        |> Map.from_struct()
        |> Map.delete(:key_id)
        |> Map.merge(%{
          parent_compact: world.root,
          signer_public_key: elem(world.holder, 0),
          grant_id: Keyword.get(options, :id, "child"),
          audiences: ["A"],
          issued_at: 110,
          not_before: 110,
          expires_at: 280,
          holder_thumbprint: thumb(next),
          depth: 0,
          offline: world.limits
        })
        |> Map.merge(Keyword.get(options, :changes, %{}))
      )

    {grant, next}
  end

  def child(world, options \\ []) do
    {grant, next} = child_input(world, options)
    {:ok, input} = Delegation.grant_signing_input(grant, %{})
    {sign(input, world.holder, &Delegation.assemble_compact/2), next}
  end

  def chain(world, child, changes \\ %{}) do
    {:ok, bytes} = Delegation.withdrawal_content(:crypto.hash(:sha256, world.root), [], %{})
    {:ok, digest} = Content.content_digest(bytes, %{})
    format = "io.bounded-authority/withdrawal-list"

    assertion =
      struct!(
        Content.ContentAssertion,
        %{
          attestor_key_id: "root",
          jti: "withdrawal",
          iss: "issuer",
          aud: "A",
          sub: Base.url_encode64(:crypto.hash(:sha256, world.root), padding: false),
          profile: format,
          profile_digest: :crypto.hash(:sha256, format),
          content_digest: digest,
          gen: 1,
          prev: <<0::256>>,
          iat: 150,
          nbf: 150,
          exp: 300
        }
        |> Map.merge(changes)
      )

    {:ok, input} = Content.assertion_signing_input(assertion, %{})

    %Delegation.Chain{
      grants: [world.root, child],
      withdrawal_content: bytes,
      withdrawal_assertion: sign(input, world.root_key, &Content.assemble_compact/2)
    }
  end

  def budget(world, grant, cap, spent) do
    assertion = %BudgetAssertion.Assertion{
      key_id: "root",
      jti: "budget",
      iss: "issuer",
      aud: "A",
      grant_digest: :crypto.hash(:sha256, grant),
      currency: "USD",
      cap: cap,
      spent: spent,
      seq: 3,
      window_start: 150,
      window_end: 250,
      iat: 150
    }

    {:ok, input} = BudgetAssertion.signing_input(assertion, %{})
    sign(input, world.root_key, &BudgetAssertion.assemble_compact/2)
  end

  def resign(compact, {_public, private}, change) do
    [h, p, _s] = String.split(compact, ".")
    bytes = p |> Base.url_decode64!(padding: false) |> change.()
    message = h <> "." <> Base.url_encode64(bytes, padding: false)

    message <>
      "." <>
      Base.url_encode64(:crypto.sign(:eddsa, :none, message, [private, :ed25519]), padding: false)
  end

  defp sign(input, {_public, private}, assemble) do
    signature = :crypto.sign(:eddsa, :none, input.message, [private, :ed25519])
    {:ok, compact} = assemble.(input, signature)
    compact
  end
end
