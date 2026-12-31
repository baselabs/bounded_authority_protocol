# Delegate part of a grant

Use delegation when a holder must pass a smaller share of its grant to another holder, for
example a coordinating agent that starts a worker. The first holder signs a link that names the
next holder. A receiver checks the whole chain back to the issuer's grant. This guide is for
teams that write the holder side, the issuer's withdrawal list, or the receiver.

`BoundedAuthorityProtocol.Delegation` builds and checks the chain. It accepts contract-major 2
grants and Ed25519 keys. The [delegated grant specification](../../spec/bap-delegated-grant.md)
defines every byte and refusal.

To run a complete example, open the
[offline grants, delegation and budgets notebook](../tutorials/notebooks/delegation-and-budgets.livemd).

## What a link can change

Each link can only narrow its parent:

| Field | Rule |
|---|---|
| Operations | Every operation is named by the parent. |
| Selectors | Every parent selector stays. The link can add more. |
| Audiences | A subset of the parent's audiences. |
| Time window | Starts no earlier and ends no later than the parent's window. |
| Remaining depth | At least one less than the parent's remaining depth. |
| Offline limits | Each limit is no larger than the parent's, in the same currency. |

A holder key in a chain never becomes a trusted issuer key. A chain has at least one link and at
most `max_depth` links, and the receiver chooses `max_depth` from 1 to 16.

## Sign a link

The issuer signs an ordinary major-2 grant for the first holder. The first holder then signs a
link for the worker. This example uses temporary keys and signs outside the library:

```elixir
alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Content
alias BoundedAuthorityProtocol.Delegation
alias BoundedAuthorityProtocol.V1
alias BoundedAuthorityProtocol.V2

{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{agent_public, agent_private} = :crypto.generate_key(:eddsa, :ed25519)
{worker_public, _worker_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, agent_thumbprint} = V1.Jwk.public_key_thumbprint_raw(agent_public, %{})
{:ok, worker_thumbprint} = V1.Jwk.public_key_thumbprint_raw(worker_public, %{})

now = 1_800_000_100
sign = fn message, key -> :crypto.sign(:eddsa, :none, message, [key, :ed25519]) end

root = %V2.Grant{
  key_id: "issuer-1",
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:root",
  audiences: ["https://records.example"],
  issued_at: now - 100,
  not_before: now - 100,
  expires_at: now + 3600,
  holder_thumbprint: agent_thumbprint,
  operations: [%V2.Operation{name: "read_record", selectors: [:all]}]
}

{:ok, root_input} = V2.grant_signing_input(root, %{})

{:ok, root_compact} =
  V2.assemble_compact(root_input, sign.(root_input.message, issuer_private), %{})

link = %Delegation.Grant{
  parent_compact: root_compact,
  signer_public_key: agent_public,
  issuer: root.issuer,
  grant_id: "urn:example:grant:worker",
  audiences: root.audiences,
  issued_at: now,
  not_before: now,
  expires_at: now + 600,
  holder_thumbprint: worker_thumbprint,
  operations: [
    %V2.Operation{
      name: "read_record",
      selectors: [:all, {:equals, ["id"], {:string, "record-42"}}]
    }
  ],
  depth: 0,
  offline: nil
}

{:ok, link_input} = Delegation.grant_signing_input(link, %{})

{:ok, link_compact} =
  Delegation.assemble_compact(link_input, sign.(link_input.message, agent_private), %{})

{:ok, decoded} = Delegation.decode_grant(link_compact, %{})
decoded.depth
```

The value is `0`. A depth of zero means that the worker cannot delegate again.

## Sign the withdrawal list

Every chain check needs a fresh list of withdrawn grants, signed by the issuer. The list names the
root grant and the digests of any grants in the chain that the issuer has withdrawn, in ascending
order. An empty list states that nothing is withdrawn.

```elixir
root_digest = :crypto.hash(:sha256, root_compact)
{:ok, withdrawal_content} = Delegation.withdrawal_content(root_digest, [], %{})
{:ok, content_digest} = Content.content_digest(withdrawal_content, %{})
format = "io.bounded-authority/withdrawal-list"

list = %Content.ContentAssertion{
  attestor_key_id: "issuer-1",
  jti: "urn:example:withdrawal:1",
  iss: root.issuer,
  aud: "https://records.example",
  sub: Base.url_encode64(root_digest, padding: false),
  profile: format,
  profile_digest: :crypto.hash(:sha256, format),
  content_digest: content_digest,
  gen: 1,
  prev: <<0::256>>,
  iat: now,
  nbf: now,
  exp: now + 300
}

{:ok, list_input} = Content.assertion_signing_input(list, %{})

{:ok, withdrawal_assertion} =
  Content.assemble_compact(list_input, sign.(list_input.message, issuer_private), %{})

byte_size(withdrawal_content)
```

The value is `32`: the root digest and no withdrawn grants.

## Check the chain

The receiver supplies the issuer keys it trusts, its own audience, its limits and the time.
`max_withdrawal_age` is the oldest list it accepts, in seconds.

```elixir
chain = %Delegation.Chain{
  grants: [root_compact, link_compact],
  withdrawal_assertion: withdrawal_assertion,
  withdrawal_content: withdrawal_content
}

expected = %Delegation.Expected{
  root_keys: [
    %V1.HistoricalPublicKey{
      key_id: "issuer-1",
      public_key: issuer_public,
      valid_from: now - 86_400,
      valid_before: :unbounded
    }
  ],
  issuer: "https://issuer.example",
  audience: "https://records.example",
  max_depth: 2,
  max_withdrawal_age: 60,
  evaluation_time: now + 10,
  clock_skew: 0,
  bounds: %{}
}

{:ok, facts} = Delegation.check_chain(chain, expected)
stale = Delegation.check_chain(chain, %{expected | evaluation_time: now + 120})
{facts.depth, facts.authorization, stale}
```

The value is `{1, :not_evaluated, {:error, :invalid}}`. The second check fails because the list is
older than 60 seconds.

To check a request, call `Delegation.check_envelope/4` with the chain, the worker's proof, the
same `Expected` value and a `Delegation.ExpectedLeaf` that holds the request context. The proof is
an ordinary major-2 holder proof over the last grant in the chain.

## Withdraw a delegation

Add the digest of the withdrawn grant to the next signed list. Withdrawing the root or a middle
grant stops every chain below it. An issuer can also stop all delegation under a root by not
signing new lists.

Withdrawal takes effect when the receiver gets the new list, or when its last list becomes older
than `max_withdrawal_age`. Choose that limit from how long a withdrawn grant may stay usable.

## Pass on offline limits

A chain can start from an [offline grant](offline-grant.md). To let the next holder also act
offline, set `offline` in the link to an `OfflineGrant.Limits` value. Its `count`, `value`,
`window_end` and `freshness` cannot be larger than the parent's, and its `currency` must be the
same. With `offline: nil` the next holder can act only online, and so can every holder after it.

When the last grant has offline limits, the chain facts have two more values:

| Fact | Meaning |
|---|---|
| `offline_window_end` | The time when offline use ends. Compare it with your clock and add no skew. |
| `offline_path` | One entry for each grant, the issuer's grant first, with its `digest`, `count` and `value`. |

Before the action, reserve one use at every entry of `offline_path` in one durable transaction. Use
the entry's digest and the matched audience as the key. If any entry has no uses left, refuse the
request and reserve nothing. Without this step, one holder could make many links and spend the full
count under each of them.

The oldest withdrawal list that the check accepts is the smallest of `max_withdrawal_age` and every
`freshness` value in the chain.

## What the host still does

Verified facts do not authorize an action. The host checks its live state, reserves the proof
against replay and applies its own policy before any effect.
