# Accept a grant while offline

Use an offline grant when a device or service must act while it cannot reach the issuer, for
example a field tablet that orders spare parts from a site with no connection. The issuer signs
limits into the grant: how many uses, how large each use can be, and when offline use ends. This
guide is for teams that issue those grants or accept them.

`BoundedAuthorityProtocol.OfflineGrant` builds and checks this grant. It uses contract-major 2 and
Ed25519 keys. Ordinary verifiers refuse it, so a service accepts one only if you call this module.
The [offline grant specification](../../spec/bap-offline-grant.md) defines every byte and refusal.

To run a complete example, open the
[offline grants, delegation and budgets notebook](../tutorials/notebooks/delegation-and-budgets.livemd).

## Choose the limits

| Field | Meaning |
|---|---|
| `count` | The number of offline uses for each audience in the grant. |
| `value` | The largest amount for one use, in the smallest unit of the currency. |
| `currency` | Three uppercase ASCII letters. |
| `window_end` | The time when offline use ends. It is after `issued_at` and no later than `expires_at`. |
| `freshness` | The oldest withdrawal evidence that the acceptor can rely on, in seconds. |

The most that a grant can expose is `value * count * number of audiences`. The package refuses a
grant when that product is above 9,223,372,036,854,775,807.

## Issue the grant

```elixir
alias BoundedAuthorityProtocol.OfflineGrant
alias BoundedAuthorityProtocol.V1
alias BoundedAuthorityProtocol.V2

{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{holder_public, _holder_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, holder_thumbprint} = V1.Jwk.public_key_thumbprint_raw(holder_public, %{})
now = 1_800_000_000

grant = %OfflineGrant.Grant{
  key_id: "issuer-1",
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:parts",
  audiences: ["https://parts.example"],
  issued_at: now,
  not_before: now,
  expires_at: now + 86_400,
  holder_thumbprint: holder_thumbprint,
  operations: [%V2.Operation{name: "order_part", selectors: [:all]}],
  limits: %OfflineGrant.Limits{
    count: 3,
    value: 5_000,
    currency: "USD",
    window_end: now + 28_800,
    freshness: 3_600
  }
}

{:ok, input} = OfflineGrant.grant_signing_input(grant, %{})
signature = :crypto.sign(:eddsa, :none, input.message, [issuer_private, :ed25519])
{:ok, compact} = OfflineGrant.assemble_compact(input, signature, %{})

V2.decode_grant(compact, %{})
```

The value is `{:error, :invalid}`. The ordinary major-2 decoder refuses an offline grant.

## Check the grant

```elixir
trusted = %V1.TrustedIssuer{key_id: "issuer-1", public_key: issuer_public}

expected = %V1.ExpectedGrant{
  issuer: "https://issuer.example",
  audience: "https://parts.example",
  evaluation_time: now + 60,
  clock_skew: 0,
  bounds: %{}
}

{:ok, facts} = OfflineGrant.verify_grant(compact, trusted, expected)
{:ok, decoded} = OfflineGrant.decode_grant(compact, %{})
{facts.window_end - now, decoded.limits.value, facts.grant.authorization}
```

The value is `{28800, 5000, :not_evaluated}`.

Read the limits only from the same bytes that verified. To check a request, call
`OfflineGrant.check_envelope/2` with the grant and an ordinary major-2 holder proof. Its facts have
an `offline_path` with one entry: the grant's SHA-256 `digest`, its `count` and its `value`.

## Count each use

The package keeps no state. Before the device acts, the host does these steps:

1. Compare `window_end` with the device's own clock. Do not add clock skew.
2. Refuse an amount above `value` or in another currency.
3. Refuse when the newest withdrawal evidence is older than `freshness` seconds.
4. Reserve one use in durable storage under the grant digest and the matched audience, and refuse
   when `count` uses are taken.
5. Reserve the proof against replay.

If a holder can also delegate the grant, use the same counter for direct and delegated uses. The
digest in `offline_path` equals `root_digest` in the
[delegation facts](delegation.md#pass-on-offline-limits). Record each offline use in an
[offline chain](offline-chain.md) so that you can reconcile it later.

A valid signature does not authorize an action. The host's own policy does.
