# Check a signed budget

Use a signed budget when a grant allows an action many times and the issuer also wants to limit the
total. The issuer signs a statement about that total, and your service checks it before it accepts
the next request. This guide is for teams that sign those statements or check them.

The package has two forms:

| Form | What the issuer signs | Use it when |
|---|---|---|
| Budget assertion, `BoundedAuthorityProtocol.BudgetAssertion` | The ceiling and the total spent so far | The service may see both totals |
| Budget window, `BoundedAuthorityProtocol.BudgetWindow.V1` | An amount allotted to one service for one time window | The totals stay private to the issuer |

Both name one exact grant by its SHA-256 digest. The
[budget assertion](../../spec/bap-budget-assertion.md) and
[budget window](../../spec/bap-budget-window-v1.md) specifications define every byte and refusal.

To run a complete example, open the
[offline grants, delegation and budgets notebook](../tutorials/notebooks/delegation-and-budgets.livemd).

## Sign an assertion

```elixir
alias BoundedAuthorityProtocol.BudgetAssertion
alias BoundedAuthorityProtocol.V1
alias BoundedAuthorityProtocol.V2

{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{holder_public, _holder_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, holder_thumbprint} = V1.Jwk.public_key_thumbprint_raw(holder_public, %{})
sign = fn message -> :crypto.sign(:eddsa, :none, message, [issuer_private, :ed25519]) end
now = 1_800_000_000

grant = %V2.Grant{
  key_id: "issuer-1",
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:compute",
  audiences: ["https://jobs.example"],
  issued_at: now,
  not_before: now,
  expires_at: now + 86_400,
  holder_thumbprint: holder_thumbprint,
  operations: [%V2.Operation{name: "start_job", selectors: [:all]}]
}

{:ok, grant_input} = V2.grant_signing_input(grant, %{})
{:ok, grant_compact} = V2.assemble_compact(grant_input, sign.(grant_input.message), %{})

assertion = %BudgetAssertion.Assertion{
  key_id: "issuer-1",
  jti: "urn:example:budget:7",
  iss: "https://issuer.example",
  aud: "https://jobs.example",
  grant_digest: :crypto.hash(:sha256, grant_compact),
  currency: "USD",
  cap: 50_000,
  spent: 42_000,
  seq: 7,
  window_start: now,
  window_end: now + 3_600,
  iat: now
}

{:ok, input} = BudgetAssertion.signing_input(assertion, %{})
{:ok, compact} = BudgetAssertion.assemble_compact(input, sign.(input.message), %{})
{:ok, decoded} = BudgetAssertion.decode(compact, %{})
decoded.cap - decoded.spent
```

The value is `8000`, in the smallest unit of the currency.

The issuer raises `seq` with every assertion for a grant, across all audiences, and signs the
correct totals. The package cannot check either promise.

## Check an assertion

Check the request itself first with the ordinary envelope function. Then check the budget:

```elixir
expected = %BudgetAssertion.Expected{
  root_keys: [
    %V1.HistoricalPublicKey{
      key_id: "issuer-1",
      public_key: issuer_public,
      valid_from: now - 86_400,
      valid_before: :unbounded
    }
  ],
  issuer: "https://issuer.example",
  audience: "https://jobs.example",
  min_seq: 7,
  now: now + 60,
  bounds: %{}
}

{:ok, facts} = BudgetAssertion.verify(compact, grant_compact, expected)

{BudgetAssertion.headroom(compact, facts, 3_000), BudgetAssertion.headroom(compact, facts, 9_000)}
```

The value is `{{:ok, 5000}, {:error, :exceeded}}`. A request for 3,000 leaves 5,000. A request for
9,000 is above what remains.

The facts do not contain the totals, so they are safe to log with other facts. `headroom/3` reads
the totals from the bytes and refuses bytes that do not match the facts.

Keep the highest `seq` that you accept in durable storage and pass it as `min_seq`. Otherwise a
holder can present an older assertion that shows less spent. A newer assertion for one audience
also rules out older ones for every other audience of that grant.

## Check a budget window

A budget window gives one service an amount to draw from, in any unit you name. The service keeps
its own durable total of what it has drawn.

```elixir
alias BoundedAuthorityProtocol.BudgetWindow.V1, as: BudgetWindow

{:ok, grant_digest} = BudgetWindow.grant_digest(grant_compact, %{})

window = %BudgetWindow.BudgetWindow{
  attestor_key_id: "issuer-1",
  jti: "urn:example:window:3",
  iss: "https://issuer.example",
  aud: "https://jobs.example",
  budget: "urn:example:budget:gpu",
  grant_digest: grant_digest,
  unit: "gpu-second",
  allot: 600,
  seq: 3,
  window_start: now,
  window_end: now + 3_600,
  iat: now,
  nbf: now,
  exp: now + 3_600
}

{:ok, window_input} = BudgetWindow.attestation_signing_input(window, %{})

{:ok, window_compact} =
  BudgetWindow.assemble_compact(window_input, sign.(window_input.message), %{})

{:ok, window_facts} =
  BudgetWindow.verify_attestation(window_compact, %BudgetWindow.ExpectedBudgetWindow{
    attestor: hd(expected.root_keys),
    issuer: "https://issuer.example",
    audience: "https://jobs.example",
    budget: "urn:example:budget:gpu",
    unit: "gpu-second",
    grant_digest: grant_digest,
    min_seq: 3,
    max_age: 600,
    now: now + 60,
    bounds: %{}
  })

BudgetWindow.allotment_headroom(window_facts, 450)
```

The value is `{:ok, 150}`. Pass the total drawn in this window, with the new request included.

## Use a budget with delegation

`BudgetAssertion.verify/3` refuses a delegated grant. Check the
[delegation chain](delegation.md) first, then call `BudgetAssertion.verify_link/2` for each link and
audience. It takes one assertion for the parent grant and one for the child grant. The child can
have at most what remains under the parent, in the same currency and inside the same window.

Two children can each pass that check for the same remaining amount. Reserve every amount against
all of its ancestors, not only against the child.

## What the host still does

The host reserves the amount before it acts, records what was used and settles the difference. A
verified budget says what the issuer signed. It does not prove that the money or units still exist.
