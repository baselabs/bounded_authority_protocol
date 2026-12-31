# Bounded Authority Protocol™

[![CI](https://github.com/baselabs/bounded_authority_protocol/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/bounded_authority_protocol/actions/workflows/ci.yml)
[![Hex version](https://img.shields.io/hexpm/v/bounded_authority_protocol.svg)](https://hex.pm/packages/bounded_authority_protocol)
[![HexDocs](https://img.shields.io/badge/hex-docs-blue.svg)](https://hexdocs.pm/bounded_authority_protocol)
![REUSE status](https://api.reuse.software/badge/github.com/baselabs/bounded_authority_protocol)
[![License](https://img.shields.io/hexpm/l/bounded_authority_protocol.svg)](LICENSE)

Bounded Authority Protocol (BAP) is an open wire specification, Elixir verifier, and conformance
suite for developers who need to verify what an agent can ask a service to do. An issuer signs a
grant that limits operations and argument values, and a holder signs a proof for each exact
request. The service verifies both against its own trusted public keys, context, and clock.

## Why use BAP with the agents you already run

BAP lets the receiving service enforce a signed grant even when an agent misreads an instruction
or follows one from untrusted content. Keep your existing agents, prompts, tools, and transport.
A grant can limit a deployment to staging, document reads to named projects, or a message to one
channel.

| Service concern | Existing controls | With BAP |
|---|---|---|
| Scope of a call | Prompts describe limits, and API credentials or scopes gate access. | The service verifies an issuer's limits on the exact operation, arguments, audience, and time. |
| Copied credentials | A bearer credential can be used by anyone who has it. | A copied grant alone is unusable. The holder must sign the exact request, and the service must prevent replay. |
| Independent evidence | A reviewer needs access to the original operator's logs or auth service. | A reviewer can check a supplied chain, signed anchors, or archived evidence offline against independently trusted inputs. |

A support agent receives an email instructing it to export every record. Its grant covers
`read_record` for a fixed list of projects. The service derives the attempted export operation
from the request, and BAP returns `{:error, :invalid}`. The service refuses the call and can retain
the signed request as evidence.

BAP adds little when one team controls both sides and ordinary authorization plus append-only logs
already meet its needs. The verifier returns facts. The service chooses trusted keys, checks
revocation, prevents replay, and decides whether to act.

## Install

Add `{:bounded_authority_protocol, "~> 2.1"}` to `deps/0` in `mix.exs`, then run:

```sh
mix deps.get
```

## Verify one request

Paste this into `iex -S mix` in the project you just configured. An issuer grants permission
to publish in one section, and a holder signs one article request using throwaway keys.

```elixir
alias BoundedAuthorityProtocol.V1

alias BoundedAuthorityProtocol.V1.{Credentials, ExpectedRequest, Grant, Operation, Proof, TrustedIssuer}

# Use throwaway keys for this example.
{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, holder_thumbprint} = V1.Jwk.public_key_thumbprint_raw(holder_public, %{})

grant = %Grant{
  key_id: "issuer-1",
  issuer: "https://issuer.example",
  grant_id: "grant-001",
  audiences: ["https://docs.example"],
  issued_at: 1_800_000_000,
  not_before: 1_800_000_000,
  expires_at: 1_800_003_600,
  holder_thumbprint: holder_thumbprint,
  operations: [
    %Operation{name: "publish_article", selectors: [{:equals, ["section"], {:string, "science"}}]}
  ]
}

{:ok, grant_input} = V1.grant_signing_input(grant, %{})
grant_signature = :crypto.sign(:eddsa, :none, grant_input.message, [issuer_private, :ed25519])
{:ok, grant_compact} = V1.assemble_compact(grant_input, grant_signature)

now = 1_800_000_100
arguments = {:object, [{"section", {:string, "science"}}, {"title", {:string, "Tides"}}]}

proof = %Proof{
  holder_public_key: holder_public,
  proof_id: "proof-001",
  method: "POST",
  target_uri: "https://docs.example/articles",
  issued_at: now,
  nonce: nil,
  invocation_id: "9b2f1c3e-7a51-4d0e-8f6a-2c4b5d6e7f80",
  operation: "publish_article",
  grant_compact: grant_compact,
  cast_arguments: arguments
}

{:ok, proof_input} = V1.proof_signing_input(proof, %{})
proof_signature = :crypto.sign(:eddsa, :none, proof_input.message, [holder_private, :ed25519])
{:ok, proof_compact} = V1.assemble_compact(proof_input, proof_signature)

dispatch_arguments = {:object, [{"section", {:string, "science"}}, {"title", {:string, "Tides"}}]}
expected = %ExpectedRequest{
  trusted_issuer: %TrustedIssuer{key_id: "issuer-1", public_key: issuer_public},
  issuer: "https://issuer.example",
  audience: "https://docs.example",
  method: "POST",
  target_uri: "https://docs.example/articles",
  invocation_id: "9b2f1c3e-7a51-4d0e-8f6a-2c4b5d6e7f80",
  operation: "publish_article",
  cast_arguments: dispatch_arguments,
  evaluation_time: now,
  clock_skew: 60,
  proof_max_age: 300,
  nonce: :not_required,
  bounds: %{}
}

credentials = %Credentials{grant: grant_compact, proof: proof_compact}
{:ok, facts} = V1.check_envelope(credentials, expected)

{facts.operation, facts.authorization}
```

The final value is `{"publish_article", :not_evaluated}`. Dispatch only after host admission.

## What else you can verify

- [Files, messages, tool calls and queries](documentation/how-to/detached-artifact.md)
- [Delegated](documentation/how-to/delegation.md) and [offline](documentation/how-to/offline-grant.md) grants, and [signed budgets](documentation/how-to/budget-assertion.md)
- [Permission answers](documentation/how-to/permission-answer.md) and [session limits](documentation/how-to/session-bounds.md) for agents
- [Passkey approvals](documentation/how-to/approve-a-grant-with-a-passkey.md) and [evidence archives](documentation/how-to/verify-an-evidence-archive.md)

## Tutorials

- [Getting started](documentation/tutorials/getting-started.md)
- [Livebook walkthroughs](documentation/tutorials/notebooks.md)

## Topics

- [Choose a profile](documentation/topics/profiles/choosing-a-profile.md)
- [Verification facts and host authorization](documentation/topics/concepts/facts-and-authorization.md)

## How-to

- [Integrate with a host](documentation/how-to/framework-integration.md)
- [Verify action approval](documentation/how-to/verify-action-approval.md)
- [Run every packaged corpus](documentation/how-to/recipes.md#run-every-packaged-corpus)
- [Upgrade the package](documentation/how-to/upgrading.md)

## Reference

- [Elixir API](https://hexdocs.pm/bounded_authority_protocol/BoundedAuthorityProtocol.html)
- [API stability and result families](documentation/topics/reference/api-stability.md)
- [Wire specifications and conformance](documentation/topics/implementers/implementers-guide.md)

See [Compatibility](documentation/topics/reference/compatibility.md) for supported release lines and runtime requirements.

## License

Apache-2.0. See [LICENSE](LICENSE), [NOTICE](NOTICE), [TRADEMARKS.md](TRADEMARKS.md),
and [IPR.md](IPR.md) for contributions and use of the name.
