# Bind an agent session to its limits

An Agent Client Protocol (ACP) session starts an agent with a working directory, folders, commands
and network access. Session bounds tie those settings to limits that an issuer signed, and let the
agent host sign what it put in place to enforce them. This guide is for teams that write the
client that starts sessions or the host that runs them.

`BoundedAuthorityProtocol.SessionBounds` checks three signed items:

| Item | Signed by | Function | Success |
|---|---|---|---|
| Bounds statement | Issuer | `check_bounds_statement/2` | `BoundsStatementFacts` |
| Session proof | Holder that starts the session | `check_session_proof/2` | Major-2 `EnvelopeFacts` |
| Enforcement acknowledgment | Agent host | `check_enforcement_acknowledgment/2` | `EnforcementAcknowledgmentFacts` |

The library installs no sandbox and starts no session. Its facts state what was signed, and leave
authorization or trust unevaluated. The [specification](../../spec/bap-session-bounds.md) defines
the wire format.

## Describe the limits and the session

```elixir
alias BoundedAuthorityProtocol.SessionBounds, as: SB
alias SB.{SandboxBounds, SessionContext}

policy = %SandboxBounds{
  file_system_roots: [
    %{"path" => "/work", "mode" => "write"},
    %{"path" => "/tools", "mode" => "read"}
  ],
  command_patterns: [
    %{"executable" => "/tools/server", "arguments" => ["serve", %{"rest" => true}]}
  ],
  network_destinations: ["https://api.example.test/mcp"],
  publication: nil
}

session = %SessionContext{
  working_directory: "/work/project",
  roots: [%{"path" => "/work", "mode" => "read"}],
  tool_servers: [
    %{"name" => "local", "command" => "/tools/server", "args" => ["serve"], "env" => []},
    %{"type" => "http", "name" => "remote", "url" => "https://api.example.test/mcp", "headers" => []}
  ],
  bounds: %{}
}

true = SB.within_bounds?(policy, session)
{:ok, canonical_policy} = SB.canonical_bounds(policy, %{})
{:ok, policy_digest} = SB.bounds_digest(policy, %{})
32 = byte_size(policy_digest)
true = is_binary(canonical_policy)
```

The value is `true`: the policy digest is 32 bytes and the session fits inside the limits.
`within_bounds?/2` returns only `true` or `false`.

## Rules for each limit

**Folders.** Paths are absolute POSIX paths, compared as text. `/work` contains `/work/a` but not
`/workspace`. A write folder also allows reading. Folders add together, so a read folder inside a
write folder stays writable. The working directory must be inside a folder of the policy and a
folder of the session. Paths with `.` or `..` segments, empty segments, a trailing slash, a
backslash or a control character are refused.

**Commands.** A command is an absolute program path and exact arguments. The only wildcard is
`%{"rest" => true}` at the end, which allows any remaining arguments. A local tool server must match a
command, and its program must be in a readable folder.

**Network.** A destination is a complete HTTPS URL in normalized form, matched exactly with its port
and path. Queries, fragments, user information and wildcards are refused.

**Publication.** Without it, the session cannot publish. `%{"broker" => endpoint}` allows publishing
through that broker only.

**Tool servers.** A remote server has `type`, `name`, `url` and an empty `headers` list. A local one
has `name`, `command`, `args` and an empty `env` list. Your host adds credentials separately. Refuse
any other setting. Do not drop it.

The library compares text. It does not resolve symbolic links, read mounts or follow redirects. Your
host enforces those at run time.

## Issue a bounds statement

1. The issuer builds `BoundsStatement` with its key ID, issuer, audience, agent build, nonce, times,
   decision ID and the policy.
2. It calls `bounds_statement_signing_input/2`, signs the `message` with its own signer and calls
   `assemble_bounds_statement/3`.
3. The receiver builds `ExpectedBoundsStatement` with the issuer key it trusts, the values it
   expects, the time and the nonces it has already seen.

A statement is fresh only if its nonce is not in that list. Two checks at the same time can both
pass, so reserve the nonce in one atomic step before you act.

## Bind the session proof

Two digests connect the items. `bounds_digest` identifies the policy. `statement_digest` is the
SHA-256 of the exact signed statement. A renewed statement with the same policy has a new
`statement_digest`.

The holder signs an ordinary major-2 proof for method `POST` and operation `ba.acp.session.create`.
Its arguments are:

```text
{
  working_directory,
  roots,
  tool_servers,
  bounds_digest,
  statement_digest
}
```

`SessionIntent` holds these members, and `session_proof_signing_input/2` builds the proof. The
statement's nonce is the proof's required nonce.

Always check it with `check_session_proof/2` and an `ExpectedSession`. `V2.check_envelope/2` can
accept the same proof, but it does not check the statement, the digests or the limits.

A valid statement can still be too broad. The library checks the limits the issuer signed, not
whether the issuer chose them correctly.

## Sign what the host enforces

`EnforcementAcknowledgment` lists one mechanism for every part of the policy:

| Member | Mechanism |
|---|---|
| `/file_system_roots` and each folder | `filesystem-mediation` |
| `/command_patterns` and each command | `process-mediation` |
| `/network_destinations` and each destination | `network-mediation` |
| `/publication` and `/publication/broker`, when present | `publication-broker` |
| An empty folder, command or network list, or no publication | `deny-all` |

An empty list can also name its own mechanism. Sort the entries by member as text, so index `10`
comes before index `2`. A missing, extra, repeated or mismatched entry is refused. A policy can have
up to 64 folders, 64 commands and 64 destinations, and the whole acknowledgment must fit your
`array_items` limit.

To check it, build `ExpectedAcknowledgment` with the host's trusted key, the invocation, the session
ID that ACP returned, the statement and the session. The result means that the host signed a claim.
It does not measure the sandbox.

## Order of messages in ACP

Every item travels in ACP's `_meta`, under the key `io.bounded-authority/agent-client-binding`.

1. The client sends `session/new` with its settings and
   `session: {bounds_statement, grant, proof}`.
2. The host works out the session from the actual request, verifies the statement and proof, and
   reserves the invocation and nonce in one atomic step.
3. The host applies the limits. Only when that succeeds does it sign the acknowledgment and return
   it as `enforcement_acknowledgment` with the new session ID.
4. The client verifies the acknowledgment against that session ID before it sends work.

If any step fails, send no work. This covers a new session only. A resumed session, or one whose
folders, tools or build changed, needs a new check. To bind the answers to permission requests in
that session, see [Bind an ACP permission answer](permission-answer.md).

## Errors and other languages

Every failure is `{:error, :invalid}`, without the values that failed. Do not log raw statements or
proofs. Python provides the `session_bounds` module, Go provides the functions in its
`session_bounds.go`, and Rust provides the `session_bounds` module.
