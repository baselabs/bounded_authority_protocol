# Verify a file or message

A holder can sign a request that arrives as bytes: a file, a queue message or a local pipe. This
guide shows how to check that the bytes you received are the bytes the holder signed, and how to
record them. It is for teams that write a service that takes in files or messages.

`BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact` accepts contract-major 2 grants and
Ed25519 holder proofs. Select it in your configuration. After a refusal, do not try the same bytes
with the HTTP or loopback verifier. The [specification](../../spec/bap-detached-artifact.md) defines
the wire format.

## Verify what you received

1. Hash the exact bytes under a size limit. Use `artifact_digest/2` for a complete binary. For a
   stream, use `artifact_digest_init/1`, `artifact_digest_update/2` for each chunk and
   `artifact_digest_final/1`. Stop at the first error.
2. Read the operation's arguments from those bytes, in the format your host expects.
3. Build `ExpectedArtifact` with your trusted issuer key, your audience, the invocation, operation,
   arguments, digest, format, arrival time and limits. Take none of these from the proof.
4. Call `check_envelope/2` with the raw grant and proof.
5. Before you confirm receipt or act, check your live policy and reserve the invocation in durable
   storage.

An artifact can be from 1 byte to 1 GiB, and you can set a lower limit with `artifact_bytes`. Use the
time the bytes arrived, even when you process them later. Give each receiving service its own
audience.

## Example: verify and record a measurement

This example creates temporary keys, signs outside the library, verifies the artifact and builds the
first row of a consumption chain:

```elixir
alias BoundedAuthorityProtocol.V1
alias BoundedAuthorityProtocol.V2
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact

{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, holder_jwk} = V1.Jwk.encode_public(holder_public, %{})
{:ok, encoded_thumbprint} = V1.Jwk.thumbprint(holder_jwk, %{})
{:ok, holder_thumbprint} = Base.url_decode64(encoded_thumbprint, padding: false)
now = 1_800_000_100
limits = %{artifact_bytes: 65_536}

sign = fn input, private_key ->
  :crypto.sign(:eddsa, :none, input.message, [private_key, :ed25519])
end

grant = %V2.Grant{
  key_id: "issuer-1",
  issuer: "https://issuer.example",
  grant_id: "urn:example:grant:artifact-1",
  audiences: ["https://records.example"],
  issued_at: now - 100,
  not_before: now - 100,
  expires_at: now + 3600,
  holder_thumbprint: holder_thumbprint,
  operations: [
    %V2.Operation{name: "record_measurement", selectors: [{:lte, ["celsius"], {:integer, 25}}]},
    %V2.Operation{name: "query", selectors: [:all]}
  ]
}

{:ok, grant_input} = V2.grant_signing_input(grant, limits)

{:ok, grant_compact} =
  V2.assemble_compact(grant_input, sign.(grant_input, issuer_private), limits)

trusted = %V1.TrustedIssuer{key_id: grant.key_id, public_key: issuer_public}

artifact = ~s({"celsius":21})
{:ok, arguments} = V1.Json.decode(artifact, limits)
{:ok, digest} = Artifact.artifact_digest(artifact, limits)
{:ok, digest_state} = Artifact.artifact_digest_init(limits)
{:ok, digest_state} = Artifact.artifact_digest_update(digest_state, artifact)
{:ok, ^digest} = Artifact.artifact_digest_final(digest_state)

proof = %Artifact.Proof{
  holder_public_key: holder_public,
  proof_id: "urn:example:proof:artifact-1",
  issued_at: now,
  nonce: nil,
  invocation_id: "123e4567-e89b-42d3-a456-426614174000",
  operation: "record_measurement",
  grant_compact: grant_compact,
  cast_arguments: arguments,
  artifact_digest: digest,
  artifact_format: "urn:example:measurement-json:v1"
}

{:ok, proof_input} = Artifact.proof_signing_input(proof, limits)

{:ok, proof_compact} =
  Artifact.assemble_compact(proof_input, sign.(proof_input, holder_private), limits)

credentials = %V1.Credentials{grant: grant_compact, proof: proof_compact}

expected = %Artifact.ExpectedArtifact{
  trusted_issuer: trusted,
  issuer: "https://issuer.example",
  audience: "https://records.example",
  invocation_id: "123e4567-e89b-42d3-a456-426614174000",
  operation: "record_measurement",
  cast_arguments: arguments,
  artifact_digest: digest,
  artifact_format: "urn:example:measurement-json:v1",
  evaluation_time: now,
  clock_skew: 0,
  proof_max_age: 300,
  nonce: :not_required,
  bounds: limits
}

{:ok, facts} = Artifact.check_envelope(credentials, expected)

alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.IngestionRecord
alias BoundedAuthorityProtocol.V1.ConsumptionEntry

record = %IngestionRecord{
  record_id: "urn:example:ingestion:measurement-1",
  evaluation_time: now,
  retention: {:bytes_digest, facts.artifact_digest}
}

{:ok, reference} = Artifact.ingestion_reference_digest(facts, record, limits)

entry = %ConsumptionEntry{
  chain_id: "urn:example:chain:measurements",
  sequence: 1,
  previous_hash: <<0::256>>,
  commitment: reference
}

{:ok, encoded_row} = V2.encode_consumption_entry(entry, limits)
{byte_size(reference), is_binary(encoded_row.bytes), facts.authorization}
```

The value is `{32, true, :not_evaluated}`. In your service, the record ID and time come from the
arrival, and the sequence and previous hash come from your stored chain. `encoded_row.bytes` is the
row to store, and `encoded_row.hash` is the next row's previous hash. This example stores nothing.

## Keep the original

Keep the received bytes, or a permanent reference to them, before you convert or delete anything. A
converted file has a different digest. If you act later, check revocation, replay and policy again at
that time.

`ingestion_reference_digest/3` ties the verified facts, your record ID, the arrival time and the
retained copy into one digest for your chain. Say how you kept the copy:

- `{:bytes_digest, facts.artifact_digest}`: you kept the exact bytes.
- `{:immutable_pointer, %RetainedPointer{location: location, generation: generation}}`: you kept
  them in storage where that version cannot change. The location can be up to 8,192 bytes and the
  generation up to 512. The library does not fetch the pointer.

The digest uses the time you pass in. It does not compare that time with the grant or proof window,
and it does not verify the proof again.

## Recognize a repeated submission

A sender can retry with a new proof ID, nonce and signature. `recovery_fingerprint/2` gives the same
32 bytes for each retry of the same work, so you can look up the earlier result:

1. Compute the fingerprint from your own expected values, in `RecoveryMembers`, and look it up.
2. Verify the artifact.
3. Compute it again with `recovery_fingerprint_for_facts/3`, and compare.

| Member | Where it comes from |
|---|---|
| `authority_scope`, `caller_identity` | Your authenticated host context |
| `invocation_id` | The invocation you expect |
| `grant_hash` | SHA-256 of the exact grant |
| `artifact_digest` | The digest from step 1 of verification |
| `artifact_format`, `operation`, `cast_arguments` | Your host's format, operation and typed arguments |

A match identifies earlier work. It does not permit new work. A reissued grant changes the
fingerprint, so also keep the invocation reserved. The audience and holder are not part of it.

## Sign a record of use

A service can ask the holder to sign a record of what a request used, for example the units that a
job consumed. `ConsumptionRecord` is that record: `amount`, `unit`, `endpoint`, `event_time`,
`grant_id`, `invocation_id`, `operation` and `sequence`.

```elixir
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.ConsumptionRecord

usage = %ConsumptionRecord{
  amount: 40,
  unit: "sample",
  endpoint: "https://records.example/measurements",
  event_time: now,
  grant_id: grant.grant_id,
  invocation_id: "123e4567-e89b-42d3-a456-426614174000",
  operation: "record_measurement",
  sequence: 1
}

{:ok, usage_bytes} = ConsumptionRecord.encode(usage, limits)
{:ok, usage_digest} = Artifact.artifact_digest(usage_bytes, limits)

usage_proof = %{
  proof
  | proof_id: "urn:example:proof:usage-1",
    artifact_digest: usage_digest,
    artifact_format: "io.bounded-authority/consumption-record"
}

{:ok, usage_input} = Artifact.proof_signing_input(usage_proof, limits)

{:ok, usage_compact} =
  Artifact.assemble_compact(usage_input, sign.(usage_input, holder_private), limits)

usage_expected = %ConsumptionRecord.Expected{
  record: usage,
  trusted_issuer: trusted,
  issuer: expected.issuer,
  audience: expected.audience,
  cast_arguments: arguments,
  evaluation_time: now,
  clock_skew: 0,
  proof_max_age: 300,
  nonce: :not_required,
  bounds: limits
}

usage_credentials = %V1.Credentials{grant: grant_compact, proof: usage_compact}
{:ok, usage_facts} = ConsumptionRecord.check(usage_credentials, usage_bytes, usage_expected)
{usage_facts.operation, usage_facts.authorization}
```

The value is `{"record_measurement", :not_evaluated}`.

Build `record` from your own journal, not from the bytes you received. The check refuses the bytes
when they differ from your record. The signature proves that the holder agreed to these values. It
does not prove that the time or the amount is true.

An ordinary grant or an [offline grant](offline-grant.md) can sign a record. A
[delegated grant](delegation.md) cannot, and `check/3` returns
`{:error, :delegated_record_unsupported}`.

## Name the destination

When an action has a destination or recipient, make it a typed argument that your host works out for
itself. A grant can then limit it with an `equals` or `one_of` selector, and the proof covers it. The
protocol does not reserve names for these arguments.

## Sign an artifact

Build `Proof` with the digest and arguments, call `proof_signing_input/2`, sign the returned `message`
with your own signer and call `assemble_compact/3`. The library never takes a private key. Assembly
checks the form of the signature, not whether it is valid.

## Protect digests

Digests are not salted. Two equal files have equal digests, and a file with few possible contents can
be guessed from its digest. Protect digests, pointers and facts as you protect the file.

## Other languages

| | Python | Go | Rust |
|---|---|---|---|
| Verify | `detached_artifact` module | `CheckDetachedArtifactEnvelope` | `detached_artifact` module |
| Repeated submission | `recovery_fingerprint` | `RecoveryFingerprint` | `recovery_fingerprint` |
| Record | `ingestion_reference_digest` | `IngestionReferenceDigest` | `ingestion_reference_digest` |
| Record of use | `consumption_record` module | `CheckConsumptionRecord` | `consumption_record` module |
| Proof time in a decoded proof | `proof_issued_at` | `IssuedAt` | `issued_at` |
| Stream after a refused chunk | Earlier state still works | Refuses every later call | Refuses every later call |

The TypeScript verifier does not include this profile. To pick an input version after you verify the
holder, see [Verify a holder before casting arguments](verify-a-holder.md).
