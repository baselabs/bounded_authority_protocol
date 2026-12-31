# Real directory drop and stdio pipe check run by quality. No keys are persisted or printed.
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact, as: Artifact
alias BoundedAuthorityProtocol.ApplicationProfile.DetachedArtifact.{ExpectedArtifact, Proof}
alias BoundedAuthorityProtocol.V1.{Credentials, Jwk, TrustedIssuer}
alias BoundedAuthorityProtocol.V2
alias BoundedAuthorityProtocol.V2.{Grant, Operation}

{issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{holder_public, holder_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, holder_thumbprint} = Jwk.public_key_thumbprint_raw(holder_public, %{})
limits = %{artifact_bytes: 128}
arrival_time = 1000
artifact = "record_id=record-1\n"

project = fn bytes ->
  case Regex.run(~r/\Arecord_id=(record-[0-9]+)\n\z/, bytes) do
    [_, id] -> {:object, [{"record_id", {:string, id}}]}
    _ -> raise "invalid real artifact projection"
  end
end

arguments = project.(artifact)

grant = %Grant{
  key_id: "directory-issuer",
  issuer: "urn:example:artifact-issuer",
  grant_id: "urn:example:artifact-grant",
  audiences: ["urn:example:ingestion"],
  issued_at: 900,
  not_before: 900,
  expires_at: 1100,
  holder_thumbprint: holder_thumbprint,
  operations: [%Operation{name: "ingest_record", selectors: [:all]}]
}

{:ok, grant_input} = V2.grant_signing_input(grant, limits)
grant_signature = :crypto.sign(:eddsa, :none, grant_input.message, [issuer_private, :ed25519])
{:ok, grant_compact} = V2.assemble_compact(grant_input, grant_signature, limits)
{:ok, digest} = Artifact.artifact_digest(artifact, limits)

proof = %Proof{
  holder_public_key: holder_public,
  proof_id: "urn:example:artifact-proof",
  issued_at: arrival_time,
  nonce: nil,
  invocation_id: "123e4567-e89b-42d3-a456-426614174000",
  operation: "ingest_record",
  grant_compact: grant_compact,
  cast_arguments: arguments,
  artifact_digest: digest,
  artifact_format: "example-record-line"
}

{:ok, input} = Artifact.proof_signing_input(proof, limits)
signature = :crypto.sign(:eddsa, :none, input.message, [holder_private, :ed25519])
{:ok, proof_compact} = Artifact.assemble_compact(input, signature, limits)
credentials = %Credentials{grant: grant_compact, proof: proof_compact}

verify_received = fn bytes ->
  {:ok, received_digest} = Artifact.artifact_digest(bytes, limits)

  expected = %ExpectedArtifact{
    trusted_issuer: %TrustedIssuer{key_id: grant.key_id, public_key: issuer_public},
    issuer: grant.issuer,
    audience: hd(grant.audiences),
    invocation_id: proof.invocation_id,
    operation: proof.operation,
    cast_arguments: project.(bytes),
    artifact_digest: received_digest,
    artifact_format: "example-record-line",
    evaluation_time: arrival_time,
    clock_skew: 0,
    proof_max_age: 300,
    nonce: :not_required,
    bounds: limits
  }

  Artifact.check_envelope(credentials, expected)
end

directory =
  Path.join(
    System.tmp_dir!(),
    "bap-artifact-drop-" <> Integer.to_string(System.unique_integer([:positive]))
  )

File.mkdir!(directory)

try do
  path = Path.join(directory, "arrival")
  File.write!(path, artifact, [:exclusive])
  {:ok, %{size: size}} = File.stat(path)
  true = size <= limits.artifact_bytes
  received = File.read!(path)
  {:ok, %{authorization: :not_evaluated, artifact_digest: ^digest}} = verify_received.(received)
  # System.cmd collects the real OS pipe from cat's standard output.
  {piped, 0} = System.cmd("cat", [path])
  true = piped == received
  {:ok, %{authorization: :not_evaluated, artifact_digest: ^digest}} = verify_received.(piped)
  File.write!(path, "record_id=record-2\n")
  {:error, :invalid} = verify_received.(File.read!(path))

  IO.puts(
    "detached artifact transport drill: directory drop=valid stdio pipe=valid changed byte=invalid; ephemeral keys remained in memory"
  )
after
  File.rm_rf!(directory)
end
