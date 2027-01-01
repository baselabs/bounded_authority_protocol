<!-- SPDX-License-Identifier: Apache-2.0 -->

# Approve a grant with host terms

Use this guide when your service enforces conditions that a grant cannot express, and a person's
passkey approval must cover them. You store the conditions as terms, put their digest in the
document the person approves, and refuse the answer and the grant when your stored terms differ.

Read [Approve a grant with a passkey](approve-a-grant-with-a-passkey.md) first. It explains the
ceremony, the browser call and the trusted credential. This guide uses
`BoundedAuthorityProtocol.ApprovalDocument.V2`, which accepts only revision 2 documents.

## Store the terms and compute their digest

Define a format for your terms and put its name inside the bytes, so that the same bytes cannot mean
something else under another format. Keep the exact bytes. This example limits an export to one
destination and 500 rows.

```elixir
alias BoundedAuthorityProtocol.ApprovalDocument, as: Approval
alias BoundedAuthorityProtocol.V1

defmodule ExportTerms do
  def encode(destination, max_rows) do
    V1.Jcs.encode(
      {:object,
       [
         {"format", {:string, "records.example/export-terms/1"}},
         {"destination", {:string, destination}},
         {"max_rows", {:integer, max_rows}}
       ]},
      %{}
    )
  end

  def digest(stored_terms), do: :crypto.hash(:sha256, stored_terms)
end

{:ok, stored_terms} = ExportTerms.encode("archive-1", 500)
byte_size(ExportTerms.digest(stored_terms))
```

The value is `32`. Terms can only add limits to the grant. They cannot give the agent anything that
the grant does not.

## Encode the document

The next block stands in for your service state: the agent's public key, the issuer's signer and the
ceremony values. It then proposes one standing grant and puts the terms digest in the document.

```elixir
{holder_public_key, _holder_private_key} = :crypto.generate_key(:eddsa, :ed25519)
{_issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)
{:ok, thumbprint} = V1.Jwk.public_key_thumbprint_raw(holder_public_key, %{})
issuer_key_id = "records-issuer-1"
now = 1_800_000_000

grant = %V1.Grant{
  key_id: issuer_key_id,
  issuer: "records-issuer",
  grant_id: "grant-export-7",
  audiences: ["records-service"],
  issued_at: now,
  not_before: now,
  expires_at: now + 3_600,
  holder_thumbprint: thumbprint,
  operations: [%V1.Operation{name: "records.export", selectors: [:all]}]
}

context = %Approval.Context{
  domain: "records",
  environment: "production",
  realm: "main",
  application: "records-service"
}

{:ok, payload} = Approval.grant_payload(grant, %{})

{:ok, document} =
  Approval.V2.encode(
    %Approval.V2.Document{
      context: context,
      requester: "agent-7",
      initiator: "operator-1",
      basis: {:authority_profile, "records.export"},
      profile_revision: "1",
      grant: payload,
      effects: [{"records.export", :absent}],
      form: {:standing, nil},
      expires_at: now + 120,
      terms_digest: ExportTerms.digest(stored_terms)
    },
    %{}
  )

{:ok, decoded} = Approval.V2.decode(document, %{})
decoded.terms_digest == ExportTerms.digest(stored_terms)
```

The value is `true`. Save the document bytes with the case, and record in the case that it uses
revision 2. Your service chooses the revision from that record, never from received bytes.

## Get the answer

Show the person the grant and the terms. Before you issue the challenge, compute the digest from
your stored terms again and compare it with the document. The challenge and answer functions are the
same in both revisions.

```elixir
nonce = :crypto.strong_rand_bytes(32)
{:ok, document_digest} = Approval.V2.digest(document, %{})

{:ok, challenge} =
  Approval.challenge(
    %Approval.Challenge{
      document_digest: document_digest,
      case_id: "case-7",
      revision: 1,
      slot: "owner-1",
      role: "owner",
      action: :approve,
      nonce: nonce
    },
    %{}
  )

byte_size(challenge)
```

The value is `32`. Use the challenge in the browser. To run this guide without one, sign with a
software passkey:

```elixir
rp_id = "example.test"
origin = "https://example.test"
{passkey_public, passkey_private} = :crypto.generate_key(:ecdh, :secp256r1)

# User present and user verified, with a signature counter of 1.
authenticator_data = :crypto.hash(:sha256, rp_id) <> <<0x05, 1::unsigned-big-32>>

client_data_json =
  IO.iodata_to_binary(
    :json.encode(%{
      "type" => "webauthn.get",
      "challenge" => Base.url_encode64(challenge, padding: false),
      "origin" => origin,
      "crossOrigin" => false
    })
  )

signed = authenticator_data <> :crypto.hash(:sha256, client_data_json)

{:ok, answer} =
  Approval.encode_answer(
    %Approval.Answer{
      nonce: nonce,
      credential_id: "owner-1-passkey",
      authenticator_data: authenticator_data,
      client_data_json: client_data_json,
      signature: :crypto.sign(:ecdsa, :sha256, signed, [passkey_private, :secp256r1])
    },
    %{}
  )

is_binary(answer)
```

The value is `true`.

## Verify the answer against your stored terms

Set `terms_digest` from the terms your service stores. Do not copy it from the document: a copied
digest always matches and proves nothing about your terms.

```elixir
expected = %Approval.V2.ExpectedAnswer{
  context: context,
  case_id: "case-7",
  revision: 1,
  slot: "owner-1",
  role: "owner",
  action: :approve,
  person: "owner-1",
  nonce: nonce,
  rp_id: rp_id,
  origin: origin,
  time: now + 30,
  separation: :required,
  credential: %Approval.Credential{
    credential_id: "owner-1-passkey",
    person: "owner-1",
    public_key: {:es256, passkey_public},
    valid_from: now - 3_600,
    valid_before: :unbounded
  },
  bounds: %{},
  terms_digest: ExportTerms.digest(stored_terms)
}

{:ok, facts} = Approval.V2.verify_answer(document, answer, expected)
{facts.version, facts.action, facts.trust}
```

The value is `{2, :approve, :not_evaluated}`. The facts prove one answer and grant nothing. Your
service still applies its slot, eligibility, revocation and quorum rules.

## Issue the grant

Issue only from the document whose digest equals `facts.document_digest`. Another document can
carry the same terms digest and a different grant. The signing input needs the digest of your stored
terms again.

```elixir
{:ok, approved_digest} = Approval.V2.digest(document, %{})
true = approved_digest == facts.document_digest

{:ok, input} =
  Approval.V2.grant_signing_input(
    document,
    ExportTerms.digest(stored_terms),
    issuer_key_id,
    %{}
  )

signature = :crypto.sign(:eddsa, :none, input.message, [issuer_private, :ed25519])
{:ok, compact_grant} = V1.assemble_compact(input, signature, %{})
length(String.split(compact_grant, "."))
```

The value is `3`: the header, payload and signature of one compact grant.

## See changed terms refused

Suppose someone raises the stored limit after the approval. The approved document and the answer are
unchanged, and both calls refuse the new digest.

```elixir
{:ok, changed_terms} = ExportTerms.encode("archive-1", 50_000)
changed_digest = ExportTerms.digest(changed_terms)

[
  Approval.V2.verify_answer(document, answer, %{expected | terms_digest: changed_digest}),
  Approval.V2.grant_signing_input(document, changed_digest, issuer_key_id, %{})
]
```

Each entry is `{:error, :invalid}`. To change the terms, prepare a new document and ask for a new
approval.

## Enforce and keep the terms

- Enforce the terms at every use of the grant. The grant has no reference to them, so a service that
  sees only the grant cannot know that they exist.
- Keep the exact terms bytes and the exact approved document as long as you keep the evidence of the
  approval.

The [approval document specification](../../spec/bap-approval-document.md#revision-2-host-terms)
lists every host duty.
