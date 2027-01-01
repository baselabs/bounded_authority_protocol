<!-- SPDX-License-Identifier: Apache-2.0 -->

# Approve a grant with a passkey

Use this guide to bind a registered passkey to an approval or refusal of one exact proposed
grant. The service prepares the document and ceremony, verifies the browser's answer with a
credential selected from its trusted store, and gives the resulting signing input to its issuer.

## Prepare the document and challenge

Start with a standard grant producer and cast arguments. Use an `equals` selector (or an ancestor
object's `equals` selector) to cover every argument leaf. Use `all` by itself for empty arguments.
This example proposes one operation with no effect statement. A host can require a signed
[effect statement](../../spec/bap-effect-statement.md) before showing the document.

```elixir
alias BoundedAuthorityProtocol.ApprovalDocument, as: Approval
alias BoundedAuthorityProtocol.V1

defmodule PasskeyGrant do
  def prepare(grant, context, arguments, expires_at, ceremony) do
    operation = "records.read"

    with {:ok, payload} <- Approval.grant_payload(grant, %{}),
         {:ok, invocation} <- Approval.invocation_digest(payload, operation, arguments, %{}),
         {:ok, document} <-
           Approval.encode(
             %Approval.Document{
               context: context,
               requester: ceremony.requester,
               initiator: ceremony.initiator,
               basis: {:authority_profile, "records.read"},
               profile_revision: ceremony.profile_revision,
               grant: payload,
               effects: [{operation, :absent}],
               form: {:one_operation, invocation},
               expires_at: expires_at
             },
             %{}
           ),
         {:ok, digest} <- Approval.digest(document, %{}),
         {:ok, challenge} <-
           Approval.challenge(
             %Approval.Challenge{
               document_digest: digest,
               case_id: ceremony.case_id,
               revision: ceremony.revision,
               slot: ceremony.slot,
               role: ceremony.role,
               action: ceremony.action,
               nonce: ceremony.nonce
             },
             %{}
           ) do
      {:ok, %{document: document, digest: digest, challenge: challenge}}
    end
  end

  def verify(document, browser_assertion, expected) do
    with {:ok, answer} <-
           Approval.encode_answer(
             %Approval.Answer{
               nonce: expected.nonce,
               credential_id: browser_assertion.credential_id,
               authenticator_data: browser_assertion.authenticator_data,
               client_data_json: browser_assertion.client_data_json,
               signature: browser_assertion.signature
             },
             expected.bounds
           ) do
      Approval.verify_answer(document, answer, expected)
    end
  end

  def signing_input(document, issuer_key_id, bounds) do
    Approval.grant_signing_input(document, issuer_key_id, bounds)
  end
end

PasskeyGrant
```

The value is `PasskeyGrant`, the module that the next steps call.

Set the context, requester, initiator, case, revision, slot and role from service state. Keep those
values and the bytes returned by `prepare/5`. Draw a fresh 32-byte nonce with
`:crypto.strong_rand_bytes(32)` for each ceremony, after the approver chooses `:approve` or
`:refuse`. The service associates the nonce with that choice and slot until it can consume the
nonce or close the ceremony.

The next block stands in for your service state: the registered agent's holder public key, the
issuer's signer and the approver's assigned ceremony values.

```elixir
{holder_public_key, _holder_private_key} = :crypto.generate_key(:eddsa, :ed25519)
{_issuer_public, issuer_private} = :crypto.generate_key(:eddsa, :ed25519)

issuer_sign = fn message ->
  {:ok, :crypto.sign(:eddsa, :none, message, [issuer_private, :ed25519])}
end

issuer_key_id = "records-issuer-1"
new_grant_id = "grant-record-42"
ceremony_time = 1_800_000_000

ceremony = %{
  requester: "agent-7",
  initiator: "operator-1",
  profile_revision: "1",
  case_id: "case-1",
  revision: 1,
  slot: "owner-1",
  role: "owner",
  action: :approve,
  nonce: :crypto.strong_rand_bytes(32)
}

{byte_size(holder_public_key), byte_size(ceremony.nonce)}
```

The value is `{32, 32}`. Prepare one read of record `record-42`:

```elixir
{:ok, thumbprint} = V1.Jwk.public_key_thumbprint_raw(holder_public_key, %{})
record = {:string, "record-42"}
expires_at = ceremony_time + 120

grant = %V1.Grant{
  key_id: issuer_key_id,
  issuer: "records-issuer",
  grant_id: new_grant_id,
  audiences: ["records-service"],
  issued_at: ceremony_time,
  not_before: ceremony_time,
  expires_at: expires_at,
  holder_thumbprint: thumbprint,
  operations: [
    %V1.Operation{name: "records.read", selectors: [{:equals, ["record_id"], record}]}
  ]
}

context = %Approval.Context{
  domain: "records",
  environment: "production",
  realm: "main",
  application: "records-service"
}

{:ok, prepared} =
  PasskeyGrant.prepare(grant, context, {:object, [{"record_id", record}]}, expires_at, ceremony)

byte_size(prepared.challenge)
```

The value is `32`: one raw challenge for this document, slot and choice.

## Get and verify the answer

Use the raw 32-byte challenge as `publicKey.challenge` in the browser. Send the returned buffers
to the service without changing their contents. For a JSON transport, encode each buffer once
with unpadded base64url and decode it before calling `PasskeyGrant.verify/3`.

```javascript
async function getApprovalAnswer(challenge, rpId, credentialId) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId,
      allowCredentials: [{ type: "public-key", id: credentialId }],
      userVerification: "required"
    }
  });

  return {
    credential_id: new Uint8Array(assertion.rawId),
    authenticator_data: new Uint8Array(assertion.response.authenticatorData),
    client_data_json: new Uint8Array(assertion.response.clientDataJSON),
    signature: new Uint8Array(assertion.response.signature)
  };
}
```

To run this guide without a browser, build the same four values with a software passkey. A real
authenticator keeps the private key, and your service never sees it.

```elixir
rp_id = "example.test"
origin = "https://example.test"
assigned_approver = "owner-1"
verification_time = ceremony_time + 30
{passkey_public, passkey_private} = :crypto.generate_key(:ecdh, :secp256r1)

# User present and user verified, with a signature counter of 1.
authenticator_data = :crypto.hash(:sha256, rp_id) <> <<0x05, 1::unsigned-big-32>>

client_data_json =
  IO.iodata_to_binary(
    :json.encode(%{
      "type" => "webauthn.get",
      "challenge" => Base.url_encode64(prepared.challenge, padding: false),
      "origin" => origin,
      "crossOrigin" => false
    })
  )

signed = authenticator_data <> :crypto.hash(:sha256, client_data_json)

browser_assertion = %{
  credential_id: "owner-1-passkey",
  authenticator_data: authenticator_data,
  client_data_json: client_data_json,
  signature: :crypto.sign(:ecdsa, :sha256, signed, [passkey_private, :secp256r1])
}

# Your service stores this when the approver registers the passkey.
registered_credential = %Approval.Credential{
  credential_id: "owner-1-passkey",
  person: assigned_approver,
  public_key: {:es256, passkey_public},
  valid_from: ceremony_time - 3_600,
  valid_before: :unbounded
}

byte_size(browser_assertion.authenticator_data)
```

The value is `37`, the length of authenticator data without extensions.

Build `%Approval.ExpectedAnswer{}` with the saved ceremony values, RP ID, origin and the current
verification time. Set `credential` to the caller-trusted `%Approval.Credential{}`, with the
registration's public key and validity window. The ID and signature from the browser never
supply the trusted public key.

```elixir
expected = %Approval.ExpectedAnswer{
  context: context,
  case_id: ceremony.case_id,
  revision: ceremony.revision,
  slot: ceremony.slot,
  role: ceremony.role,
  action: ceremony.action,
  person: assigned_approver,
  nonce: ceremony.nonce,
  rp_id: rp_id,
  origin: origin,
  time: verification_time,
  separation: :required,
  credential: registered_credential,
  bounds: %{}
}

{:ok, facts} = PasskeyGrant.verify(prepared.document, browser_assertion, expected)
{facts.action, facts.person, facts.trust}
```

The value is `{:approve, "owner-1", :not_evaluated}`. The facts prove one answer and grant nothing.

The service consumes the nonce and records the verified choice under its own slot, eligibility,
revocation and quorum rules. A verified refusal records the approver's refusal. When the
service's policy permits issuance, send the signing input's `message` to the issuer's signer
and assemble the compact grant using the selected major.

```elixir
{:ok, input} = PasskeyGrant.signing_input(prepared.document, issuer_key_id, %{})
{:ok, signature} = issuer_sign.(input.message)
{:ok, compact_grant} = V1.assemble_compact(input, signature, %{})
length(String.split(compact_grant, "."))
```

The value is `3`: the header, payload and signature of one compact grant. In
production, the issuer's signer holds the private key.

Verify that the first invocation's request digest equals the document's invocation digest.
Enforce one use in the host runtime. The
[approval document specification](../../spec/bap-approval-document.md) defines the exact
payload, ceremony and verification rules.

If your service also enforces conditions that the grant cannot express, see
[Approve a grant with host terms](approve-a-grant-with-host-terms.md).
