<!-- SPDX-License-Identifier: Apache-2.0 -->

# Produce and verify an evidence archive

Use an evidence archive to hand a recipient a set of evidence files that they can check offline.
The producer signs one inventory for each capture. The recipient checks that the files they hold are
exactly the files the inventory names, then reads the records inside them. The
[evidence archive specification](../../spec/bap-evidence-archive.md) defines every member and rule.

## Produce a capture

Encode each record page, measure every part, and list the parts in ascending `ref` order. One subject
and schedule form one lineage, and its generations share one sequence.

```elixir
alias BoundedAuthorityProtocol.ContentAssertion.V1, as: Assertion
alias BoundedAuthorityProtocol.EvidenceArchive, as: Archive

defmodule EvidenceProducer do
  def capture(records, capture, lineage) do
    with {:ok, page} <- Archive.encode_records(:decision, records, %{}),
         {:ok, {digest, length}} <- Archive.measure_part([page], %{}),
         {:ok, inventory} <-
           Archive.encode_inventory(
             %Archive.Inventory{
               subject: capture.subject,
               schedule: capture.schedule,
               run: capture.run,
               captured_at_us: capture.captured_at_us,
               more: false,
               amends: nil,
               parts: [
                 %Archive.Part{
                   ref: "decisions-1",
                   kind: :decision,
                   digest: digest,
                   length: length,
                   records: length(records)
                 }
               ]
             },
             %{}
           ),
         {:ok, subject} <- Archive.lineage_subject(capture.subject, capture.schedule, %{}),
         {:ok, content_digest} <- Assertion.content_digest(inventory, %{}),
         {:ok, input} <-
           Assertion.assertion_signing_input(
             %Assertion.ContentAssertion{
               attestor_key_id: lineage.key_id,
               jti: lineage.assertion_id,
               iss: lineage.issuer,
               aud: lineage.audience,
               sub: subject,
               profile: "io.bounded-authority/evidence-archive",
               profile_digest: Archive.profile_digest(),
               content_digest: content_digest,
               gen: lineage.generation,
               prev: lineage.previous,
               iat: lineage.now,
               nbf: lineage.now,
               exp: lineage.now + 300
             },
             %{}
           ) do
      {:ok, %{inventory: inventory, page: page, signing_input: input}}
    end
  end
end

EvidenceProducer
```

The value is `EvidenceProducer`, the module that your capture job calls.

The first generation has `gen: 1` and a `prev` of 32 zero bytes. Every later one, amendments
included, adds one and sets `prev` to `Assertion.assertion_digest/2` of the assertion before it.

Send the signing input's `message` to your signer and build the assertion with
`Assertion.assemble_compact/3`. Use a short assertion window, because closing the signer key's
window later refuses every assertion that outlives it. When a run does not fit in one inventory, set
`more: true` and continue the same `run` in the next generation. An inventory with no parts still
records that the run happened.

## Verify what you received

Get the signer's public key and window from a source outside the archive.

```elixir
defmodule EvidenceRecipient do
  def accept(delivery, signer, checkpoint) do
    expected = %Archive.ExpectedGeneration{
      signer: signer,
      issuer: "https://issuer.example",
      audience: "https://recipient.example",
      subject: "subject-1",
      schedule: "schedule-1",
      time: :asserted,
      bounds: %{}
    }

    with {:ok, facts} <-
           Archive.verify_generation(delivery.inventory, delivery.assertion, expected),
         {:ok, facts} <- continue(checkpoint, facts),
         {:ok, held} <- measure(delivery.parts),
         :ok <- Archive.verify_parts(facts, held) do
      {:ok, facts}
    end
  end

  defp continue(nil, facts), do: {:ok, facts}
  defp continue(checkpoint, facts), do: Archive.verify_next(checkpoint, facts, %{})

  defp measure(parts) do
    Enum.reduce_while(parts, {:ok, []}, fn {ref, chunks}, {:ok, held} ->
      case Archive.measure_part(chunks, %{}) do
        {:ok, measured} -> {:cont, {:ok, [{ref, measured} | held]}}
        error -> {:halt, error}
      end
    end)
  end
end

EvidenceRecipient
```

The value is `EvidenceRecipient`. To run both sides with generated keys, open the
[evidence archives notebook](../tutorials/notebooks/evidence-archives.livemd).

Retain the returned facts as your checkpoint for the next generation. The checkpoint is what exposes a
withheld, replayed or forked generation. `history_from` is the first generation you checked, so only
`1` means that you checked the whole lineage.

`:asserted` checks the assertion at the time its signer declared, which is what an archive read years
later needs. It cannot expose a retired key used to backdate an inventory. Use `{:at, seconds}` when
you have a trusted time.

## Read records and segments

Call `read_records/4` with the verified facts, a part's `ref` and its bytes. An `:unknown` effect
stays unknown: the archive reports what the producer recorded.

Call `verify_segment/6` for each consumption-chain segment, with its `:segment_context` record and the
chain keys you trust. Check `start_key` in the result:

- `:pinned`: you already trust the segment's first key.
- `:succeeded`: the `:key_transition` records you passed lead from your key to it.
- `:vouched`: only the inventory signer names it. Refuse this value when you need chain provenance
  that does not depend on that signer.

Anchor times and key windows use the unit their producer signed. Name it in each
`BoundedAuthorityProtocol.EvidenceArchive.ChainPin`; a pin in another unit refuses.
The pin's window also limits what that key may sign, even when the archive declares a wider one.

## Add a late witness receipt

A witness can sign a part's digest after the capture is closed. The producer then issues a new
generation whose `amends` is the capture's assertion digest and whose parts are only `:witness` pages.
Pass both generations' facts and the pages to `verify_amendment/4`, then check each returned receipt
with `verify_witness/4` and the witness key you trust.

Success at any step authorizes nothing. It also cannot show that the producer declared everything it
held.
