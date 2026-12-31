# Record and count offline use

Use an offline chain when a service records accepted requests in a hash-linked chain and must show
later which of them it accepted while offline. An offline row has a signed-over marker, so nobody
can add or remove it without breaking the chain. This guide is for teams that write those rows or
audit them.

The functions are in `BoundedAuthorityProtocol.V1`. Read
[Evidence](../topics/concepts/evidence.md) first if you have not used chains, anchors or archives.
The [offline chain specification](../../spec/bap-offline-chain.md) defines the row format.

## Write and check rows

Encode an offline row with `encode_offline_consumption_entry/2` and any other row with
`encode_consumption_entry/2`. Both kinds can be in one chain.

```elixir
alias BoundedAuthorityProtocol.V1
alias BoundedAuthorityProtocol.V1.{ChainInput, ConsumptionEntry, ExpectedChain}

chain_id = "urn:example:chain:site-7"

{rows, head} =
  [{"order 1", :online}, {"order 2", :offline}, {"order 3", :offline}]
  |> Enum.with_index(1)
  |> Enum.map_reduce(<<0::256>>, fn {{record, mode}, sequence}, previous ->
    entry = %ConsumptionEntry{
      chain_id: chain_id,
      sequence: sequence,
      previous_hash: previous,
      commitment: :crypto.hash(:sha256, record)
    }

    {:ok, encoded} =
      if mode == :offline,
        do: V1.encode_offline_consumption_entry(entry, %{}),
        else: V1.encode_consumption_entry(entry, %{})

    {encoded.bytes, encoded.hash}
  end)

expected = %ExpectedChain{
  chain_id: chain_id,
  first_sequence: 1,
  last_sequence: 3,
  row_count: 3,
  previous_hash: <<0::256>>,
  last_hash: head,
  bounds: %{}
}

{:ok, facts, offline_count} = V1.check_offline_chain(%ChainInput{rows: rows}, expected)
{facts.row_count, offline_count, V1.check_chain(%ChainInput{rows: rows}, expected)}
```

The value is `{3, 2, {:error, :invalid}}`. The chain has three rows, and two are offline. The
ordinary `check_chain/2` refuses a chain that has any offline row.

## Archive the chain

`encode_offline_anchored_export/2` takes the same input as `encode_anchored_export/2` and also
accepts offline rows. Choose the function that reads the archive from what you hold:

| You hold | Call | What proves the boundaries |
|---|---|---|
| Your own expected range, anchors and digest | `verify_offline_anchored_export/3` | Your records |
| Only the archive and trusted anchor keys | `count_offline_entries/3` | The anchor signatures, and nothing else |

Both return `{:ok, facts, offline_count}`. An archive with no offline rows gives a count of zero.
Use your own expected values when you have them: `count_offline_entries/3` cannot detect that
someone gave you an older or shorter archive.

## What the count does not prove

The count covers the rows in the chain you checked. It does not prove that the service recorded
every use, that rows were kept, or that any use was allowed. Only contract-major 1 chains have
offline rows.
