# Offline chain requirement map

This map connects each requirement in [the specification](../../../spec/bap-offline-chain.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Owner | Evidence |
|---|---|---|
| REQ-OFFLINE-CHAIN-marker | V1.ConsumptionChain row mode | offline_chain_test.exs and offline-chain corpus |
| REQ-OFFLINE-CHAIN-boundaries | V1.AnchoredExportCodec row mode | signed rollover, tamper and wrong-key cases |
| REQ-OFFLINE-CHAIN-isolation | existing strict arities | ordinary-route refusal and identical unmarked facts |
| REQ-OFFLINE-CHAIN-count | count_offline_entries | independent corpus and explicit expected-boundary parity |
