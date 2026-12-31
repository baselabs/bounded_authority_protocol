# Consumption record requirement map

This map connects each requirement in [the specification](../../../spec/bap-consumption-record.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Implementation | Evidence |
|---|---|---|
| REQ-CONSUMPTION-RECORD-wire | ConsumptionRecord encode/decode | independent corpus and field boundaries |
| REQ-CONSUMPTION-RECORD-binding | check | real holder proofs, both grants, eight journal changes, wrong holder/format/grant |
| REQ-CONSUMPTION-RECORD-facts | existing ArtifactFacts | unchanged facts and strict facade checks |
