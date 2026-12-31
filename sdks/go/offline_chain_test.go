package verifier

import "testing"

func TestOfflineMarkerEncoder(t *testing.T) {
	_, e := EncodeOfflineConsumptionEntry(ConsumptionEntry{ChainID: "chain", Sequence: 1, PreviousHash: Base64urlEncode(make([]byte, 32)), Commitment: Base64urlEncode(make([]byte, 32))}, nil)
	if e != nil {
		t.Fatal(e)
	}
}
