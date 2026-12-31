package verifier

import "testing"

// TestSignedResponseBodyHashWorkPin observes the body hasher through the
// verification core's parameter: every certified case performs exactly the
// number of body-domain hashes its corpus record declares (one for an accepted
// response and for a response refused only by its body digest, zero otherwise).
func TestSignedResponseBodyHashWorkPin(t *testing.T) {
	root := siblingRoot("signed-response-http")
	profile := siblingJSON(t, root, "profile.json").(map[string]any)
	cases := siblingCases(t, root, "response-structure-cases.json", "response-claim-cases.json",
		"response-verification-cases.json", "response-bound-cases.json")
	checked := 0
	for _, c := range cases {
		bounds, err := siblingBounds(c)
		if err != nil {
			continue
		}
		calls := 0
		counting := func(content []byte) [32]byte {
			calls++
			return signedResponseBody(content)
		}
		_, _ = verifySignedResponseCore(c["compact"].(string), signedResponseExpected(t, profile, c, bounds), counting)
		want, _ := siblingInt(c["expected"].(map[string]any)["body_hashes"])
		if int64(calls) != want {
			t.Errorf("%s: %d body hashes, want %d", c["id"], calls, want)
		}
		checked++
	}
	if checked < 180 {
		t.Fatalf("work pin covered only %d cases", checked)
	}
}
