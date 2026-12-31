package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

const certifiedBudgetWindowIndexSHA256 = "f0e2d393964a66a768e81b13ed07de0fa98e342de6be6d35630461ace6e6c143"

func budgetWindowExpected(t *testing.T, profile map[string]any, c map[string]any, bounds Bounds) (ExpectedBudgetWindow, bool) {
	t.Helper()
	overrides, _ := c["expected_overrides"].(map[string]any)
	if overrides == nil {
		overrides = map[string]any{}
	}
	values := map[string]any{}
	for k, v := range profile["expected"].(map[string]any) {
		values[k] = v
	}
	for k, v := range overrides {
		values[k] = v
	}
	attestor, _ := c["attestor"].(string)
	e := ExpectedBudgetWindow{
		Attestor:    siblingKey(t, profile["attestors"].(map[string]any), attestor, overrides, "attestor_"),
		Issuer:      values["issuer"].(string),
		Audience:    values["audience"].(string),
		Budget:      values["budget"].(string),
		Unit:        values["unit"].(string),
		GrantDigest: siblingDigest(t, values["grant_digest"].(string)),
		Bounds:      &bounds,
	}
	var ok1, ok2, ok3 bool
	e.MinSeq, ok1 = siblingInt(values["min_seq"])
	e.MaxAge, ok2 = siblingInt(values["max_age"])
	e.Now, ok3 = siblingInt(values["now"])
	// A JSON boolean, string, or float for an integer member cannot be expressed
	// in the typed Go context: the case is a context refusal by construction.
	return e, ok1 && ok2 && ok3
}

func budgetWindowFacts(t *testing.T, profile map[string]any, record map[string]any) (BudgetWindowFacts, bool) {
	t.Helper()
	compact, _ := record["compact"].(string)
	if compact == "" {
		compact = record["attestation"].(string)
	}
	if record["use_decoded"] == true {
		return BudgetWindowFacts{}, false
	}
	bounds := BoundsMaximum()
	expected, ok := budgetWindowExpected(t, profile, record, bounds)
	if !ok {
		return BudgetWindowFacts{}, false
	}
	facts, err := VerifyBudgetWindow(compact, expected)
	if err != nil {
		return BudgetWindowFacts{}, false
	}
	if o, ok := record["facts_overrides"].(map[string]any); ok {
		for k, v := range o {
			switch k {
			case "verification":
				facts.Verification = AttestationVerification(99)
			case "trust":
				facts.Trust = Trust(99)
			case "digest":
				raw := siblingB64(t, v.(string))
				if len(raw) != 32 {
					return BudgetWindowFacts{Version: 0}, true
				}
				copy(facts.Digest[:], raw)
			case "allot":
				facts.Allot, _ = siblingInt(v)
			default:
				t.Fatalf("unhandled facts override %s", k)
			}
		}
	}
	return facts, true
}

func TestBudgetWindowCertifiedCorpus(t *testing.T) {
	root := siblingRoot("budget-window")
	index := siblingIndex(t, root, certifiedBudgetWindowIndexSHA256)
	profile := siblingJSON(t, root, "profile.json").(map[string]any)
	cases := siblingCases(t, root, "attestation-structure-cases.json", "attestation-claim-cases.json", "attestation-verification-cases.json")
	if len(cases) != int(index["attestation_cases"].(float64)) || len(cases) != 150 {
		t.Fatalf("attestation case count %d", len(cases))
	}
	produced := 0
	for _, c := range cases {
		id := c["id"].(string)
		want := c["expected"].(map[string]any)
		compact := c["compact"].(string)
		bounds, err := siblingBounds(c)
		if err != nil {
			if want["decode"] != "invalid" || want["verify"] != "invalid" {
				t.Errorf("%s: bounds refused but a verdict is valid", id)
			}
			continue
		}
		decoded, decodeErr := DecodeBudgetWindow(compact, &bounds)
		expected, typed := budgetWindowExpected(t, profile, c, bounds)
		var verifyErr error = ErrInvalid
		if typed {
			_, verifyErr = VerifyBudgetWindow(compact, expected)
		}
		if (decodeErr == nil) != (want["decode"] == "valid") {
			t.Errorf("%s decode verdict", id)
		}
		if (verifyErr == nil) != (want["verify"] == "valid") {
			t.Errorf("%s verify verdict", id)
		}
		if _, digestErr := BudgetWindowDigest(compact, &bounds); (digestErr == nil) != (decodeErr == nil) {
			t.Errorf("%s attestation digest verdict", id)
		}
		accepts := map[string]bool{}
		if list, ok := c["legacy_accepts"].([]any); ok {
			for _, name := range list {
				accepts[name.(string)] = true
			}
		}
		_, e1 := DecodeGrant(compact, nil)
		_, e2 := (Profile{}).DecodeGrant(compact, nil)
		_, e3 := (EcdsaProfile{}).DecodeGrant(compact, nil)
		_, e4 := DecodeLocalLoopbackHTTPProof(compact, nil)
		_, e5 := DecodeAttestation(compact, nil)
		_, e6 := DecodeContentAssertion(compact, nil)
		_, e7 := DecodeSignedResponse(compact, nil)
		for name, e := range map[string]error{"v1_grant": e1, "v2_grant": e2, "v3_grant": e3, "loopback": e4,
			"role_attestation": e5, "content_assertion": e6, "signed_response": e7} {
			if (e == nil) != accepts[name] {
				t.Errorf("%s cross-profile %s", id, name)
			}
		}
		if decodeErr != nil {
			continue
		}
		d := decoded.budgetWindowClaims
		si, err := BudgetWindowSigningInput(BudgetWindow{AttestorKeyID: decoded.AttestorKeyID, Jti: d.Jti, Iss: d.Iss, Aud: d.Aud,
			Budget: d.Budget, GrantDigest: d.GrantDigest, Unit: d.Unit, Allot: d.Allot, Seq: d.Seq, WindowStart: d.WindowStart,
			WindowEnd: d.WindowEnd, Iat: d.Iat, Nbf: d.Nbf, Exp: d.Exp}, &bounds)
		segments := strings.Split(compact, ".")
		if err != nil || Base64urlEncode(si.Protected) != segments[0] || Base64urlEncode(si.Payload) != segments[1] {
			t.Errorf("%s producer bytes", id)
			continue
		}
		if assembled, err := AssembleBudgetWindowCompact(si, siblingB64(t, segments[2]), &bounds); err != nil || assembled != compact {
			t.Errorf("%s assembly bytes", id)
		}
		produced++
	}
	if produced != 44 {
		t.Fatalf("producer checks %d, want 44", produced)
	}
}

func TestBudgetWindowHelperCorpora(t *testing.T) {
	root := siblingRoot("budget-window")
	profile := siblingJSON(t, root, "profile.json").(map[string]any)

	headroom := siblingUseNumber(t, root, "headroom-cases.json").([]any)
	for _, item := range headroom {
		c := item.(map[string]any)
		id := c["id"].(string)
		want := c["expected"].(map[string]any)
		draw, integral := c["draw"].(json.Number)
		var drawValue int64
		if integral {
			var err error
			drawValue, err = draw.Int64()
			integral = err == nil && !strings.ContainsAny(draw.String(), ".eE")
		}
		facts, ok := budgetWindowFacts(t, profile, c)
		if !integral || !ok {
			if want["verdict"] != "exceeded" {
				t.Errorf("%s: an untyped draw or facts must be refused", id)
			}
			continue
		}
		got, err := AllotmentHeadroom(facts, drawValue)
		if want["verdict"] == "ok" {
			wantHeadroom, _ := siblingInt(want["headroom"])
			if err != nil || got != wantHeadroom {
				t.Errorf("%s headroom %d %v", id, got, err)
			}
		} else if err != ErrExceeded {
			t.Errorf("%s: want ErrExceeded", id)
		}
	}

	for _, c := range siblingCases(t, root, "equivocation-cases.json") {
		a, okA := budgetWindowFacts(t, profile, c["a"].(map[string]any))
		b, okB := budgetWindowFacts(t, profile, c["b"].(map[string]any))
		got := okA && okB && BudgetWindowEquivocation(a, b)
		if got != c["expected"].(map[string]any)["equivocation"].(bool) {
			t.Errorf("%s equivocation", c["id"])
		}
	}

	for _, c := range siblingCases(t, root, "successor-cases.json") {
		id := c["id"].(string)
		want := c["expected"].(map[string]any)
		previous, okP := budgetWindowFacts(t, profile, c["predecessor"].(map[string]any))
		next, okN := budgetWindowFacts(t, profile, c["successor"].(map[string]any))
		if okP != (want["predecessor"] == "valid") || okN != (want["successor"] == "valid") {
			if _, overridden := c["successor"].(map[string]any)["facts_overrides"]; !overridden {
				t.Errorf("%s artifact verdicts", id)
			}
		}
		if want["relation"] == "not_run" {
			continue
		}
		err := VerifyBudgetWindowSuccessor(previous, next, nil)
		if (err == nil) != (want["relation"] == "valid") {
			t.Errorf("%s relation", id)
		}
	}

	for _, c := range siblingCases(t, root, "grant-digest-cases.json") {
		id := c["id"].(string)
		input := c["input"].(map[string]any)
		want := c["expected"].(map[string]any)
		var compact string
		if major, ok := input["grant"].(string); ok {
			compact = profile["grants"].(map[string]any)[major].(map[string]any)["grant"].(string)
		} else {
			compact = input["compact"].(string)
		}
		bounds, err := siblingBounds(input)
		if err != nil {
			if want["verdict"] != "invalid" {
				t.Errorf("%s bounds", id)
			}
			continue
		}
		got, err := BudgetWindowGrantDigest(compact, &bounds)
		if (err == nil) != (want["verdict"] == "valid") {
			t.Errorf("%s verdict", id)
			continue
		}
		if err == nil && (got != siblingDigest(t, want["digest"].(string)) || got != sha256.Sum256([]byte(compact))) {
			t.Errorf("%s digest", id)
		}
		if major, ok := want["equals_proof_ath_of"].(string); ok {
			proof := profile["grants"].(map[string]any)[major].(map[string]any)["proof"].(string)
			var claims map[string]any
			if json.Unmarshal(siblingB64(t, strings.Split(proof, ".")[1]), &claims) != nil || got != siblingDigest(t, claims["ath"].(string)) {
				t.Errorf("%s ath", id)
			}
		}
	}
}
