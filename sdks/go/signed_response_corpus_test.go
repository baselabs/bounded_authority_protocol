package verifier

import (
	"crypto/sha256"
	"strings"
	"testing"
)

const certifiedSignedResponseIndexSHA256 = "5617eebddecd01ac1959f77d74b5fd7732164f599da6092d14dc46b94aac42cc"

func signedResponseExpected(t *testing.T, profile map[string]any, c map[string]any, bounds Bounds) ExpectedSignedResponse {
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
	responder, _ := c["responder"].(string)
	content := siblingRead(t, siblingRoot("signed-response-http"), profile["content"].(map[string]any)["path"].(string))
	if v, ok := overrides["content_base64url"]; ok {
		content = siblingB64(t, v.(string))
	}
	status, _ := siblingInt(values["status"])
	return ExpectedSignedResponse{
		Responder:     siblingKey(t, profile["responders"].(map[string]any), responder, overrides, "responder_"),
		Issuer:        values["issuer"].(string),
		Audience:      values["audience"].(string),
		RequestDigest: siblingDigest(t, values["request_digest"].(string)),
		Status:        status,
		Content:       content,
		ContextDigest: siblingDigest(t, values["context_digest"].(string)),
		Bounds:        &bounds,
	}
}

func TestSignedResponseCertifiedCorpus(t *testing.T) {
	root := siblingRoot("signed-response-http")
	index := siblingIndex(t, root, certifiedSignedResponseIndexSHA256)
	profile := siblingJSON(t, root, "profile.json").(map[string]any)
	cases := siblingCases(t, root, "response-structure-cases.json", "response-claim-cases.json",
		"response-verification-cases.json", "response-bound-cases.json")
	if len(cases) != int(index["response_cases"].(float64)) || len(cases) != 193 {
		t.Fatalf("response case count %d", len(cases))
	}
	produced := 0
	for _, c := range cases {
		id := c["id"].(string)
		expected := c["expected"].(map[string]any)
		compact := c["compact"].(string)
		bounds, err := siblingBounds(c)
		if err != nil {
			if expected["decode"] != "invalid" || expected["verify"] != "invalid" {
				t.Errorf("%s: bounds refused but a verdict is valid", id)
			}
			continue
		}
		decoded, decodeErr := DecodeSignedResponse(compact, &bounds)
		facts, verifyErr := VerifySignedResponse(compact, signedResponseExpected(t, profile, c, bounds))
		if (decodeErr == nil) != (expected["decode"] == "valid") {
			t.Errorf("%s decode verdict", id)
		}
		if (verifyErr == nil) != (expected["verify"] == "valid") {
			t.Errorf("%s verify verdict", id)
		}
		if _, digestErr := ResponseDigest(compact, &bounds); (digestErr == nil) != (decodeErr == nil) {
			t.Errorf("%s response digest verdict", id)
		}
		if verifyErr == nil && (facts.Digest != sha256.Sum256([]byte(compact)) || facts.Trust != TrustNotEvaluated ||
			facts.Verification != SignedResponseVerificationSignatureAndBinding) {
			t.Errorf("%s facts", id)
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
		_, e7 := DecodeBudgetWindow(compact, nil)
		for name, e := range map[string]error{"v1_grant": e1, "v2_grant": e2, "v3_grant": e3, "loopback": e4,
			"role_attestation": e5, "content_assertion": e6, "budget_window": e7} {
			if (e == nil) != accepts[name] {
				t.Errorf("%s cross-profile %s", id, name)
			}
		}
		if decodeErr != nil {
			continue
		}
		content := signedResponseExpected(t, profile, c, bounds).Content
		if body, err := BodyDigest(content, &bounds); err != nil || body != decoded.BodyDigest {
			continue
		}
		si, err := ResponseSigningInput(SignedResponse{ResponderKeyID: decoded.ResponderKeyID, Iss: decoded.Iss, Aud: decoded.Aud,
			Iat: decoded.Iat, Status: decoded.Status, RequestDigest: decoded.RequestDigest, Content: content,
			ContextDigest: decoded.ContextDigest, Provenance: decoded.Provenance}, &bounds)
		segments := strings.Split(compact, ".")
		if err != nil || Base64urlEncode(si.Protected) != segments[0] || Base64urlEncode(si.Payload) != segments[1] {
			t.Errorf("%s producer bytes", id)
			continue
		}
		if assembled, err := AssembleSignedResponseCompact(si, siblingB64(t, segments[2]), &bounds); err != nil || assembled != compact {
			t.Errorf("%s assembly bytes", id)
		}
		produced++
	}
	if produced != 55 {
		t.Fatalf("producer checks %d, want 55", produced)
	}
}

func TestSignedResponseBodyDigestCorpus(t *testing.T) {
	root := siblingRoot("signed-response-http")
	cases := siblingCases(t, root, "body-digest-cases.json")
	if len(cases) != 13 {
		t.Fatalf("body digest cases %d", len(cases))
	}
	for _, c := range cases {
		id := c["id"].(string)
		input := c["input"].(map[string]any)
		expected := c["expected"].(map[string]any)
		var content []byte
		switch {
		case input["content_file"] != nil:
			content = siblingRead(t, root, input["content_file"].(string))
		case input["content_generator"] != nil:
			g := input["content_generator"].(map[string]any)
			if g["rule"] != "byte_i_is_i_mod_251" {
				t.Fatalf("%s unknown generator", id)
			}
			n := int(g["length"].(float64))
			content = make([]byte, n)
			for i := range content {
				content[i] = byte(i % 251)
			}
		default:
			content = siblingB64(t, input["content_base64url"].(string))
		}
		bounds, err := siblingBounds(input)
		if err != nil {
			if expected["verdict"] != "invalid" {
				t.Errorf("%s bounds refused", id)
			}
			continue
		}
		got, err := BodyDigest(content, &bounds)
		if (err == nil) != (expected["verdict"] == "valid") {
			t.Errorf("%s verdict", id)
			continue
		}
		if err == nil && got != siblingDigest(t, expected["digest"].(string)) {
			t.Errorf("%s digest", id)
		}
	}
}
