package verifier

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"github.com/baselabs/bounded_authority_protocol_go/internal/corpuscheck"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const certifiedPermissionAnswerIndexSHA256 = "f4200c7c1ac6e679185a4e4a6a0d04e13f5737cdec0fb793edae74ad5c890095"

type permissionCorpusRequest struct {
	Operation string          `json:"operation"`
	Arguments json.RawMessage `json:"cast_arguments"`
	Session   string          `json:"session_id"`
}
type permissionCorpusContext struct {
	Issuer     string                  `json:"issuer"`
	Audience   string                  `json:"audience"`
	Invocation string                  `json:"invocation_id"`
	Request    permissionCorpusRequest `json:"request"`
	Options    []string                `json:"allowed_options"`
	Time       int64                   `json:"evaluation_time"`
	Skew       int64                   `json:"clock_skew"`
	Age        int64                   `json:"proof_max_age"`
	Nonce      *string                 `json:"nonce"`
}

func permissionRead(t *testing.T, data []byte, value any) {
	t.Helper()
	if json.Unmarshal(data, value) != nil {
		t.Fatal("corpus JSON")
	}
}
func permissionRaw(t *testing.T, value string) []byte {
	t.Helper()
	data, err := Base64urlDecode(value)
	if err != nil {
		t.Fatal("corpus encoding")
	}
	return data
}
func permissionRequest(t *testing.T, r permissionCorpusRequest) PermissionAnswerRequest {
	t.Helper()
	v, err := JsonDecode(r.Arguments, nil)
	if err != nil {
		t.Fatal("typed corpus input")
	}
	return PermissionAnswerRequest{Operation: r.Operation, CastArguments: v, SessionID: r.Session}
}

func runPermissionAnswerCorpus(t *testing.T) {
	t.Helper()
	root := "conformance/priv/conformance/application-profiles/permission-answer"
	execution := corpuscheck.New(t, root, filepath.Join("conformance", "priv", "conformance"), certifiedPermissionAnswerIndexSHA256)
	indexBytes, err := os.ReadFile(filepath.Join(root, "index.json"))
	if err != nil {
		t.Fatal("corpus index missing")
	}
	digest := sha256.Sum256(indexBytes)
	if hex.EncodeToString(digest[:]) != certifiedPermissionAnswerIndexSHA256 {
		t.Fatal("certified index mismatch")
	}
	var index struct {
		Files       []struct{ Path, SHA256 string }
		ProofCases  int            `json:"proof_cases"`
		DigestCases int            `json:"digest_cases"`
		Keys        []string       `json:"public_key_fingerprints"`
		Families    map[string]int `json:"family_counts"`
	}
	permissionRead(t, indexBytes, &index)
	documents := map[string][]byte{}
	for _, file := range index.Files {
		data, err := os.ReadFile(filepath.Join(root, file.Path))
		if err != nil {
			t.Fatal("indexed file missing")
		}
		sum := sha256.Sum256(data)
		if len(data) > 65536 || hex.EncodeToString(sum[:]) != file.SHA256 {
			t.Fatal("indexed file integrity")
		}
		documents[file.Path] = data
	}
	inventory, err := os.ReadDir(root)
	if err != nil || len(inventory) != len(documents)+1 {
		t.Fatal("exact corpus inventory")
	}
	var profile struct {
		Issuer struct {
			KeyID     string `json:"key_id"`
			PublicKey string `json:"public_key"`
		}
		Holder   string `json:"holder_public_key"`
		Grant    string `json:"grant_compact"`
		Expected json.RawMessage
	}
	permissionRead(t, documents["profile.json"], &profile)
	var digests []struct {
		ID              string
		Request         permissionCorpusRequest
		Digest          string
		ProjectionLimit int `json:"projection_limit"`
	}
	permissionRead(t, documents["digest-cases.json"], &digests)
	if len(digests) != index.DigestCases {
		t.Fatal("digest census")
	}
	ids := map[string]bool{}
	for _, c := range digests {
		if ids[c.ID] {
			t.Fatal("duplicate case")
		}
		ids[c.ID] = true
		native := permissionRequest(t, c.Request)
		got, err := PermissionAnswerRequestDigest(native, nil)
		canonical, ce := canonicalRequestBytes(native.Operation, native.CastArguments, BoundsMaximum())
		if ce != nil {
			t.Fatal("canonical request")
		}
		preimage := []byte("BAP-PERMISSION-ANSWER\x00REQUEST\x00")
		for _, piece := range [][]byte{[]byte(native.SessionID), canonical} {
			preimage = binary.BigEndian.AppendUint64(preimage, uint64(len(piece)))
			preimage = append(preimage, piece...)
		}
		execution.Record(t, c.ID, "digest-cases.json", map[string]any{"digest": Base64urlEncode(got[:]), "canonical_request": Base64urlEncode(canonical), "preimage": Base64urlEncode(preimage)})
		if err != nil || string(got[:]) != string(permissionRaw(t, c.Digest)) {
			t.Fatal(c.ID + " digest disagreement")
		}
		if c.ProjectionLimit != 0 {
			limits := BoundsMaximum()
			limits.JCSBytes = c.ProjectionLimit
			request := permissionRequest(t, c.Request)
			bounded, err := PermissionAnswerRequestDigest(request, &limits)
			if err != nil || bounded != got {
				t.Fatal(c.ID + " bounded digest")
			}
			var baseline permissionCorpusContext
			permissionRead(t, profile.Expected, &baseline)
			p := PermissionAnswerProof{HolderPublicKey: permissionRaw(t, profile.Holder), GrantCompact: profile.Grant, ProofID: "urn:example:projection-boundary", InvocationID: baseline.Invocation, IssuedAt: baseline.Time, Request: request, SelectedOption: "allow"}
			if _, err := PermissionAnswerProofSigningInput(p, nil); err != nil {
				t.Fatal(c.ID + " unbounded producer control")
			}
			if _, err := PermissionAnswerProofSigningInput(p, &limits); err != ErrInvalid {
				t.Fatal(c.ID + " projection bound")
			}
		}

	}
	fingerprints := map[string]bool{}
	fingerprint := func(key Value) {
		data, err := JcsEncode(key, nil)
		if err != nil {
			t.Fatal("key census encoding")
		}
		sum := sha256.Sum256(data)
		fingerprints[Base64urlEncode(sum[:])] = true
	}
	for _, key := range []string{profile.Issuer.PublicKey, profile.Holder} {
		fingerprint(Obj{{Key: "crv", Val: Str("Ed25519")}, {Key: "kty", Val: Str("OKP")}, {Key: "x", Val: Str(key)}})
	}
	families := map[string]int{}
	total := 0
	for path, data := range documents {
		if !strings.HasPrefix(path, "proof-cases-") {
			continue
		}
		var cases []struct {
			ID, Compact, Family string
			Expected            struct{ Decode, Verify string }
			Overrides           map[string]json.RawMessage `json:"expected_overrides"`
			Grant               string                     `json:"grant_compact"`
			Option              *string                    `json:"selected_option"`
			Producer            bool
		}
		permissionRead(t, data, &cases)
		for _, c := range cases {
			families[c.Family]++
			var header map[string]json.RawMessage
			permissionRead(t, permissionRaw(t, strings.Split(c.Compact, ".")[0]), &header)
			if keyBytes, ok := header["jwk"]; ok {
				key, err := JsonDecode(keyBytes, nil)
				if err != nil {
					t.Fatal("key census JSON")
				}
				fingerprint(key)
			}
			total++
			if ids[c.ID] {
				t.Fatal("duplicate case")
			}
			ids[c.ID] = true
			var expectedMap map[string]json.RawMessage
			permissionRead(t, profile.Expected, &expectedMap)
			for k, v := range c.Overrides {
				expectedMap[k] = v
			}
			raw, err := json.Marshal(expectedMap)
			if err != nil {
				t.Fatal("context encoding")
			}
			var context permissionCorpusContext
			permissionRead(t, raw, &context)
			grant := c.Grant
			if grant == "" {
				grant = profile.Grant
			}
			option := "allow"
			if c.Option != nil {
				option = *c.Option
			}
			nonce := NonceMode{}
			if context.Nonce != nil {
				nonce = NonceMode{required: true, nonce: *context.Nonce}
			}
			request := permissionRequest(t, context.Request)
			expected := ExpectedPermissionAnswer{TrustedIssuer: TrustedIssuer{KeyID: profile.Issuer.KeyID, PublicKey: permissionRaw(t, profile.Issuer.PublicKey)}, Issuer: context.Issuer, Audience: context.Audience, InvocationID: context.Invocation, Request: request, AllowedOptions: context.Options, EvaluationTime: context.Time, ClockSkew: context.Skew, ProofMaxAge: context.Age, Nonce: nonce}
			decoded, de := DecodePermissionAnswerProof(c.Compact, nil)
			_, ve := CheckPermissionAnswerEnvelope(PermissionAnswerEnvelope{Grant: grant, Proof: c.Compact, SelectedOption: option}, expected)
			execution.Record(t, c.ID, path, map[string]any{"decode": corpuscheck.Verdict(de), "verify": corpuscheck.Verdict(ve)})
			if (de == nil) != (c.Expected.Decode == "valid") {
				t.Fatal(c.ID + " decode disagreement")
			}
			if (ve == nil) != (c.Expected.Verify == "valid") {
				t.Fatal(c.ID + " verify disagreement")
			}
			if c.Producer {
				p := PermissionAnswerProof{HolderPublicKey: permissionRaw(t, profile.Holder), GrantCompact: grant, ProofID: decoded.ProofID, InvocationID: decoded.InvocationID, IssuedAt: decoded.IssuedAt, Request: request, SelectedOption: option}
				if decoded.Nonce != nil {
					p.HasNonce = true
					p.Nonce = *decoded.Nonce
				}
				si, err := PermissionAnswerProofSigningInput(p, nil)
				if err != nil {
					t.Fatal(c.ID + " producer")
				}
				parts := strings.Split(c.Compact, ".")
				if string(signingInputMessage(si)) != parts[0]+"."+parts[1] {
					t.Fatal(c.ID + " exact signing bytes")
				}
				compact, err := AssemblePermissionAnswerCompact(si, permissionRaw(t, parts[2]), nil)
				if err != nil || compact != c.Compact {
					t.Fatal(c.ID + " exact assembly")
				}
			}
		}
	}
	keys := make([]string, 0, len(fingerprints))
	for key := range fingerprints {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, index.Keys) {
		t.Fatal("public key census")
	}
	if len(families) != len(index.Families) {
		t.Fatal("family census")
	}
	for k, v := range families {
		if index.Families[k] != v {
			t.Fatal("family count")
		}
	}
	if total != index.ProofCases || total == 0 {
		t.Fatal("complete proof census")
	}
	t.Logf("permission-answer corpus: proofs=%d digests=%d skipped=0", total, len(digests))
	execution.Finish()
}
