package verifier

import (
	"encoding/json"
	"github.com/baselabs/bounded_authority_protocol_go/internal/corpuscheck"
	"path/filepath"
	"strings"
	"testing"
)

const certifiedDetachedArtifactIndexSHA256 = "537491e8b64d44ee091dceb17c41c55c83f0e7879e6e73be49d1f72c46b171d3"

func artifactCorpusExpected(t *testing.T, profile, c map[string]any, b Bounds) ExpectedArtifact {
	t.Helper()
	v := map[string]any{}
	for k, x := range profile["expected"].(map[string]any) {
		v[k] = x
	}
	if overrides, ok := c["expected_overrides"].(map[string]any); ok {
		for k, x := range overrides {
			v[k] = x
		}
	}
	issuer := profile["issuer"].(map[string]any)
	raw, err := json.Marshal(v["cast_arguments"])
	if err != nil {
		t.Fatal(err)
	}
	args, err := JsonDecode(raw, &b)
	if err != nil {
		t.Fatal(err)
	}
	eval, _ := siblingInt(v["evaluation_time"])
	skew, _ := siblingInt(v["clock_skew"])
	age, _ := siblingInt(v["proof_max_age"])
	e := ExpectedArtifact{TrustedIssuer: TrustedIssuer{KeyID: issuer["key_id"].(string), PublicKey: siblingB64(t, issuer["public_key"].(string))}, Issuer: v["issuer"].(string), Audience: v["audience"].(string), InvocationID: v["invocation_id"].(string), Operation: v["operation"].(string), CastArguments: args, ArtifactDigest: siblingDigest(t, v["artifact_digest"].(string)), ArtifactFormat: v["artifact_format"].(string), EvaluationTime: eval, ClockSkew: skew, ProofMaxAge: age, Bounds: &b}
	if nonce, ok := v["nonce"].(string); ok {
		e.Nonce = NonceRequired(nonce)
	}
	return e
}

func TestDetachedArtifactCertifiedCorpus(t *testing.T) {
	root := filepath.Join("conformance", "priv", "conformance", "application-profiles", "detached-artifact")
	execution := corpuscheck.New(t, root, filepath.Join("conformance", "priv", "conformance"), certifiedDetachedArtifactIndexSHA256)
	declaring := map[string]string{}
	for _, entry := range execution.Cases {
		declaring[entry.Value["id"].(string)] = entry.File
	}
	index := siblingIndex(t, root, certifiedDetachedArtifactIndexSHA256)
	if index["profile"] != "bap-application-proof/detached-artifact" || index["revision"] != float64(1) || index["private_material_tracked"] != false {
		t.Fatal("corpus metadata")
	}
	profile := siblingUseNumber(t, root, "profile.json").(map[string]any)
	rawCases := append(siblingUseNumber(t, root, "proof-cases.json").([]any), siblingUseNumber(t, root, "proof-edge-cases.json").([]any)...)
	wantCount, _ := siblingInt(index["proof_cases"])
	if len(rawCases) != int(wantCount) || len(rawCases) != 112 {
		t.Fatalf("proof case count %d", len(rawCases))
	}
	produced := 0
	for _, item := range rawCases {
		c := item.(map[string]any)
		id := c["id"].(string)
		t.Run(id, func(t *testing.T) {
			b, err := artifactCorpusBounds(c)
			expected := c["expected"].(map[string]any)
			if err != nil {
				execution.Record(t, id, declaring[id], map[string]any{"decode": "invalid", "verify": "invalid"})
				if expected["decode"] != "invalid" || expected["verify"] != "invalid" {
					t.Fatal("bounds verdict")
				}
				return
			}
			compact := c["compact"].(string)
			decoded, de := DecodeDetachedArtifactProof(compact, &b)
			grant := profile["grant_compact"].(string)
			if g, ok := c["grant_compact"].(string); ok {
				grant = g
			}
			ctx := artifactCorpusExpected(t, profile, c, b)
			facts, ve := CheckDetachedArtifactEnvelope(Credentials{Grant: grant, Proof: compact}, ctx)
			execution.Record(t, id, declaring[id], map[string]any{"decode": corpuscheck.Verdict(de), "verify": corpuscheck.Verdict(ve)})
			if (de == nil) != (expected["decode"] == "valid") {
				t.Fatalf("decode got %v want %s", de, expected["decode"])
			}
			if (ve == nil) != (expected["verify"] == "valid") {
				t.Fatalf("verify got %v want %s", ve, expected["verify"])
			}
			if ve == nil {
				if facts.Version != 2 || facts.Authorization != AuthorizationNotEvaluated || facts.ArtifactDigest != ctx.ArtifactDigest || facts.ArtifactFormat != ctx.ArtifactFormat {
					t.Fatal("facts")
				}
			}
			if ve != nil {
				return
			}
			p := DetachedArtifactProof{HolderPublicKey: siblingB64(t, profile["holder_public_key"].(string)), ProofID: decoded.ProofID, IssuedAt: decoded.IssuedAt, InvocationID: decoded.InvocationID, Operation: decoded.Operation, GrantCompact: grant, CastArguments: ctx.CastArguments, ArtifactDigest: decoded.ArtifactDigest, ArtifactFormat: decoded.ArtifactFormat}
			if decoded.Nonce != nil {
				p.HasNonce = true
				p.Nonce = *decoded.Nonce
			}
			si, err := DetachedArtifactProofSigningInput(p, &b)
			s := strings.Split(compact, ".")
			if err != nil || Base64urlEncode(si.Protected) != s[0] || Base64urlEncode(si.Payload) != s[1] {
				t.Fatal("producer bytes")
			}
			assembled, err := AssembleDetachedArtifactCompact(si, siblingB64(t, s[2]), &b)
			if err != nil || assembled != compact {
				t.Fatal("assembly bytes")
			}
			produced++
		})
	}
	if produced == 0 {
		t.Fatal("no producer checks")
	}
	t.Logf("proof cases=%d producer byte checks=%d", len(rawCases), produced)
	digestCases := siblingUseNumber(t, root, "digest-cases.json").([]any)
	wantCount, _ = siblingInt(index["digest_cases"])
	if len(digestCases) != int(wantCount) || len(digestCases) != 6 {
		t.Fatal("digest count")
	}
	for _, item := range digestCases {
		c := item.(map[string]any)
		t.Run(c["id"].(string), func(t *testing.T) {
			in := c["input"].(map[string]any)
			e := c["expected"].(map[string]any)
			b, err := artifactCorpusBounds(in)
			if err != nil {
				execution.Record(t, c["id"].(string), "digest-cases.json", map[string]any{"verdict": "invalid"})
				if e["verdict"] != "invalid" {
					t.Fatal("bounds")
				}
				return
			}
			body := siblingB64(t, in["artifact_base64"].(string))
			digest, err := ArtifactDigest(body, &b)
			actual := map[string]any{"verdict": corpuscheck.Verdict(err)}
			if err == nil {
				actual["digest"] = Base64urlEncode(digest[:])
			}
			execution.Record(t, c["id"].(string), "digest-cases.json", actual)
			if (err == nil) != (e["verdict"] == "valid") {
				t.Fatalf("digest verdict %v", err)
			}
			if err == nil && digest != siblingDigest(t, e["digest"].(string)) {
				t.Fatal("digest bytes")
			}
			d, err := NewArtifactDigester(&b)
			if err != nil {
				t.Fatal(err)
			}
			_, writeErr := d.Write(body)
			stream, sumErr := d.Sum()
			if (writeErr == nil && sumErr == nil) != (e["verdict"] == "valid") {
				t.Fatal("stream verdict")
			}
			if sumErr == nil && stream != digest {
				t.Fatal("stream bytes")
			}
		})
	}
	execution.Finish()
}
func artifactCorpusBounds(c map[string]any) (Bounds, error) {
	v := map[string]int{}
	if overrides, ok := c["bounds"].(map[string]any); ok {
		for k, x := range overrides {
			n, ok := siblingInt(x)
			if !ok {
				return Bounds{}, ErrInvalid
			}
			v[k] = int(n)
		}
	}
	return BoundsNew(v)
}
