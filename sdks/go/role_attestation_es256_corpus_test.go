package verifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/baselabs/bounded_authority_protocol_go/internal/corpuscheck"
)

const roleES256CertifiedIndexSHA256 = "b958b362149668869c8431cadde11cb8d64a3385bf316bdfb00b34c38c99cb2b"
const roleES256Profile = "bap-role-attestation-es256/1"

var roleES256CorpusTree = filepath.Join("conformance", "priv", "conformance")

func roleES256CorpusFile(t *testing.T, path ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{roleES256CorpusTree}, path...)...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRoleAttestationES256Corpus(t *testing.T) {
	const directory = "attestation-profiles/role-attestation-es256/v1"
	index, cases := corpuscheck.ReadIndexed(t, filepath.Join(roleES256CorpusTree, directory), roleES256CertifiedIndexSHA256)
	profile := corpuscheck.Decode(roleES256CorpusFile(t, directory, "profile.json")).(map[string]any)
	if index["profile"] != roleES256Profile || profile["profile"] != roleES256Profile ||
		index["revision"] != json.Number("1") || profile["revision"] != json.Number("1") {
		t.Fatal("incorrect profile identity or revision")
	}
	counts := map[string]int{}
	missing := []string{}
	for _, entry := range cases {
		c := entry.Value
		id, kind := c["id"].(string), c["kind"].(string)
		counts[kind]++
		t.Run(id, func(t *testing.T) {
			bounds, boundErr := candidateBounds(c["bounds"])
			if boundErr != nil && boundErr != ErrInvalid {
				t.Fatal("unexpected bounds error")
			}
			var actual any
			switch kind {
			case "attestation":
				actual = roleES256AttestationCase(t, c, profile, &bounds)
			case "assembly":
				actual = roleES256AssemblyCase(t, c, &bounds)
			case "separation":
				if unavailable := roleES256SeparationCase(t, c, profile, &bounds); unavailable != "" {
					missing = append(missing, unavailable)
					return
				}
				actual = "both_reject"
			default:
				t.Fatalf("unknown case kind %q", kind)
			}
			if want := c["expected"]; !bytes.Equal(corpuscheck.Canonical(actual), corpuscheck.Canonical(want)) {
				t.Fatalf("outcome %s, want %s", corpuscheck.Canonical(actual), corpuscheck.Canonical(want))
			}
		})
	}
	if !reflect.DeepEqual(counts, map[string]int{"attestation": 182, "assembly": 46, "separation": 28}) ||
		!reflect.DeepEqual(counts, candidateRequire[map[string]int](t, profile["case_counts"])) {
		t.Fatalf("incorrect case counts: %v", counts)
	}
	if !reflect.DeepEqual(missing, []string{"holder-custody attestation"}) {
		t.Fatalf("incorrect separation coverage: %v", missing)
	}
	t.Logf("%s: %d cases. One-way separation: %s", roleES256Profile, len(cases), strings.Join(missing, ", "))
}

func requireRoleES256Invalid(t *testing.T, err error) {
	t.Helper()
	if err != ErrInvalid {
		t.Fatalf("expected the closed invalid error, got %v", err)
	}
}

func roleES256Context(t *testing.T, c, profile map[string]any, b *Bounds) (ES256ExpectedAttestation, error) {
	t.Helper()
	attestor := profile["attestor"].(map[string]any)
	subject := profile["subject"].(map[string]any)
	values := map[string]any{
		"attestor_key_id": attestor["key_id"], "attestor_sec1": attestor["public_key"],
		"attestor_valid_from": attestor["valid_from"], "attestor_valid_before": attestor["valid_before"],
		"subject_key_id": subject["key_id"], "subject_sec1": subject["public_key"], "now": profile["now"],
	}
	if overrides, ok := c["expected_overrides"].(map[string]any); ok {
		for field, value := range overrides {
			if _, known := values[field]; !known {
				t.Fatalf("unknown context override %q", field)
			}
			values[field] = value
		}
	}
	end := values["attestor_valid_before"]
	unbounded := end == "unbounded"
	if unbounded {
		values["attestor_valid_before"] = 0
	}
	ctx, err := candidateRead[struct {
		AttestorKeyID string `json:"attestor_key_id"`
		AttestorKey   string `json:"attestor_sec1"`
		ValidFrom     int64  `json:"attestor_valid_from"`
		ValidBefore   int64  `json:"attestor_valid_before"`
		SubjectKeyID  string `json:"subject_key_id"`
		SubjectKey    string `json:"subject_sec1"`
		Now           int64  `json:"now"`
	}](values)
	if err != nil {
		// The native API's integer fields cannot represent fractional NumericDates.
		return ES256ExpectedAttestation{}, ErrInvalid
	}
	return ES256ExpectedAttestation{
		Attestor: HistoricalPublicKey{
			KeyID: ctx.AttestorKeyID, PublicKey: candidateBytes(ctx.AttestorKey), ValidFrom: ctx.ValidFrom,
			ValidBefore: ctx.ValidBefore, ValidBeforeUnbounded: unbounded,
		},
		SubjectKeyID: ctx.SubjectKeyID, SubjectPublicKey: candidateBytes(ctx.SubjectKey), Now: ctx.Now, Bounds: b,
	}, nil
}

func roleES256AttestationCase(t *testing.T, c, profile map[string]any, b *Bounds) map[string]any {
	t.Helper()
	es := RoleAttestationES256{}
	compact := c["compact"].(string)
	labeled := map[string]any{"decode": "invalid", "verify": "invalid"}
	d, err := es.DecodeAttestation(compact, b)
	if err == nil {
		if d.Verification != DecodeVerificationNotEvaluated || fmt.Sprintf("%#v", d) !=
			"#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.DecodedAttestation<redacted>" {
			t.Fatal("incorrect decoded status or rendering")
		}
		labeled["decode"] = map[string]any{
			"version": d.Version, "attestor_key_id": d.AttestorKeyID, "jti": d.Jti, "key_id": d.KeyID,
			"public_key": Base64urlEncode(d.PublicKey[:]), "role": d.Role, "nbf": d.Nbf, "exp": d.Exp,
			"verification": "not_evaluated",
		}
	} else {
		requireRoleES256Invalid(t, err)
	}
	expected, err := roleES256Context(t, c, profile, b)
	if err != nil {
		requireRoleES256Invalid(t, err)
		return labeled
	}
	f, err := es.VerifyAttestation(compact, expected)
	if err != nil {
		requireRoleES256Invalid(t, err)
		return labeled
	}
	if f.Trust() != TrustNotEvaluated || f.Verification() != AttestationVerificationSignatureAndWindow ||
		fmt.Sprintf("%#v", f) != "#BoundedAuthorityProtocol.RoleAttestation.ES256.V1.AttestationFacts<redacted>" {
		t.Fatal("incorrect facts status or rendering")
	}
	labeled["verify"] = map[string]any{
		"version": f.Version(), "attestor_key_id": f.AttestorKeyID(), "jti": f.Jti(),
		"attestor_key_fingerprint": candidateEncoded(f.AttestorKeyFingerprint()), "subject_key_id": f.SubjectKeyID(),
		"subject_key_fingerprint": candidateEncoded(f.SubjectKeyFingerprint()), "role": f.Role(),
		"nbf": f.Nbf(), "exp": f.Exp(), "verification": "signature_and_window", "trust": "not_evaluated",
	}
	return labeled
}

func roleES256AssemblyCase(t *testing.T, c map[string]any, b *Bounds) string {
	t.Helper()
	es := RoleAttestationES256{}
	wire := c["signing_input"].(map[string]any)
	si := ES256AttestationSigningInput{
		SigningInput: SigningInput{
			Kind: Kind(wire["kind"].(string)), Protected: candidateBytes(wire["protected_segment"].(string)),
			Payload: candidateBytes(wire["payload_segment"].(string)),
		},
		Message: []byte(wire["message"].(string)),
	}
	if input, present := c["producer"]; present {
		p := candidateRequire[struct {
			AttestorKeyID string `json:"attestor_key_id"`
			Jti           string `json:"jti"`
			KeyID         string `json:"key_id"`
			PublicKey     string `json:"public_key"`
			Role          string `json:"role"`
			Nbf           int64  `json:"nbf"`
			Exp           int64  `json:"exp"`
		}](t, input)
		out, err := es.AttestationSigningInput(ES256Attestation{
			AttestorKeyID: p.AttestorKeyID, Jti: p.Jti, KeyID: p.KeyID, PublicKey: candidateBytes(p.PublicKey),
			Role: p.Role, Nbf: p.Nbf, Exp: p.Exp,
		}, b)
		if err != nil || !reflect.DeepEqual(out, si) ||
			Base64urlEncode(out.Protected) != wire["protected_segment"] || Base64urlEncode(out.Payload) != wire["payload_segment"] {
			t.Fatal("producer did not match the exact signing input")
		}
	}
	compact, err := es.AssembleCompact(si, candidateBytes(c["signature"].(string)), b)
	if err != nil {
		requireRoleES256Invalid(t, err)
		return "invalid"
	}
	return compact
}

type roleForeignDecoder func(string, *Bounds) error

func roleDecoder[T any](decode func(string, *Bounds) (T, error)) roleForeignDecoder {
	return func(compact string, b *Bounds) error {
		_, err := decode(compact, b)
		return err
	}
}

var roleForeignDecoders = map[string]roleForeignDecoder{
	"v1-grant": roleDecoder(DecodeGrant), "v1-proof": roleDecoder(DecodeProof),
	"v2-grant": roleDecoder(Profile{}.DecodeGrant), "v2-proof": roleDecoder(Profile{}.DecodeProof),
	"v3-grant": roleDecoder(EcdsaProfile{}.DecodeGrant), "v3-proof": roleDecoder(EcdsaProfile{}.DecodeProof),
	"loopback": roleDecoder(DecodeLocalLoopbackHTTPProof), "detached-artifact": roleDecoder(DecodeDetachedArtifactProof),
	"permission-answer": roleDecoder(DecodePermissionAnswerProof), "offline-grant": roleDecoder(DecodeOfflineGrant),
	"delegated-grant": roleDecoder(DecodeDelegatedGrant), "role-attestation": roleDecoder(DecodeAttestation),
	"ca1": roleDecoder(DecodeContentAssertion), "signed-response": roleDecoder(DecodeSignedResponse),
	"budget-window": roleDecoder(DecodeBudgetWindow), "ca-es256": roleDecoder(ContentAssertionES256{}.DecodeAssertion),
	"budget-assertion": roleDecoder(DecodeBudgetAssertion), "session-bounds": roleDecoder(DecodeBoundsStatement),
	"enforcement-acknowledgment": roleDecoder(DecodeEnforcementAcknowledgment),
}

func roleArchiveVerifier(t *testing.T, id, foreign string, b *Bounds) func(string) error {
	t.Helper()
	major, surface, _ := strings.Cut(id, "-")
	dir := map[string]string{"anchor": "boundary-anchor", "transition": "key-transition"}[surface]
	doc := corpuscheck.Decode(roleES256CorpusFile(t, major, "corpus", "cases", dir, "verify.json")).(map[string]any)
	var input map[string]any
	for _, item := range doc["cases"].([]any) {
		value := item.(map[string]any)["input"].(map[string]any)
		if value["compact"] == foreign {
			input = value
			break
		}
	}
	if input == nil {
		t.Fatal("missing archive control context")
	}
	key := func(name string) HistoricalPublicKey {
		return candidateRequire[candidateKey](t, input[name]).historicalKey()
	}
	v := input["expected"].(map[string]any)
	number := func(name string) int64 { return candidateRequire[int64](t, v[name]) }
	if surface == "anchor" {
		expected := ExpectedAnchor{
			AnchorID: v["anchor_id"].(string), ChainID: v["chain_id"].(string), KeyID: v["key_id"].(string),
			Sequence: number("sequence"), AnchoredAt: number("anchored_at"), ChainHash: v["chain_hash"].(string),
			KeyFingerprint: v["key_fingerprint"].(string), Bounds: b,
		}
		verify := map[string]func(string, HistoricalPublicKey, ExpectedAnchor) (AnchorFacts, error){
			"v1": VerifyHistoricalAnchor, "v2": Profile{}.VerifyHistoricalAnchor, "v3": EcdsaProfile{}.VerifyHistoricalAnchor,
		}[major]
		return func(compact string) error { _, err := verify(compact, key("key"), expected); return err }
	}
	expected := ExpectedKeyTransition{
		TransitionID: v["transition_id"].(string), ChainID: v["chain_id"].(string), EffectiveAt: number("effective_at"),
		CurrentKeyID: v["current_key_id"].(string), CurrentKeyFingerprint: v["current_key_fingerprint"].(string),
		NextKeyID: v["next_key_id"].(string), NextKeyFingerprint: v["next_key_fingerprint"].(string), Bounds: b,
	}
	verify := map[string]func(string, HistoricalPublicKey, HistoricalPublicKey, ExpectedKeyTransition) (KeyTransitionFacts, error){
		"v1": VerifyKeyTransition, "v2": Profile{}.VerifyKeyTransition, "v3": EcdsaProfile{}.VerifyKeyTransition,
	}[major]
	return func(compact string) error {
		_, err := verify(compact, key("current_key"), key("next_key"), expected)
		return err
	}
}

func roleES256SeparationCase(t *testing.T, c, profile map[string]any, b *Bounds) string {
	t.Helper()
	es := RoleAttestationES256{}
	id, foreign, candidate := c["id"].(string), c["foreign"].(string), c["candidate"].(string)
	expected, err := roleES256Context(t, c, profile, b)
	if err != nil {
		t.Fatal("missing role attestation control context")
	}
	_, err = es.DecodeAttestation(foreign, b)
	requireRoleES256Invalid(t, err)
	_, err = es.VerifyAttestation(foreign, expected)
	requireRoleES256Invalid(t, err)
	if _, err := es.DecodeAttestation(candidate, b); err != nil {
		t.Fatal("role decoder rejected its control compact")
	}
	if _, err := es.VerifyAttestation(candidate, expected); err != nil {
		t.Fatal("role verifier rejected its control compact")
	}
	if decode, ok := roleForeignDecoders[id]; ok {
		if err := decode(foreign, b); err != nil {
			t.Fatal("foreign decoder rejected its control compact")
		}
		requireRoleES256Invalid(t, decode(candidate, b))
	} else if strings.HasSuffix(id, "-anchor") || strings.HasSuffix(id, "-transition") {
		verify := roleArchiveVerifier(t, id, foreign, b)
		if err := verify(foreign); err != nil {
			t.Fatal("archive verifier rejected its control compact")
		}
		requireRoleES256Invalid(t, verify(candidate))
	} else {
		switch id {
		case "holder-custody":
			return "holder-custody attestation"
		case "action-approval-eddsa", "action-approval-es256":
			verify := VerifyApprovalEdDSA
			if id == "action-approval-es256" {
				verify = VerifyApprovalES256
			}
			wire, context := candidateBytes(c["record"].(string)), candidateApprovalContext(c["context"])
			if _, diagnostic := verify(wire, foreign, context); diagnostic != ApprovalNoDiagnostic {
				t.Fatalf("action approval rejected its control compact: %s", diagnostic)
			}
			if _, diagnostic := verify(wire, candidate, context); diagnostic == ApprovalNoDiagnostic {
				t.Fatal("action approval accepted a role attestation")
			}
		default:
			t.Fatalf("unknown separation surface %q", id)
		}
	}
	if id == "role-attestation" {
		ed := corpuscheck.Decode(roleES256CorpusFile(t, "attestation-profiles/role-attestation/v1", "profile.json")).(map[string]any)
		attestor := candidateRequire[candidateKey](t, ed["attestor"]).historicalKey()
		subject := ed["subject"].(map[string]any)
		context := ExpectedAttestation{
			Attestor: TrustedAttestor{KeyID: attestor.KeyID, PublicKey: [32]byte(attestor.PublicKey),
				ValidFrom: attestor.ValidFrom, ValidBefore: attestor.ValidBefore},
			SubjectKeyID: subject["key_id"].(string), SubjectPublicKey: [32]byte(candidateBytes(subject["public_key"].(string))),
			Now: candidateRequire[int64](t, ed["now"]), Bounds: b,
		}
		if _, err := VerifyAttestation(foreign, context); err != nil {
			t.Fatal("Ed25519 role verifier rejected its control compact")
		}
		_, err := VerifyAttestation(candidate, context)
		requireRoleES256Invalid(t, err)
	}
	return ""
}
