// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

type approvalCorpusCase struct {
	ID             string          `json:"id"`
	Surface        string          `json:"surface"`
	Document       string          `json:"document"`
	GrantPayload   string          `json:"grant_payload"`
	Answer         string          `json:"answer"`
	Content        string          `json:"content"`
	Assertion      string          `json:"assertion"`
	KeyID          string          `json:"key_id"`
	Operation      string          `json:"operation"`
	Arguments      json.RawMessage `json:"arguments"`
	Inputs         json.RawMessage `json:"inputs"`
	AnswerExpected json.RawMessage `json:"answer_expected"`
	EffectExpected json.RawMessage `json:"statement_expected"`
	Limits         map[string]int  `json:"limits"`
	TermsDigest    string          `json:"terms_digest"`
	Expected       struct {
		Verdict         string `json:"verdict"`
		GrantPayload    string `json:"grant_payload"`
		Digest          string `json:"digest"`
		Challenge       string `json:"challenge"`
		SigningInput    string `json:"signing_input"`
		Invocation      string `json:"invocation"`
		AssertionDigest string `json:"assertion_digest"`
		DocumentDigest  string `json:"document_digest"`
		ProfileDigest   string `json:"profile_digest"`
		GrantDigest     string `json:"grant_digest"`
		KeyID           string `json:"key_id"`
		TermsDigest     string `json:"terms_digest"`
		Facts           struct {
			Digest         string `json:"digest"`
			Action         string `json:"action"`
			Counter        uint32 `json:"sign_count"`
			BackupEligible bool   `json:"backup_eligible"`
			BackedUp       bool   `json:"backed_up"`
		} `json:"facts"`
	} `json:"expected"`
}

type approvalCorpusChallenge struct {
	Digest   string `json:"digest"`
	CaseID   string `json:"case_id"`
	Revision int64  `json:"revision"`
	Role     string `json:"role"`
	Slot     string `json:"slot"`
	Action   string `json:"action"`
	Nonce    string `json:"nonce"`
	Extra    *int   `json:"extra"`
}

func TestApprovalDocumentCorpus(t *testing.T) {
	for _, c := range loadApprovalCorpus(t, "approval-document") {
		t.Run(c.ID, func(t *testing.T) {
			b, err := BoundsNew(c.Limits)
			if err != nil {
				t.Fatal(err)
			}
			expected := c.Expected
			switch c.Surface {
			case "document":
				raw := approvalCorpusBytes(t, c.Document)
				doc, err := DecodeApprovalDocument(raw, &b)
				if !approvalCorpusVerdict(t, expected.Verdict, err) {
					return
				}
				if approvalCorpusB64(doc.Grant) != expected.GrantPayload {
					t.Fatal("grant payload bytes changed")
				}
				encoded, err := EncodeApprovalDocument(doc, &b)
				if err != nil || string(encoded) != string(raw) {
					t.Fatal("document encoding differs")
				}
				digest, err := ApprovalDocumentDigest(raw, &b)
				if err != nil || approvalCorpusB64(digest[:]) != expected.Digest {
					t.Fatal("document digest differs")
				}
				terms, err := DecodeApprovalGrant(raw, &b)
				if err != nil || terms.GrantID != "grant-1" {
					t.Fatal("grant terms differ")
				}
				if strings.HasPrefix(c.ID, "standing-v") && strings.HasSuffix(c.ID, "-aud-array") {
					payload, err := ApprovalGrantPayload(terms.Version, Grant{
						KeyID: c.KeyID, Issuer: terms.Issuer, GrantID: terms.GrantID,
						Audiences: terms.Audiences, IssuedAt: terms.IssuedAt,
						NotBefore: terms.NotBefore, ExpiresAt: terms.ExpiresAt,
						HolderThumbprint: approvalCorpusB64(terms.HolderThumbprint[:]),
						Operations:       terms.Operations,
					}, &b)
					if err != nil || approvalCorpusB64(payload) != expected.GrantPayload {
						t.Fatal("grant producer payload bytes differ")
					}
				}
				si, err := ApprovalGrantSigningInput(raw, c.KeyID, &b)
				if err != nil || approvalCorpusB64(si.Protected)+"."+approvalCorpusB64(si.Payload) != expected.SigningInput {
					t.Fatal("grant signing input differs")
				}
				if expected.Invocation != "" {
					args, err := JsonDecode(c.Arguments, &b)
					if err != nil {
						t.Fatal(err)
					}
					digest, err := ApprovalInvocationDigest(doc.Grant, "read", args, &b)
					if err != nil || approvalCorpusB64(digest[:]) != expected.Invocation {
						t.Fatal("invocation digest differs")
					}
				}
			case "invocation":
				args, err := JsonDecode(c.Arguments, &b)
				if err != nil {
					t.Fatal(err)
				}
				digest, err := ApprovalInvocationDigest(approvalCorpusBytes(t, c.GrantPayload), c.Operation, args, &b)
				if approvalCorpusVerdict(t, expected.Verdict, err) && approvalCorpusB64(digest[:]) != expected.Invocation {
					t.Fatal("invocation digest differs")
				}
			case "challenge":
				var inputs approvalCorpusChallenge
				approvalCorpusJSON(t, c.Inputs, &inputs)
				if inputs.Extra != nil {
					// The closed Go input cannot represent an extra member.
					if expected.Verdict != "invalid" {
						t.Fatal("extra challenge member expected valid")
					}
					return
				}
				challenge, err := ApprovalChallenge(ApprovalChallengeInput{
					DocumentDigest: approvalCorpusBytes(t, inputs.Digest),
					CaseID:         inputs.CaseID, Revision: inputs.Revision, Role: inputs.Role,
					Slot: inputs.Slot, Action: inputs.Action, Nonce: approvalCorpusBytes(t, inputs.Nonce),
				}, &b)
				if approvalCorpusVerdict(t, expected.Verdict, err) && approvalCorpusB64(challenge[:]) != expected.Challenge {
					t.Fatal("challenge differs")
				}
			case "verify_answer":
				testApprovalAnswerCase(t, c, b)
			default:
				t.Fatal("unknown corpus surface")
			}
		})
	}
}

func approvalCorpusExpectedAnswer(t *testing.T, raw json.RawMessage, b Bounds) ExpectedApprovalAnswer {
	t.Helper()
	var fields struct {
		approvalCorpusChallenge
		Context    ApprovalDocumentContext `json:"context"`
		Person     string                  `json:"person"`
		RPID       string                  `json:"rp_id"`
		Origin     string                  `json:"origin"`
		Time       int64                   `json:"time"`
		Separation string                  `json:"separation"`
		Credential *struct {
			ID          string `json:"credential_id"`
			Person      string `json:"person"`
			ValidFrom   int64  `json:"valid_from"`
			ValidBefore *int64 `json:"valid_before"`
			Key         struct {
				Algorithm string `json:"algorithm"`
				Point     string `json:"point"`
				Modulus   string `json:"modulus"`
				Exponent  int    `json:"exponent"`
			} `json:"public_key"`
		} `json:"credential"`
	}
	approvalCorpusJSON(t, raw, &fields)
	expected := ExpectedApprovalAnswer{
		Context: fields.Context, CaseID: fields.CaseID, Revision: fields.Revision,
		Role: fields.Role, Slot: fields.Slot, Action: fields.Action, Person: fields.Person,
		Nonce: approvalCorpusBytes(t, fields.Nonce), RPID: fields.RPID, Origin: fields.Origin,
		Time: fields.Time, Separation: fields.Separation, Bounds: &b,
	}
	if key := fields.Credential; key != nil {
		expected.Credential = &ApprovalCredential{
			CredentialID: approvalCorpusBytes(t, key.ID), Person: key.Person, ValidFrom: key.ValidFrom,
			ValidBefore: key.ValidBefore,
			PublicKey: ApprovalPublicKey{
				Algorithm: key.Key.Algorithm, Point: approvalCorpusBytes(t, key.Key.Point),
				Modulus: approvalCorpusBytes(t, key.Key.Modulus), Exponent: key.Key.Exponent,
			},
		}
	}
	return expected
}

func testApprovalAnswerCase(t *testing.T, c approvalCorpusCase, b Bounds) {
	expected := approvalCorpusExpectedAnswer(t, c.AnswerExpected, b)
	document, answer := approvalCorpusBytes(t, c.Document), approvalCorpusBytes(t, c.Answer)
	facts, err := VerifyApprovalAnswer(document, answer, expected)
	if !approvalCorpusVerdict(t, c.Expected.Verdict, err) {
		return
	}
	want := c.Expected.Facts
	if approvalCorpusB64(facts.DocumentDigest[:]) != want.Digest || facts.Action != want.Action ||
		facts.SignCount != want.Counter || facts.BackupEligible != want.BackupEligible || facts.BackedUp != want.BackedUp {
		t.Fatal("verified answer facts differ")
	}
	decoded, err := DecodeApprovalAnswer(answer, &b)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeApprovalAnswer(decoded, &b)
	if err != nil || string(encoded) != string(answer) {
		t.Fatal("answer encoding differs")
	}
}

func TestEffectStatementCorpus(t *testing.T) {
	for _, c := range loadApprovalCorpus(t, "effect-statement") {
		t.Run(c.ID, func(t *testing.T) {
			expected := approvalCorpusExpectedEffect(t, c.EffectExpected)
			doc, content := approvalCorpusBytes(t, c.Document), approvalCorpusBytes(t, c.Content)
			facts, err := VerifyEffectStatement(doc, c.Assertion, content, expected)
			if !approvalCorpusVerdict(t, c.Expected.Verdict, err) {
				return
			}
			if approvalCorpusB64(facts.AssertionDigest[:]) != c.Expected.AssertionDigest ||
				approvalCorpusB64(facts.DocumentDigest[:]) != c.Expected.DocumentDigest ||
				facts.AttestorKeyID != c.Expected.KeyID {
				t.Fatal("effect facts differ")
			}
			profile := EffectStatementProfileDigest()
			if approvalCorpusB64(profile[:]) != c.Expected.ProfileDigest {
				t.Fatal("profile digest differs")
			}
			statement, err := DecodeEffectStatement(content, nil)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := EncodeEffectStatement(statement, nil)
			if err != nil || string(encoded) != string(content) {
				t.Fatal("statement encoding differs")
			}
			document, err := DecodeApprovalDocument(doc, nil)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := EffectStatementGrantDigest(document.Grant, nil)
			if err != nil || approvalCorpusB64(digest[:]) != c.Expected.GrantDigest {
				t.Fatal("effect grant digest differs")
			}
		})
	}
}

func approvalCorpusExpectedEffect(t *testing.T, raw json.RawMessage) ExpectedEffectStatement {
	t.Helper()
	var input struct {
		DocumentDigest string `json:"document_digest"`
		Issuer         string `json:"issuer"`
		Audience       string `json:"audience"`
		Purpose        string `json:"purpose"`
		Time           int64  `json:"time"`
		Attestor       struct {
			KeyID       string `json:"key_id"`
			PublicKey   string `json:"public_key"`
			ValidFrom   int64  `json:"valid_from"`
			ValidBefore int64  `json:"valid_before"`
		} `json:"attestor"`
	}
	approvalCorpusJSON(t, raw, &input)
	return ExpectedEffectStatement{
		DocumentDigest: approvalCorpusBytes(t, input.DocumentDigest),
		Issuer:         input.Issuer, Audience: input.Audience, Purpose: input.Purpose, Time: input.Time,
		Attestor: HistoricalPublicKey{KeyID: input.Attestor.KeyID,
			PublicKey: approvalCorpusBytes(t, input.Attestor.PublicKey),
			ValidFrom: input.Attestor.ValidFrom, ValidBefore: input.Attestor.ValidBefore},
	}
}

func loadApprovalCorpus(t *testing.T, profile string) []approvalCorpusCase {
	t.Helper()
	dir := "conformance/priv/conformance/application-profiles/" + profile + "/"
	indexBytes, err := os.ReadFile(dir + "index.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dir + "cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Count int `json:"case_count"`
		Files []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
			Bytes  int    `json:"bytes"`
		} `json:"files"`
	}
	approvalCorpusJSON(t, indexBytes, &index)
	if len(index.Files) != 1 || index.Files[0].Path != "cases.json" || index.Files[0].Bytes != len(data) ||
		index.Files[0].SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
		t.Fatal("invalid corpus index")
	}
	var rows []approvalCorpusCase
	approvalCorpusJSON(t, data, &rows)
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		if seen[row.ID] {
			t.Fatal("duplicate case id", row.ID)
		}
		seen[row.ID] = true
	}
	if index.Count != len(rows) {
		t.Fatal("incorrect case count")
	}
	return rows
}

func approvalCorpusVerdict(t *testing.T, verdict string, err error) bool {
	t.Helper()
	if (err == nil) != (verdict == "valid") {
		t.Fatalf("wanted %s, received %v", verdict, err)
	}
	if err != nil && err != ErrInvalid {
		t.Fatal("unexpected error value", err)
	}
	return err == nil
}

func approvalCorpusJSON(t *testing.T, raw []byte, value any) {
	t.Helper()
	if err := json.Unmarshal(raw, value); err != nil {
		t.Fatal(err)
	}
}

func approvalCorpusBytes(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func approvalCorpusB64(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}
