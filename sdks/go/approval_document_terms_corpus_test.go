// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"fmt"
	"testing"
)

// Refused documents carry no key identifier, so every document case signs with this one.
const approvalCorpusKeyID = "issuer-1"

func TestApprovalDocumentTermsCorpus(t *testing.T) {
	for _, c := range loadApprovalCorpus(t, "approval-document-v2") {
		t.Run(c.ID, func(t *testing.T) {
			b, err := BoundsNew(c.Limits)
			if err != nil {
				t.Fatal(err)
			}
			switch c.Surface {
			case "document":
				testTermsDocument(t, c, b)
			case "signing_input":
				testTermsSigningInput(t, c, b)
			case "verify_answer":
				testTermsAnswer(t, c, b)
			case "verify_effect":
				testTermsEffect(t, c)
			case "revision_1_document":
				raw := approvalCorpusBytes(t, c.Document)
				_, decodeErr := DecodeApprovalDocument(raw, &b)
				_, grantErr := DecodeApprovalGrant(raw, &b)
				_, digestErr := ApprovalDocumentDigest(raw, &b)
				_, signingErr := ApprovalGrantSigningInput(raw, c.KeyID, &b)
				for _, err := range []error{decodeErr, grantErr, digestErr, signingErr} {
					approvalCorpusVerdict(t, c.Expected.Verdict, err)
				}
			case "revision_1_answer":
				_, err := VerifyApprovalAnswer(approvalCorpusBytes(t, c.Document), approvalCorpusBytes(t, c.Answer),
					approvalCorpusExpectedAnswer(t, c.AnswerExpected, b))
				approvalCorpusVerdict(t, c.Expected.Verdict, err)
			case "revision_1_effect":
				_, err := VerifyEffectStatement(approvalCorpusBytes(t, c.Document), c.Assertion,
					approvalCorpusBytes(t, c.Content), approvalCorpusExpectedEffect(t, c.EffectExpected))
				approvalCorpusVerdict(t, c.Expected.Verdict, err)
			default:
				t.Fatal("unknown corpus surface")
			}
		})
	}
}

func testTermsDocument(t *testing.T, c approvalCorpusCase, b Bounds) {
	raw, terms := approvalCorpusBytes(t, c.Document), approvalCorpusBytes(t, c.TermsDigest)
	doc, err := DecodeApprovalDocumentV2(raw, &b)
	grant, grantErr := DecodeApprovalGrantV2(raw, &b)
	digest, digestErr := ApprovalDocumentDigestV2(raw, &b)
	signing, signingErr := ApprovalGrantSigningInputV2(raw, terms, approvalCorpusKeyID, &b)
	for _, other := range []error{grantErr, digestErr, signingErr} {
		approvalCorpusVerdict(t, c.Expected.Verdict, other)
	}
	if !approvalCorpusVerdict(t, c.Expected.Verdict, err) {
		return
	}
	expected := c.Expected
	if approvalCorpusB64(doc.Grant) != expected.GrantPayload || approvalCorpusB64(doc.TermsDigest[:]) != expected.TermsDigest ||
		approvalCorpusB64(digest[:]) != expected.Digest || grant.GrantID != "grant-1" {
		t.Fatal("decoded document differs")
	}
	if approvalCorpusB64(signing.Protected)+"."+approvalCorpusB64(signing.Payload) != expected.SigningInput {
		t.Fatal("grant signing input differs")
	}
	encoded, err := EncodeApprovalDocumentV2(doc, &b)
	if err != nil || string(encoded) != string(raw) {
		t.Fatal("document encoding differs")
	}
	doc.TermsDigest = [32]byte{}
	if _, err := EncodeApprovalDocumentV2(doc, &b); err != ErrInvalid {
		t.Fatal("zero terms digest was encoded")
	}
	if fmt.Sprintf("%v %#v", doc, doc) != "ApprovalDocumentV2<redacted> ApprovalDocumentV2<redacted>" {
		t.Fatal("document diagnostic is not redacted")
	}
	var inputs approvalCorpusChallenge
	approvalCorpusJSON(t, c.Inputs, &inputs)
	challenge, err := ApprovalChallenge(ApprovalChallengeInput{
		DocumentDigest: digest[:], CaseID: inputs.CaseID, Revision: inputs.Revision, Role: inputs.Role,
		Slot: inputs.Slot, Action: inputs.Action, Nonce: approvalCorpusBytes(t, inputs.Nonce),
	}, &b)
	if err != nil || approvalCorpusB64(challenge[:]) != expected.Challenge {
		t.Fatal("challenge differs")
	}
	if expected.Invocation != "" {
		args, err := JsonDecode(c.Arguments, &b)
		if err != nil {
			t.Fatal(err)
		}
		invocation, err := ApprovalInvocationDigest(doc.Grant, "read", args, &b)
		if err != nil || approvalCorpusB64(invocation[:]) != expected.Invocation {
			t.Fatal("invocation digest differs")
		}
	}
}

func testTermsSigningInput(t *testing.T, c approvalCorpusCase, b Bounds) {
	raw := approvalCorpusBytes(t, c.Document)
	if _, err := DecodeApprovalDocumentV2(raw, &b); err != nil {
		t.Fatal("the document of a signing input case must decode")
	}
	signing, err := ApprovalGrantSigningInputV2(raw, approvalCorpusBytes(t, c.TermsDigest), c.KeyID, &b)
	if approvalCorpusVerdict(t, c.Expected.Verdict, err) &&
		approvalCorpusB64(signing.Protected)+"."+approvalCorpusB64(signing.Payload) != c.Expected.SigningInput {
		t.Fatal("grant signing input differs")
	}
}

func testTermsAnswer(t *testing.T, c approvalCorpusCase, b Bounds) {
	var host struct {
		TermsDigest string `json:"terms_digest"`
	}
	approvalCorpusJSON(t, c.AnswerExpected, &host)
	facts, err := VerifyApprovalAnswerV2(approvalCorpusBytes(t, c.Document), approvalCorpusBytes(t, c.Answer),
		ExpectedApprovalAnswerV2{
			ExpectedApprovalAnswer: approvalCorpusExpectedAnswer(t, c.AnswerExpected, b),
			TermsDigest:            approvalCorpusBytes(t, host.TermsDigest),
		})
	if !approvalCorpusVerdict(t, c.Expected.Verdict, err) {
		return
	}
	want := c.Expected.Facts
	if facts.Version != 2 || facts.Trust != TrustNotEvaluated || approvalCorpusB64(facts.DocumentDigest[:]) != want.Digest ||
		approvalCorpusB64(facts.TermsDigest[:]) != host.TermsDigest || facts.Action != want.Action ||
		facts.SignCount != want.Counter || facts.BackupEligible != want.BackupEligible || facts.BackedUp != want.BackedUp {
		t.Fatal("verified answer facts differ")
	}
	if fmt.Sprintf("%v %#v", facts, facts) != "ApprovalAnswerFactsV2<redacted> ApprovalAnswerFactsV2<redacted>" {
		t.Fatal("answer facts diagnostic is not redacted")
	}
}

func testTermsEffect(t *testing.T, c approvalCorpusCase) {
	facts, err := VerifyEffectStatementV2(approvalCorpusBytes(t, c.Document), c.Assertion,
		approvalCorpusBytes(t, c.Content), approvalCorpusExpectedEffect(t, c.EffectExpected))
	if !approvalCorpusVerdict(t, c.Expected.Verdict, err) {
		return
	}
	if approvalCorpusB64(facts.AssertionDigest[:]) != c.Expected.AssertionDigest ||
		approvalCorpusB64(facts.DocumentDigest[:]) != c.Expected.DocumentDigest ||
		facts.AttestorKeyID != c.Expected.KeyID {
		t.Fatal("effect facts differ")
	}
}
