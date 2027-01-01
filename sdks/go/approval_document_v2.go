// SPDX-License-Identifier: Apache-2.0

package verifier

import "bytes"

// ApprovalDocumentV2 is a revision 2 document: an approval document and the digest of the host's terms.
type ApprovalDocumentV2 struct {
	ApprovalDocument
	TermsDigest [32]byte
}

// ExpectedApprovalAnswerV2 adds the digest the host computes from its own stored terms.
type ExpectedApprovalAnswerV2 struct {
	ExpectedApprovalAnswer
	TermsDigest []byte
}

// ApprovalAnswerFactsV2 adds the terms digest that the authenticated answer covers.
type ApprovalAnswerFactsV2 struct {
	ApprovalAnswerFacts
	TermsDigest [32]byte
}

// String returns the fixed redacted diagnostic for ApprovalDocumentV2.
func (ApprovalDocumentV2) String() string { return "ApprovalDocumentV2<redacted>" }

// GoString returns the fixed redacted diagnostic for ApprovalDocumentV2.
func (d ApprovalDocumentV2) GoString() string { return d.String() }

// String returns the fixed redacted diagnostic for ApprovalAnswerFactsV2.
func (ApprovalAnswerFactsV2) String() string { return "ApprovalAnswerFactsV2<redacted>" }

// GoString returns the fixed redacted diagnostic for ApprovalAnswerFactsV2.
func (f ApprovalAnswerFactsV2) GoString() string { return f.String() }

// EncodeApprovalDocumentV2 builds the canonical revision 2 document over the unchanged grant.
func EncodeApprovalDocumentV2(doc ApprovalDocumentV2, bounds *Bounds) ([]byte, error) {
	return approvalEncodeDocument(doc.ApprovalDocument, &doc.TermsDigest, 2, bounds)
}

// DecodeApprovalDocumentV2 decodes closed, canonical revision 2 bytes.
func DecodeApprovalDocumentV2(raw []byte, bounds *Bounds) (ApprovalDocumentV2, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return ApprovalDocumentV2{}, ErrInvalid
	}
	doc, _, termsDigest, err := approvalDecodeDocument(raw, 2, b)
	if err != nil {
		return ApprovalDocumentV2{}, ErrInvalid
	}
	return ApprovalDocumentV2{ApprovalDocument: doc, TermsDigest: *termsDigest}, nil
}

// DecodeApprovalGrantV2 returns the terms of the exact grant proposed in a revision 2 document.
func DecodeApprovalGrantV2(raw []byte, bounds *Bounds) (ApprovalGrantTerms, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return ApprovalGrantTerms{}, ErrInvalid
	}
	_, terms, _, err := approvalDecodeDocument(raw, 2, b)
	if err != nil {
		return ApprovalGrantTerms{}, ErrInvalid
	}
	return terms, nil
}

// ApprovalDocumentDigestV2 hashes the exact canonical revision 2 document.
func ApprovalDocumentDigestV2(raw []byte, bounds *Bounds) ([32]byte, error) {
	if _, err := DecodeApprovalDocumentV2(raw, bounds); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return approvalHash(approvalDocumentDomain, raw), nil
}

// VerifyApprovalAnswerV2 authenticates the expected choice and requires the caller's terms digest.
func VerifyApprovalAnswerV2(document, raw []byte, expected ExpectedApprovalAnswerV2) (ApprovalAnswerFactsV2, error) {
	facts, termsDigest, err := approvalVerifyAnswer(document, raw, expected.ExpectedApprovalAnswer, 2)
	if err != nil || !bytes.Equal(termsDigest[:], expected.TermsDigest) {
		return ApprovalAnswerFactsV2{}, ErrInvalid
	}
	facts.Version = 2
	return ApprovalAnswerFactsV2{ApprovalAnswerFacts: facts, TermsDigest: *termsDigest}, nil
}

// ApprovalGrantSigningInputV2 builds an issuer signing input when the document carries the caller's terms digest.
func ApprovalGrantSigningInputV2(raw, termsDigest []byte, keyID string, bounds *Bounds) (SigningInput, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	doc, terms, approved, err := approvalDecodeDocument(raw, 2, b)
	if err != nil || !bytes.Equal(approved[:], termsDigest) {
		return SigningInput{}, ErrInvalid
	}
	return approvalSigningInput(doc, terms, keyID, b)
}

// VerifyEffectStatementV2 verifies exact content against a revision 2 document and an already trusted attestor.
func VerifyEffectStatementV2(document []byte, assertion string, content []byte, expected ExpectedEffectStatement) (EffectStatementFacts, error) {
	return effectVerifyStatement(document, assertion, content, expected, 2)
}
