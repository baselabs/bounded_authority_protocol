// SPDX-License-Identifier: Apache-2.0

package verifier

import "crypto/sha256"

const effectStatementProfile = "io.bounded-authority/effect-statement"

// EffectStatement is an application's exact statement content.
type EffectStatement struct {
	Application, Operation, RequestKind string
	RequestDigest                       [32]byte
	TargetID, TargetVersion             string
	Preconditions                       *[32]byte
	Purpose, Effect                     string
}

// ExpectedEffectStatement is the caller's trusted attestor and required bindings.
type ExpectedEffectStatement struct {
	DocumentDigest            []byte
	Attestor                  HistoricalPublicKey
	Issuer, Audience, Purpose string
	Time                      int64
	Bounds                    *Bounds
}

// EffectStatementFacts binds signed content to the approval document.
type EffectStatementFacts struct {
	Version                         int
	AssertionDigest, DocumentDigest [32]byte
	AttestorKeyID                   string
	EffectStatement
	Trust Trust
}

// String returns the fixed redacted diagnostic for EffectStatement.
func (EffectStatement) String() string { return "EffectStatement<redacted>" }

// GoString returns the fixed redacted diagnostic for EffectStatement.
func (s EffectStatement) GoString() string { return s.String() }

// String returns the fixed redacted diagnostic for EffectStatementFacts.
func (EffectStatementFacts) String() string { return "EffectStatementFacts<redacted>" }

// GoString returns the fixed redacted diagnostic for EffectStatementFacts.
func (f EffectStatementFacts) GoString() string { return f.String() }

// EffectStatementProfileDigest is the digest of the profile identifier.
func EffectStatementProfileDigest() [32]byte {
	return sha256.Sum256([]byte(effectStatementProfile))
}

// EffectStatementGrantDigest binds a standing effect to canonical payload bytes.
func EffectStatementGrantDigest(payload []byte, bounds *Bounds) ([32]byte, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	if _, _, err := approvalPayload(payload, b); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return effectGrantDigest(payload), nil
}

func effectGrantDigest(payload []byte) [32]byte {
	return approvalHash("BAP-EFFECT-STATEMENT\x00GRANT\x00", payload)
}

// DecodeEffectStatement decodes the closed, canonical statement.
func DecodeEffectStatement(content []byte, bounds *Bounds) (EffectStatement, error) {
	var statement EffectStatement
	b, err := resolveBounds(bounds)
	if err != nil {
		return statement, ErrInvalid
	}
	obj, err := approvalCanonical(content, &b)
	f := approvalMembers(obj)
	if err != nil || !approvalShape(f, "v", "profile", "application", "operation", "request", "target",
		"preconditions", "purpose", "effect") ||
		f["v"] != Int(1) || f["profile"] != Str(effectStatementProfile) {
		return statement, ErrInvalid
	}
	statement.Application = approvalString(f["application"])
	statement.Operation = approvalString(f["operation"])
	statement.Purpose = approvalString(f["purpose"])
	statement.Effect = approvalString(f["effect"])
	if !approvalIdentifier(statement.Application, b.IdentifierBytes) ||
		!validOperationName(statement.Operation, b.OperationBytes) ||
		!approvalIdentifier(statement.Purpose, b.IdentifierBytes) || statement.Effect == "" {
		return EffectStatement{}, ErrInvalid
	}
	target := approvalMembers(f["target"])
	statement.TargetID, statement.TargetVersion = approvalString(target["id"]), approvalString(target["version"])
	if !approvalShape(target, "id", "version") || !approvalIdentifier(statement.TargetID, b.IdentifierBytes) ||
		!approvalIdentifier(statement.TargetVersion, b.IdentifierBytes) {
		return EffectStatement{}, ErrInvalid
	}
	request := approvalMembers(f["request"])
	statement.RequestKind = approvalString(request["kind"])
	digest, err := approvalDigestValue(request["digest"])
	if err != nil || !approvalShape(request, "kind", "digest") ||
		(statement.RequestKind != "invocation" && statement.RequestKind != "grant") {
		return EffectStatement{}, ErrInvalid
	}
	statement.RequestDigest = *digest
	if _, absent := f["preconditions"].(Null); !absent {
		statement.Preconditions, err = approvalDigestValue(f["preconditions"])
		if err != nil {
			return EffectStatement{}, ErrInvalid
		}
	}
	return statement, nil
}

// EncodeEffectStatement produces the bytes to sign with a content assertion.
func EncodeEffectStatement(s EffectStatement, bounds *Bounds) ([]byte, error) {
	var condition Value = Null{}
	if s.Preconditions != nil {
		condition = Str(Base64urlEncode(s.Preconditions[:]))
	}
	raw, err := JcsEncode(Obj{
		{"v", Int(1)}, {"profile", Str(effectStatementProfile)}, {"application", Str(s.Application)},
		{"operation", Str(s.Operation)}, {"purpose", Str(s.Purpose)}, {"effect", Str(s.Effect)},
		{"target", Obj{{"id", Str(s.TargetID)}, {"version", Str(s.TargetVersion)}}},
		{"request", Obj{{"kind", Str(s.RequestKind)}, {"digest", Str(Base64urlEncode(s.RequestDigest[:]))}}},
		{"preconditions", condition},
	}, bounds)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := DecodeEffectStatement(raw, bounds); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}

// VerifyEffectStatement verifies exact content and an already trusted attestor.
func VerifyEffectStatement(document []byte, assertion string, content []byte, expected ExpectedEffectStatement) (EffectStatementFacts, error) {
	return effectVerifyStatement(document, assertion, content, expected, 1)
}

func effectVerifyStatement(document []byte, assertion string, content []byte, expected ExpectedEffectStatement, revision Int) (EffectStatementFacts, error) {
	b, err := resolveBounds(expected.Bounds)
	if err != nil || !approvalNonzero(expected.DocumentDigest) {
		return EffectStatementFacts{}, ErrInvalid
	}
	doc, terms, _, err := approvalDecodeDocument(document, revision, b)
	documentDigest := approvalHash(approvalDocumentDomain, document)
	if err != nil || documentDigest != [32]byte(expected.DocumentDigest) {
		return EffectStatementFacts{}, ErrInvalid
	}
	statement, err := DecodeEffectStatement(content, &b)
	if err != nil || statement.Application != doc.Context.Application || statement.Purpose != expected.Purpose {
		return EffectStatementFacts{}, ErrInvalid
	}
	if doc.Form == "one_operation" {
		if statement.RequestKind != "invocation" || statement.RequestDigest != *doc.Invocation {
			return EffectStatementFacts{}, ErrInvalid
		}
	} else if statement.RequestKind != "grant" || statement.RequestDigest != effectGrantDigest(doc.Grant) {
		return EffectStatementFacts{}, ErrInvalid
	}
	assertionDigest, err := AssertionDigest(assertion, &b)
	if err != nil {
		return EffectStatementFacts{}, ErrInvalid
	}
	matches := false
	for _, effect := range doc.Effects {
		if effect.Operation == statement.Operation {
			matches = effect.StatementDigest != nil && *effect.StatementDigest == assertionDigest
			break
		}
	}
	if !matches {
		return EffectStatementFacts{}, ErrInvalid
	}
	contentDigest, err := ContentDigest(content, &b)
	if err != nil {
		return EffectStatementFacts{}, ErrInvalid
	}
	facts, err := VerifyContentAssertion(assertion, ExpectedContentAssertion{
		Attestor: expected.Attestor, Issuer: expected.Issuer, Audience: expected.Audience,
		Subject: terms.GrantID, Profile: effectStatementProfile, ProfileDigest: EffectStatementProfileDigest(),
		ContentDigest: contentDigest, Now: expected.Time, Bounds: &b,
	})
	if err != nil {
		return EffectStatementFacts{}, ErrInvalid
	}
	return EffectStatementFacts{1, assertionDigest, documentDigest, facts.AttestorKeyID(), statement, TrustNotEvaluated}, nil
}
