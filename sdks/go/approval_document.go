// SPDX-License-Identifier: Apache-2.0

package verifier

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"slices"
	"unicode/utf8"
)

const approvalDocumentProfile = "io.bounded-authority/approval-document"
const approvalAnswerProfile = "io.bounded-authority/approval-answer"
const approvalDocumentDomain = "BAP-APPROVAL-DOCUMENT\x00DOCUMENT\x00"
const approvalChallengeDomain = "BAP-APPROVAL-DOCUMENT\x00CHALLENGE\x00"

// ApprovalDocumentContext describes the exact context in which the host proposes a grant.
type ApprovalDocumentContext struct {
	Domain, Environment, Realm, Application string
}

// ApprovalCap is a host-enforced cap on a standing grant.
type ApprovalCap struct {
	WindowSeconds                 int64
	MaxCount, MaxSum, MaxDistinct *int64
	SumPath, DistinctPath         []string
	ReleaseOnFinalResult          bool
}

// ApprovalEffect identifies the operation and its optional statement assertion digest.
type ApprovalEffect struct {
	Operation       string
	StatementDigest *[32]byte
}

// ApprovalDocument contains the grant's exact payload bytes.
type ApprovalDocument struct {
	Context                             ApprovalDocumentContext
	Requester                           string
	Initiator                           *string
	BasisKind, BasisID, ProfileRevision string
	Grant                               []byte
	Effects                             []ApprovalEffect
	Form                                string
	Invocation                          *[32]byte
	Cap                                 *ApprovalCap
	ExpiresAt                           int64
}

// ApprovalGrantTerms are the payload-validated grant terms.
type ApprovalGrantTerms struct {
	Version                        int
	Issuer, GrantID                string
	Audiences                      []string
	IssuedAt, NotBefore, ExpiresAt int64
	HolderThumbprint               [32]byte
	Operations                     []OperationDef
}

// ApprovalChallengeInput identifies the exact slot and choice for a ceremony.
type ApprovalChallengeInput struct {
	DocumentDigest, Nonce      []byte
	CaseID, Slot, Role, Action string
	Revision                   int64
}

// ApprovalAnswer contains the authenticator's original assertion data.
type ApprovalAnswer struct {
	Nonce, CredentialID, AuthenticatorData, ClientDataJSON, Signature []byte
}

// ApprovalPublicKey admits only the public components of ES256 and RS256.
type ApprovalPublicKey struct {
	Algorithm      string
	Point, Modulus []byte
	Exponent       int
}

// ApprovalCredential is a credential selected from the caller's trusted store.
type ApprovalCredential struct {
	CredentialID []byte
	Person       string
	PublicKey    ApprovalPublicKey
	ValidFrom    int64
	ValidBefore  *int64
}

// ExpectedApprovalAnswer binds the expected ceremony to one registered credential.
type ExpectedApprovalAnswer struct {
	Context                                                      ApprovalDocumentContext
	CaseID, Slot, Role, Action, Person, RPID, Origin, Separation string
	Revision, Time                                               int64
	Nonce                                                        []byte
	Credential                                                   *ApprovalCredential
	Bounds                                                       *Bounds
}

// ApprovalAnswerFacts contains the authenticated choice and ceremony bindings.
type ApprovalAnswerFacts struct {
	Version                                                   int
	DocumentDigest                                            [32]byte
	Context                                                   ApprovalDocumentContext
	CaseID, Slot, Role, Action, Person, RPID, Origin, GrantID string
	Revision                                                  int64
	Nonce, CredentialID                                       []byte
	SignCount                                                 uint32
	BackupEligible, BackedUp                                  bool
	Trust                                                     Trust
}

// String returns the fixed redacted diagnostic for ApprovalDocument.
func (ApprovalDocument) String() string { return "ApprovalDocument<redacted>" }

// GoString returns the fixed redacted diagnostic for ApprovalDocument.
func (d ApprovalDocument) GoString() string { return d.String() }

// String returns the fixed redacted diagnostic for ApprovalAnswer.
func (ApprovalAnswer) String() string { return "ApprovalAnswer<redacted>" }

// GoString returns the fixed redacted diagnostic for ApprovalAnswer.
func (a ApprovalAnswer) GoString() string { return a.String() }

// String returns the fixed redacted diagnostic for ApprovalAnswerFacts.
func (ApprovalAnswerFacts) String() string { return "ApprovalAnswerFacts<redacted>" }

// GoString returns the fixed redacted diagnostic for ApprovalAnswerFacts.
func (f ApprovalAnswerFacts) GoString() string { return f.String() }

func approvalMembers(value Value) map[string]Value {
	obj, ok := value.(Obj)
	if !ok {
		return nil
	}
	fields := make(map[string]Value, len(obj))
	for _, m := range obj {
		if _, exists := fields[m.Key]; exists {
			return nil
		}
		fields[m.Key] = m.Val
	}
	return fields
}

func approvalShape(fields map[string]Value, keys ...string) bool {
	if len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, found := fields[key]; !found {
			return false
		}
	}
	return true
}

func approvalCanonical(raw []byte, bounds *Bounds) (Obj, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return nil, ErrInvalid
	}
	value, err := JsonDecode(raw, &b)
	obj, ok := value.(Obj)
	if err != nil || !ok {
		return nil, ErrInvalid
	}
	encoded, err := JcsEncode(obj, &b)
	if err != nil || !bytes.Equal(encoded, raw) {
		return nil, ErrInvalid
	}
	return obj, nil
}

func approvalString(value Value) string {
	s, _ := value.(Str)
	return string(s)
}

func approvalIdentifier(s string, bound int) bool {
	if len(s) == 0 || len(s) > bound || !utf8.ValidString(s) {
		return false
	}
	for _, b := range []byte(s) {
		if b < 32 || b == 127 {
			return false
		}
	}
	return true
}

func approvalBytes(value Value, min, max int) ([]byte, error) {
	s, ok := value.(Str)
	if !ok || len(s) > (4*max+2)/3 {
		return nil, ErrInvalid
	}
	bytes, err := Base64urlDecode(string(s))
	if err != nil || len(bytes) < min || len(bytes) > max {
		return nil, ErrInvalid
	}
	return bytes, nil
}

func approvalNonzero(raw []byte) bool {
	return len(raw) == 32 && !bytes.Equal(raw, make([]byte, 32))
}

func approvalDigestValue(value Value) (*[32]byte, error) {
	raw, err := approvalBytes(value, 32, 32)
	if err != nil || !approvalNonzero(raw) {
		return nil, ErrInvalid
	}
	digest := [32]byte(raw)
	return &digest, nil
}

func approvalHash(domain string, raw []byte) [32]byte {
	hash := sha256.New()
	hash.Write([]byte(domain))
	hash.Write(raw)
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func approvalPayload(payload []byte, b Bounds) (Obj, ApprovalGrantTerms, error) {
	obj, err := approvalCanonical(payload, &b)
	if err != nil || len(payload) > b.DecodedSegmentBytes || (len(payload)*4+2)/3 > b.EncodedSegmentBytes {
		return nil, ApprovalGrantTerms{}, ErrInvalid
	}
	var claims grantClaimsData
	major, ok := approvalMembers(obj)["v"].(Int)
	if !ok {
		return nil, ApprovalGrantTerms{}, ErrInvalid
	}
	parts := compactParts{Payload: payload}
	switch major {
	case 1:
		claims, err = decodeGrantPayload(parts, b)
	case 2:
		claims, err = successor.decodeGrantPayload(parts, b)
	case 3:
		claims, err = ecdsaSuite.decodeGrantPayload(parts, b)
	default:
		return nil, ApprovalGrantTerms{}, ErrInvalid
	}
	if err != nil {
		return nil, ApprovalGrantTerms{}, ErrInvalid
	}
	return obj, ApprovalGrantTerms{
		Version: int(major), Issuer: claims.Issuer, GrantID: claims.GrantID, Audiences: claims.Audiences,
		IssuedAt: claims.IssuedAt, NotBefore: claims.NotBefore, ExpiresAt: claims.ExpiresAt,
		HolderThumbprint: claims.JktRaw, Operations: claims.Operations,
	}, nil
}

// ApprovalGrantPayload returns the exact canonical payload bytes of a standard grant.
func ApprovalGrantPayload(major int, grant Grant, bounds *Bounds) ([]byte, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return nil, ErrInvalid
	}
	var signing SigningInput
	switch major {
	case 1:
		signing, err = GrantSigningInput(grant, &b)
	case 2:
		signing, err = successor.GrantSigningInput(grant, &b)
	case 3:
		signing, err = ecdsaSuite.GrantSigningInput(grant, &b)
	default:
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, ErrInvalid
	}
	if _, _, err := approvalPayload(signing.Payload, b); err != nil {
		return nil, ErrInvalid
	}
	return signing.Payload, nil
}

func approvalSingleOperation(terms ApprovalGrantTerms) bool {
	if len(terms.Operations) != 1 {
		return false
	}
	selectors := terms.Operations[0].Selectors
	if len(selectors) == 1 && approvalMembers(selectors[0])["kind"] == Str("all") {
		return true
	}
	equal := false
	for _, selector := range selectors {
		switch approvalMembers(selector)["kind"] {
		case Str("equals"):
			equal = true
		case Str("lte"), Str("gte"):
		default:
			return false
		}
	}
	return equal
}

func approvalCoverage(obj Obj, paths [][]string, parent []string) bool {
	for _, item := range obj {
		path := append(parent, item.Key)
		if slices.ContainsFunc(paths, func(candidate []string) bool { return slices.Equal(candidate, path) }) {
			continue
		}
		children, ok := item.Val.(Obj)
		if !ok || len(children) == 0 || !approvalCoverage(children, paths, path) {
			return false
		}
	}
	return true
}

// ApprovalChallenge produces the raw WebAuthn challenge.
func ApprovalChallenge(inputs ApprovalChallengeInput, bounds *Bounds) ([32]byte, error) {
	b, err := resolveBounds(bounds)
	if err != nil || !approvalNonzero(inputs.DocumentDigest) || !approvalNonzero(inputs.Nonce) ||
		!approvalIdentifier(inputs.CaseID, b.IdentifierBytes) || !approvalIdentifier(inputs.Slot, b.IdentifierBytes) ||
		!approvalIdentifier(inputs.Role, b.IdentifierBytes) || inputs.Revision < 1 ||
		(inputs.Action != "approve" && inputs.Action != "refuse") {
		return [32]byte{}, ErrInvalid
	}
	raw, err := JcsEncode(Obj{
		{"action", Str(inputs.Action)}, {"case_id", Str(inputs.CaseID)},
		{"digest", Str(Base64urlEncode(inputs.DocumentDigest))},
		{"nonce", Str(Base64urlEncode(inputs.Nonce))}, {"revision", Int(inputs.Revision)},
		{"role", Str(inputs.Role)}, {"slot", Str(inputs.Slot)},
	}, &b)
	if err != nil || len(raw) > b.JSONBytes {
		return [32]byte{}, ErrInvalid
	}
	return approvalHash(approvalChallengeDomain, raw), nil
}

// DecodeApprovalAnswer decodes a canonical answer without verifying it.
func DecodeApprovalAnswer(raw []byte, bounds *Bounds) (ApprovalAnswer, error) {
	obj, err := approvalCanonical(raw, bounds)
	v := approvalMembers(obj)
	if err != nil || !approvalShape(v, "v", "profile", "nonce", "credential_id", "authenticator_data", "client_data_json", "signature") ||
		v["v"] != Int(1) || v["profile"] != Str(approvalAnswerProfile) {
		return ApprovalAnswer{}, ErrInvalid
	}
	var answer ApprovalAnswer
	for _, member := range []struct {
		target   *[]byte
		key      string
		min, max int
	}{
		{&answer.Nonce, "nonce", 32, 32}, {&answer.CredentialID, "credential_id", 1, 1023},
		{&answer.AuthenticatorData, "authenticator_data", 37, 6144},
		{&answer.ClientDataJSON, "client_data_json", 1, 6144}, {&answer.Signature, "signature", 1, 512},
	} {
		raw, err := approvalBytes(v[member.key], member.min, member.max)
		if err != nil {
			return ApprovalAnswer{}, ErrInvalid
		}
		*member.target = raw
	}
	if !approvalNonzero(answer.Nonce) {
		return ApprovalAnswer{}, ErrInvalid
	}
	return answer, nil
}

// EncodeApprovalAnswer preserves the original assertion byte strings.
func EncodeApprovalAnswer(answer ApprovalAnswer, bounds *Bounds) ([]byte, error) {
	obj := Obj{{"v", Int(1)}, {"profile", Str(approvalAnswerProfile)}}
	for _, member := range []struct {
		value    []byte
		key      string
		min, max int
	}{
		{answer.Nonce, "nonce", 32, 32}, {answer.CredentialID, "credential_id", 1, 1023},
		{answer.AuthenticatorData, "authenticator_data", 37, 6144},
		{answer.ClientDataJSON, "client_data_json", 1, 6144}, {answer.Signature, "signature", 1, 512},
	} {
		if len(member.value) < member.min || len(member.value) > member.max {
			return nil, ErrInvalid
		}
		obj = append(obj, Member{member.key, Str(Base64urlEncode(member.value))})
	}
	if !approvalNonzero(answer.Nonce) {
		return nil, ErrInvalid
	}
	b, err := resolveBounds(bounds)
	if err != nil {
		return nil, ErrInvalid
	}
	out, err := JcsEncode(obj, &b)
	if err != nil || len(out) > b.JSONBytes {
		return nil, ErrInvalid
	}
	return out, nil
}

func approvalSignature(key ApprovalPublicKey, digest [32]byte, signature []byte) bool {
	switch key.Algorithm {
	case "es256":
		if len(key.Point) != 65 || key.Point[0] != 4 || len(key.Modulus) != 0 || key.Exponent != 0 {
			return false
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), key.Point)
		return x != nil && ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], signature)
	case "rs256":
		n := key.Modulus
		if key.Exponent != 65537 || len(key.Point) != 0 || len(n) < 256 || len(n) > 512 ||
			n[0] == 0 || n[len(n)-1]&1 == 0 || len(n) != len(signature) {
			return false
		}
		modulus := new(big.Int).SetBytes(n)
		return modulus.BitLen() >= 2048 && rsa.VerifyPKCS1v15(
			&rsa.PublicKey{N: modulus, E: key.Exponent}, crypto.SHA256, digest[:], signature,
		) == nil
	default:
		return false
	}
}

func approvalClientData(raw []byte, origin string, challenge [32]byte, b Bounds) bool {
	client, err := JsonDecode(raw, &b)
	fields := approvalMembers(client)
	if err != nil || fields["type"] != Str("webauthn.get") ||
		fields["origin"] != Str(origin) || fields["challenge"] != Str(Base64urlEncode(challenge[:])) {
		return false
	}
	_, topOrigin := fields["topOrigin"]
	crossOrigin, exists := fields["crossOrigin"]
	return !topOrigin && (!exists || crossOrigin == Bool(false))
}

// VerifyApprovalAnswer authenticates the expected choice with a caller-selected passkey.
func VerifyApprovalAnswer(document, raw []byte, expected ExpectedApprovalAnswer) (ApprovalAnswerFacts, error) {
	facts, _, err := approvalVerifyAnswer(document, raw, expected, 1)
	return facts, err
}

func approvalVerifyAnswer(document, raw []byte, expected ExpectedApprovalAnswer, revision Int) (ApprovalAnswerFacts, *[32]byte, error) {
	b, err := resolveBounds(expected.Bounds)
	if err != nil || expected.Credential == nil {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	doc, terms, termsDigest, err := approvalDecodeDocument(document, revision, b)
	key := expected.Credential
	if err != nil || doc.Context != expected.Context || expected.Time >= doc.ExpiresAt ||
		!approvalIdentifier(expected.Person, b.IdentifierBytes) || key.Person != expected.Person ||
		!approvalIdentifier(expected.RPID, b.IdentifierBytes) || !approvalIdentifier(expected.Origin, b.IdentifierBytes) {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	if !approvalTime(expected.Time, b) || !approvalTime(key.ValidFrom, b) || key.ValidFrom > expected.Time ||
		(key.ValidBefore != nil && (!approvalTime(*key.ValidBefore, b) || expected.Time >= *key.ValidBefore)) ||
		(expected.Separation != "required" && expected.Separation != "not_required") {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	if expected.Separation == "required" && (doc.Initiator == nil || *doc.Initiator == key.Person || doc.Requester == key.Person) {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	answer, err := DecodeApprovalAnswer(raw, &b)
	if err != nil || !bytes.Equal(answer.Nonce, expected.Nonce) || !bytes.Equal(answer.CredentialID, key.CredentialID) {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	digest := approvalHash(approvalDocumentDomain, document)
	challenge, err := ApprovalChallenge(ApprovalChallengeInput{
		DocumentDigest: digest[:], Nonce: expected.Nonce, CaseID: expected.CaseID, Slot: expected.Slot,
		Role: expected.Role, Action: expected.Action, Revision: expected.Revision,
	}, &b)
	if err != nil || !approvalClientData(answer.ClientDataJSON, expected.Origin, challenge, b) {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	auth := answer.AuthenticatorData
	rp := sha256.Sum256([]byte(expected.RPID))
	flags := auth[32]
	eligible, backedUp := flags&8 != 0, flags&16 != 0
	if !bytes.Equal(rp[:], auth[:32]) || flags&5 != 5 || flags&64 != 0 || (!eligible && backedUp) ||
		(flags&128 != 0) != (len(auth) > 37) {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	client := sha256.Sum256(answer.ClientDataJSON)
	hash := sha256.New()
	hash.Write(auth)
	hash.Write(client[:])
	var assertionDigest [32]byte
	copy(assertionDigest[:], hash.Sum(nil))
	if !approvalSignature(key.PublicKey, assertionDigest, answer.Signature) {
		return ApprovalAnswerFacts{}, nil, ErrInvalid
	}
	return ApprovalAnswerFacts{
		Version: 1, DocumentDigest: digest, Context: expected.Context, CaseID: expected.CaseID,
		Role: expected.Role, Slot: expected.Slot, Action: expected.Action, Person: expected.Person,
		Revision: expected.Revision, Nonce: answer.Nonce, CredentialID: answer.CredentialID,
		RPID: expected.RPID, Origin: expected.Origin, GrantID: terms.GrantID,
		SignCount: binary.BigEndian.Uint32(auth[33:37]), BackupEligible: eligible, BackedUp: backedUp,
		Trust: TrustNotEvaluated,
	}, termsDigest, nil
}

// ApprovalInvocationDigest binds a complete one-operation request to the proposed grant.
func ApprovalInvocationDigest(payload []byte, operation string, arguments Value, bounds *Bounds) ([32]byte, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	_, terms, err := approvalPayload(payload, b)
	if err != nil || !approvalSingleOperation(terms) || terms.Operations[0].Name != operation {
		return [32]byte{}, ErrInvalid
	}
	args, ok := arguments.(Obj)
	if !ok {
		return [32]byte{}, ErrInvalid
	}
	selectors := terms.Operations[0].Selectors
	var digest [32]byte
	switch terms.Version {
	case 1:
		digest, err = requestDigestRaw(operation, args, &b)
		if err == nil {
			err = applySelectors(selectors, args)
		}
	case 2:
		digest, err = successor.requestDigestRaw(operation, args, &b)
		if err == nil {
			err = successor.applySelectors(selectors, args)
		}
	case 3:
		digest, err = ecdsaSuite.requestDigestRaw(operation, args, &b)
		if err == nil {
			err = ecdsaSuite.applySelectors(selectors, args)
		}
	}
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	if len(args) == 0 {
		if len(selectors) != 1 || approvalMembers(selectors[0])["kind"] != Str("all") {
			return [32]byte{}, ErrInvalid
		}
		return digest, nil
	}
	var paths [][]string
	for _, selector := range selectors {
		selected := approvalMembers(selector)
		if selected["kind"] != Str("equals") {
			continue
		}
		name, err := approvalPath(selected["path"], b)
		if err != nil {
			return [32]byte{}, ErrInvalid
		}
		paths = append(paths, name)
	}
	if !approvalCoverage(args, paths, nil) {
		return [32]byte{}, ErrInvalid
	}
	return digest, nil
}

func approvalPath(value Value, b Bounds) ([]string, error) {
	items, ok := value.(Arr)
	if !ok || len(items) == 0 || len(items) > b.PathSegments {
		return nil, ErrInvalid
	}
	path := make([]string, 0, len(items))
	for _, item := range items {
		name := approvalString(item)
		if len(name) == 0 || len(name) > b.KeyBytes {
			return nil, ErrInvalid
		}
		path = append(path, name)
	}
	return path, nil
}

func approvalCapMax(value Value, minimum int64) (*int64, error) {
	switch val := value.(type) {
	case Null:
		return nil, nil
	case Int:
		number := int64(val)
		if number >= minimum {
			return &number, nil
		}
	}
	return nil, ErrInvalid
}

func approvalCapPath(value Value, maximum *int64, b Bounds) ([]string, error) {
	_, absent := value.(Null)
	if absent && maximum == nil {
		return nil, nil
	}
	if absent || maximum == nil {
		return nil, ErrInvalid
	}
	return approvalPath(value, b)
}

func approvalDecodeCap(value Value, b Bounds) (*ApprovalCap, error) {
	if _, absent := value.(Null); absent {
		return nil, nil
	}
	fields := approvalMembers(value)
	if !approvalShape(fields, "window_seconds", "max_count", "sum_path", "max_sum",
		"distinct_path", "max_distinct", "release_on_final_result") {
		return nil, ErrInvalid
	}
	window, windowOK := fields["window_seconds"].(Int)
	release, releaseOK := fields["release_on_final_result"].(Bool)
	if !windowOK || window < 1 || !releaseOK {
		return nil, ErrInvalid
	}
	count, countErr := approvalCapMax(fields["max_count"], 1)
	sum, sumErr := approvalCapMax(fields["max_sum"], 0)
	distinct, distinctErr := approvalCapMax(fields["max_distinct"], 1)
	if countErr != nil || sumErr != nil || distinctErr != nil ||
		(count == nil && sum == nil && distinct == nil) {
		return nil, ErrInvalid
	}
	sumPath, sumPathErr := approvalCapPath(fields["sum_path"], sum, b)
	distinctPath, distinctPathErr := approvalCapPath(fields["distinct_path"], distinct, b)
	if sumPathErr != nil || distinctPathErr != nil {
		return nil, ErrInvalid
	}
	return &ApprovalCap{
		WindowSeconds: int64(window), MaxCount: count, MaxSum: sum, MaxDistinct: distinct,
		SumPath: sumPath, DistinctPath: distinctPath, ReleaseOnFinalResult: bool(release),
	}, nil
}

func approvalDecodeContext(value Value, b Bounds) (ApprovalDocumentContext, error) {
	fields := approvalMembers(value)
	if !approvalShape(fields, "domain", "environment", "realm", "application") {
		return ApprovalDocumentContext{}, ErrInvalid
	}
	var binding ApprovalDocumentContext
	for _, item := range []struct {
		name string
		into *string
	}{
		{"domain", &binding.Domain}, {"environment", &binding.Environment}, {"realm", &binding.Realm}, {"application", &binding.Application},
	} {
		*item.into = approvalString(fields[item.name])
		if !approvalIdentifier(*item.into, b.IdentifierBytes) {
			return ApprovalDocumentContext{}, ErrInvalid
		}
	}
	return binding, nil
}

func approvalDecodeEffects(value Value, terms ApprovalGrantTerms) ([]ApprovalEffect, error) {
	items, ok := value.(Arr)
	if !ok || len(items) != len(terms.Operations) {
		return nil, ErrInvalid
	}
	out := make([]ApprovalEffect, 0, len(items))
	for i, item := range items {
		entry := approvalMembers(item)
		name := approvalString(entry["operation"])
		if name != terms.Operations[i].Name {
			return nil, ErrInvalid
		}
		effect := ApprovalEffect{Operation: name}
		switch entry["kind"] {
		case Str("absent"):
			if !approvalShape(entry, "operation", "kind") {
				return nil, ErrInvalid
			}
		case Str("statement"):
			if !approvalShape(entry, "operation", "kind", "digest") {
				return nil, ErrInvalid
			}
			digest, err := approvalDigestValue(entry["digest"])
			if err != nil {
				return nil, ErrInvalid
			}
			effect.StatementDigest = digest
		default:
			return nil, ErrInvalid
		}
		out = append(out, effect)
	}
	return out, nil
}

// The caller's function selects the revision. The bytes never do.
func approvalDecodeDocument(raw []byte, revision Int, b Bounds) (ApprovalDocument, ApprovalGrantTerms, *[32]byte, error) {
	var doc ApprovalDocument
	var terms ApprovalGrantTerms
	var termsDigest *[32]byte
	members := []string{"v", "profile", "context", "requester", "initiator", "basis",
		"profile_revision", "grant", "effects", "form", "expires_at"}
	if revision == 2 {
		members = append(members, "terms_digest")
	}
	obj, err := approvalCanonical(raw, &b)
	f := approvalMembers(obj)
	if err != nil || !approvalShape(f, members...) || f["v"] != revision ||
		f["profile"] != Str(approvalDocumentProfile) {
		return doc, terms, nil, ErrInvalid
	}
	if revision == 2 {
		termsDigest, err = approvalDigestValue(f["terms_digest"])
		if err != nil {
			return doc, terms, nil, ErrInvalid
		}
	}
	doc.Context, err = approvalDecodeContext(f["context"], b)
	doc.Requester = approvalString(f["requester"])
	doc.ProfileRevision = approvalString(f["profile_revision"])
	expiry, expiryOK := f["expires_at"].(Int)
	if err != nil || !expiryOK || !approvalIdentifier(doc.Requester, b.IdentifierBytes) ||
		!approvalIdentifier(doc.ProfileRevision, b.IdentifierBytes) {
		return doc, terms, nil, ErrInvalid
	}
	doc.ExpiresAt = int64(expiry)
	if _, absent := f["initiator"].(Null); !absent {
		initiator := approvalString(f["initiator"])
		if !approvalIdentifier(initiator, b.IdentifierBytes) {
			return doc, terms, nil, ErrInvalid
		}
		doc.Initiator = &initiator
	}
	basis := approvalMembers(f["basis"])
	marker := "id"
	doc.BasisKind = approvalString(basis["kind"])
	switch doc.BasisKind {
	case "parent_grant":
	case "authority_profile":
		marker = "path"
	default:
		return doc, terms, nil, ErrInvalid
	}
	doc.BasisID = approvalString(basis[marker])
	if !approvalShape(basis, "kind", marker) || !approvalIdentifier(doc.BasisID, b.IdentifierBytes) {
		return doc, terms, nil, ErrInvalid
	}
	doc.Grant, err = JcsEncode(f["grant"], &b)
	if err != nil {
		return doc, terms, nil, ErrInvalid
	}
	_, terms, err = approvalPayload(doc.Grant, b)
	if err != nil {
		return doc, terms, nil, ErrInvalid
	}
	doc.Effects, err = approvalDecodeEffects(f["effects"], terms)
	if err != nil {
		return doc, terms, nil, ErrInvalid
	}
	form := approvalMembers(f["form"])
	doc.Form = approvalString(form["kind"])
	switch doc.Form {
	case "one_operation":
		if !approvalShape(form, "kind", "invocation") || !approvalSingleOperation(terms) || terms.ExpiresAt > doc.ExpiresAt {
			return doc, terms, nil, ErrInvalid
		}
		doc.Invocation, err = approvalDigestValue(form["invocation"])
	case "standing":
		if !approvalShape(form, "kind", "cap") {
			return doc, terms, nil, ErrInvalid
		}
		doc.Cap, err = approvalDecodeCap(form["cap"], b)
	default:
		return doc, terms, nil, ErrInvalid
	}
	if err != nil {
		return doc, terms, nil, ErrInvalid
	}
	return doc, terms, termsDigest, nil
}

// DecodeApprovalDocument decodes closed, canonical approval bytes.
func DecodeApprovalDocument(raw []byte, bounds *Bounds) (ApprovalDocument, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return ApprovalDocument{}, ErrInvalid
	}
	doc, _, _, err := approvalDecodeDocument(raw, 1, b)
	if err != nil {
		return ApprovalDocument{}, ErrInvalid
	}
	return doc, nil
}

// DecodeApprovalGrant returns the terms of the exact proposed grant.
func DecodeApprovalGrant(raw []byte, bounds *Bounds) (ApprovalGrantTerms, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return ApprovalGrantTerms{}, ErrInvalid
	}
	_, terms, _, err := approvalDecodeDocument(raw, 1, b)
	if err != nil {
		return ApprovalGrantTerms{}, ErrInvalid
	}
	return terms, nil
}

// ApprovalDocumentDigest hashes the exact canonical document.
func ApprovalDocumentDigest(raw []byte, bounds *Bounds) ([32]byte, error) {
	if _, err := DecodeApprovalDocument(raw, bounds); err != nil {
		return [32]byte{}, ErrInvalid
	}
	return approvalHash(approvalDocumentDomain, raw), nil
}

// ApprovalGrantSigningInput builds a standard issuer signing input with the unchanged payload.
func ApprovalGrantSigningInput(raw []byte, keyID string, bounds *Bounds) (SigningInput, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	doc, terms, _, err := approvalDecodeDocument(raw, 1, b)
	if err != nil {
		return SigningInput{}, ErrInvalid
	}
	return approvalSigningInput(doc, terms, keyID, b)
}

func approvalSigningInput(doc ApprovalDocument, terms ApprovalGrantTerms, keyID string, b Bounds) (SigningInput, error) {
	if !validKid(keyID, b.KidBytes) {
		return SigningInput{}, ErrInvalid
	}
	alg := "EdDSA"
	if terms.Version == 3 {
		alg = "ES256"
	}
	protected, err := JcsEncode(Obj{{"alg", Str(alg)}, {"kid", Str(keyID)}, {"typ", Str("ba+cap")}}, &b)
	if err != nil || len(protected) > b.DecodedSegmentBytes || (len(protected)*4+2)/3 > b.EncodedSegmentBytes {
		return SigningInput{}, ErrInvalid
	}
	msgLength := (len(protected)*4+2)/3 + 1 + (len(doc.Grant)*4+2)/3 + 1 + 86
	if msgLength > b.CompactBytes {
		return SigningInput{}, ErrInvalid
	}
	return SigningInput{Kind: KindGrant, Protected: protected, Payload: doc.Grant}, nil
}

func approvalMaybeInt(value *int64) Value {
	if value == nil {
		return Null{}
	}
	return Int(*value)
}

func approvalMaybePath(value []string, b Bounds) Value {
	if value == nil {
		return Null{}
	}
	if len(value) > b.PathSegments {
		return Null{}
	}
	path := make(Arr, len(value))
	for i, part := range value {
		path[i] = Str(part)
	}
	return path
}

func approvalCapJSON(cap *ApprovalCap, b Bounds) Value {
	if cap == nil {
		return Null{}
	}
	return Obj{
		{"window_seconds", Int(cap.WindowSeconds)}, {"max_count", approvalMaybeInt(cap.MaxCount)},
		{"sum_path", approvalMaybePath(cap.SumPath, b)}, {"max_sum", approvalMaybeInt(cap.MaxSum)},
		{"distinct_path", approvalMaybePath(cap.DistinctPath, b)}, {"max_distinct", approvalMaybeInt(cap.MaxDistinct)},
		{"release_on_final_result", Bool(cap.ReleaseOnFinalResult)},
	}
}

// EncodeApprovalDocument builds the canonical document over the unchanged grant.
func EncodeApprovalDocument(doc ApprovalDocument, bounds *Bounds) ([]byte, error) {
	return approvalEncodeDocument(doc, nil, 1, bounds)
}

func approvalEncodeDocument(doc ApprovalDocument, termsDigest *[32]byte, revision Int, bounds *Bounds) ([]byte, error) {
	b, err := resolveBounds(bounds)
	if err != nil {
		return nil, ErrInvalid
	}
	grant, terms, err := approvalPayload(doc.Grant, b)
	if err != nil || len(doc.Effects) != len(terms.Operations) {
		return nil, ErrInvalid
	}
	var form Obj
	switch doc.Form {
	case "standing":
		if doc.Invocation != nil || (doc.Cap != nil && (len(doc.Cap.SumPath) > b.PathSegments || len(doc.Cap.DistinctPath) > b.PathSegments)) {
			return nil, ErrInvalid
		}
		form = Obj{{"kind", Str(doc.Form)}, {"cap", approvalCapJSON(doc.Cap, b)}}
	case "one_operation":
		if doc.Cap != nil || doc.Invocation == nil {
			return nil, ErrInvalid
		}
		form = Obj{{"kind", Str(doc.Form)}, {"invocation", Str(Base64urlEncode(doc.Invocation[:]))}}
	default:
		return nil, ErrInvalid
	}
	var initiator Value = Null{}
	if doc.Initiator != nil {
		initiator = Str(*doc.Initiator)
	}
	basisMember := "id"
	if doc.BasisKind == "authority_profile" {
		basisMember = "path"
	}
	effects := make(Arr, 0, len(doc.Effects))
	for _, entry := range doc.Effects {
		effect := Obj{{"operation", Str(entry.Operation)}}
		if entry.StatementDigest == nil {
			effect = append(effect, Member{"kind", Str("absent")})
		} else {
			effect = append(effect, Member{"kind", Str("statement")}, Member{"digest", Str(Base64urlEncode(entry.StatementDigest[:]))})
		}
		effects = append(effects, effect)
	}
	fields := Obj{
		{"v", revision}, {"profile", Str(approvalDocumentProfile)},
		{"context", Obj{
			{"domain", Str(doc.Context.Domain)}, {"environment", Str(doc.Context.Environment)},
			{"realm", Str(doc.Context.Realm)}, {"application", Str(doc.Context.Application)},
		}},
		{"requester", Str(doc.Requester)}, {"initiator", initiator},
		{"basis", Obj{{"kind", Str(doc.BasisKind)}, {basisMember, Str(doc.BasisID)}}},
		{"profile_revision", Str(doc.ProfileRevision)}, {"grant", grant}, {"effects", effects},
		{"form", form}, {"expires_at", Int(doc.ExpiresAt)},
	}
	if termsDigest != nil {
		fields = append(fields, Member{"terms_digest", Str(Base64urlEncode(termsDigest[:]))})
	}
	raw, err := JcsEncode(fields, &b)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, _, _, err := approvalDecodeDocument(raw, revision, b); err != nil {
		return nil, ErrInvalid
	}
	return raw, nil
}
