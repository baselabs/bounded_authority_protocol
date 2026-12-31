package verifier

import (
	"bytes"
	"crypto/sha256"
)

const WithdrawalListFormat = "io.bounded-authority/withdrawal-list"

// DelegatedGrant binds an attenuated child grant to its exact parent bytes.
type DelegatedGrant struct {
	ParentCompact   string
	SignerPublicKey []byte
	Grant           Grant
	Depth           int64
	Offline         *OfflineLimits
}

// DelegatedGrantDecoded carries parsed child grant claims without evaluated trust.
type DelegatedGrantDecoded struct {
	Grant           GrantDecoded
	ParentDigest    [32]byte
	SignerPublicKey []byte
	Depth           int64
	Limits          *OfflineLimits
}

// String returns the fixed redacted diagnostic for DelegatedGrantDecoded.
func (DelegatedGrantDecoded) String() string { return "DelegatedGrantDecoded(<redacted>)" }

// GoString returns the fixed redacted diagnostic for DelegatedGrantDecoded.
func (DelegatedGrantDecoded) GoString() string { return "DelegatedGrantDecoded(<redacted>)" }

// DelegationChain contains raw grant and withdrawal evidence for a delegation path.
type DelegationChain struct {
	Grants              []string
	WithdrawalAssertion string
	WithdrawalContent   []byte
}

// ExpectedDelegation supplies already-trusted root keys, expected context, time, and bounds.
type ExpectedDelegation struct {
	RootKeys                                    HistoricalKeyChain
	Issuer, Audience                            string
	MaxDepth                                    int
	MaxWithdrawalAge, EvaluationTime, ClockSkew int64
	Bounds                                      *Bounds
}

// ExpectedDelegationLeaf supplies the expected holder request at the end of a delegation path.
type ExpectedDelegationLeaf struct {
	Method, TargetURI, InvocationID, Operation string
	CastArguments                              Value
	ProofMaxAge                                int64
	Nonce                                      NonceMode
}

// DelegationChainFacts contains verified path bindings without an authorization decision.
type DelegationChainFacts struct {
	Version                              int
	RootDigest, LeafDigest               [32]byte
	Issuer                               string
	RootKeyFingerprint, HolderThumbprint [32]byte
	MatchedAudience                      string
	Depth                                int
	WithdrawalDigest                     [32]byte
	WithdrawalIssuedAt                   int64
	OfflineWindowEnd                     *int64
	Authorization                        Authorization
	OfflinePath                          []OfflinePathEntry
}

// String returns the fixed redacted diagnostic for DelegationChainFacts.
func (DelegationChainFacts) String() string { return "DelegationChainFacts(<redacted>)" }

// GoString returns the fixed redacted diagnostic for DelegationChainFacts.
func (DelegationChainFacts) GoString() string { return "DelegationChainFacts(<redacted>)" }

// DelegationEnvelopeFacts combines the verified delegation path and holder request facts.
type DelegationEnvelopeFacts struct {
	Chain    DelegationChainFacts
	Envelope EnvelopeFacts
}

func delegationField(o Obj, name string) Value {
	for _, m := range o {
		if m.Key == name {
			return m.Val
		}
	}
	return nil
}
func delegationObject(v Value) (Obj, error) {
	o, ok := v.(Obj)
	if !ok {
		return nil, ErrInvalid
	}
	return o, nil
}
func delegatedGrantParts(parts compactParts, b Bounds) (compactParts, DelegatedGrantDecoded, error) {
	fail := func() (compactParts, DelegatedGrantDecoded, error) {
		return compactParts{}, DelegatedGrantDecoded{}, ErrInvalid
	}
	hv, e := JsonDecode(parts.Protected, &b)
	if e != nil {
		return fail()
	}
	h, e := delegationObject(hv)
	if e != nil || len(h) != 3 || delegationField(h, "alg") != Str("EdDSA") || delegationField(h, "typ") != Str("ba+cap-delegated") {
		return fail()
	}
	hc, e := JcsEncode(h, &b)
	if e != nil || !bytes.Equal(hc, parts.Protected) {
		return fail()
	}
	jb, e := JcsEncode(delegationField(h, "jwk"), &b)
	if e != nil {
		return fail()
	}
	public, e := JwkDecodePublic(jb, &b)
	if e != nil {
		return fail()
	}
	kid, e := JwkThumbprint(jb, &b)
	if e != nil {
		return fail()
	}
	pv, e := JsonDecode(parts.Payload, &b)
	if e != nil {
		return fail()
	}
	p, e := delegationObject(pv)
	if e != nil || len(p) < 11 || len(p) > 12 {
		return fail()
	}
	pc, e := JcsEncode(p, &b)
	if e != nil || !bytes.Equal(pc, parts.Payload) {
		return fail()
	}
	parent, ok := delegationField(p, "ba_dlg").(Str)
	if !ok {
		return fail()
	}
	pd, e := Base64urlDecode(string(parent))
	if e != nil || len(pd) != 32 || bytes.Equal(pd, make([]byte, 32)) {
		return fail()
	}
	depth, ok := delegationField(p, "ba_depth").(Int)
	if !ok || depth < 0 || depth > 16 {
		return fail()
	}
	standard := Obj{}
	var offline Value
	for _, m := range p {
		switch m.Key {
		case "ba_dlg", "ba_depth":
		case "ba_offline":
			offline = m.Val
		default:
			standard = append(standard, m)
		}
	}
	normalized := parts
	normalized.Protected, e = JcsEncode(Obj{{"alg", Str("EdDSA")}, {"kid", Str(kid)}, {"typ", Str("ba+cap")}}, &b)
	if e != nil {
		return fail()
	}
	normalized.Payload, e = JcsEncode(standard, &b)
	if e != nil {
		return fail()
	}
	var limits *OfflineLimits
	if offline != nil {
		oh := Obj{{"alg", Str("EdDSA")}, {"kid", Str(kid)}, {"typ", Str("ba+cap-offline")}}
		temp := normalized
		temp.Protected, e = JcsEncode(oh, &b)
		if e != nil {
			return fail()
		}
		temp.Payload, e = JcsEncode(append(standard, Member{"ba_offline", offline}), &b)
		if e != nil {
			return fail()
		}
		var l OfflineLimits
		normalized, l, e = offlineGrantParts(temp, b)
		if e != nil {
			return fail()
		}
		limits = &l
	}
	g, e := successor.DecodeGrant(Base64urlEncode(normalized.Protected)+"."+Base64urlEncode(normalized.Payload)+"."+Base64urlEncode(parts.Signature), &b)
	if e != nil {
		return fail()
	}
	var digest [32]byte
	copy(digest[:], pd)
	return normalized, DelegatedGrantDecoded{g, digest, public, int64(depth), limits}, nil
}

// DecodeDelegatedGrant parses the closed delegated-grant profile without evaluating trust.
func DecodeDelegatedGrant(wire string, limits *Bounds) (d DelegatedGrantDecoded, err error) {
	defer closedResult(&err)
	b, e := resolveBounds(limits)
	if e != nil {
		return d, ErrInvalid
	}
	p, e := splitCompact(wire, b)
	if e != nil {
		return d, ErrInvalid
	}
	_, d, e = delegatedGrantParts(p, b)
	return d, e
}

// DelegatedGrantSigningInput produces canonical delegated-grant bytes for a caller-owned signer.
func DelegatedGrantSigningInput(g DelegatedGrant, limits *Bounds) (si SigningInput, err error) {
	defer closedResult(&err)
	b, e := resolveBounds(limits)
	if e != nil || g.Depth < 0 || g.Depth > 16 || scanCompact(g.ParentCompact, b) != nil {
		return si, ErrInvalid
	}
	jb, e := JwkEncodePublic(g.SignerPublicKey, &b)
	if e != nil {
		return si, ErrInvalid
	}
	kid, e := JwkThumbprint(jb, &b)
	if e != nil {
		return si, ErrInvalid
	}
	g.Grant.KeyID = kid
	var source SigningInput
	if g.Offline == nil {
		source, e = successor.GrantSigningInput(g.Grant, &b)
	} else {
		source, e = OfflineGrantSigningInput(OfflineGrantInput{g.Grant, *g.Offline}, &b)
	}
	if e != nil {
		return si, ErrInvalid
	}
	pv, e := JsonDecode(source.Payload, &b)
	if e != nil {
		return si, ErrInvalid
	}
	p, ok := pv.(Obj)
	if !ok {
		return si, ErrInvalid
	}
	jv, e := JsonDecode(jb, &b)
	if e != nil {
		return si, ErrInvalid
	}
	h, e := JcsEncode(Obj{{"alg", Str("EdDSA")}, {"jwk", jv}, {"typ", Str("ba+cap-delegated")}}, &b)
	if e != nil {
		return si, ErrInvalid
	}
	d := sha256.Sum256([]byte(g.ParentCompact))
	p = append(p, Member{"ba_dlg", Str(Base64urlEncode(d[:]))}, Member{"ba_depth", Int(g.Depth)})
	pb, e := JcsEncode(p, &b)
	if e != nil || len(h) > b.DecodedSegmentBytes || len(pb) > b.DecodedSegmentBytes || len(Base64urlEncode(h)) > b.EncodedSegmentBytes || len(Base64urlEncode(pb)) > b.EncodedSegmentBytes || len(Base64urlEncode(h))+len(Base64urlEncode(pb))+88 > b.CompactBytes {
		return si, ErrInvalid
	}
	return SigningInput{Kind: "delegated_grant", Protected: h, Payload: pb}, nil
}

// AssembleDelegatedGrant assembles canonical delegated-grant bytes and a conforming signature.
func AssembleDelegatedGrant(si SigningInput, sig []byte, limits *Bounds) (string, error) {
	b, e := resolveBounds(limits)
	if e != nil || si.Kind != "delegated_grant" || !signatureGate(sig) {
		return "", ErrInvalid
	}
	wire := Base64urlEncode(si.Protected) + "." + Base64urlEncode(si.Payload) + "." + Base64urlEncode(sig)
	if _, e = DecodeDelegatedGrant(wire, &b); e != nil {
		return "", ErrInvalid
	}
	return wire, nil
}

// WithdrawalContent encodes the closed sorted withdrawal list for one root grant.
func WithdrawalContent(root [32]byte, withdrawn [][32]byte, limits *Bounds) ([]byte, error) {
	b, e := resolveBounds(limits)
	if e != nil || len(withdrawn) > b.ContentBytes/32-1 {
		return nil, ErrInvalid
	}
	raw := append([]byte{}, root[:]...)
	for i, d := range withdrawn {
		if i > 0 && bytes.Compare(withdrawn[i-1][:], d[:]) >= 0 {
			return nil, ErrInvalid
		}
		raw = append(raw, d[:]...)
	}
	return raw, nil
}
func delegationRoot(wire string, b Bounds) (GrantDecoded, *OfflineLimits, error) {
	g, e := successor.DecodeGrant(wire, &b)
	if e == nil {
		return g, nil, nil
	}
	o, e := DecodeOfflineGrant(wire, &b)
	if e != nil {
		return g, nil, ErrInvalid
	}
	return o.Grant, &o.Limits, nil
}
func delegationSignature(wire string, key []byte, b Bounds) error {
	p, e := splitCompact(wire, b)
	if e != nil {
		return ErrInvalid
	}
	return verifyEd25519(key, []byte(p.ProtectedSeg+"."+p.PayloadSeg), p.Signature)
}
func delegationOperations(wire string, b Bounds) (map[string][]Value, error) {
	p, e := splitCompact(wire, b)
	if e != nil {
		return nil, ErrInvalid
	}
	v, e := JsonDecode(p.Payload, &b)
	if e != nil {
		return nil, ErrInvalid
	}
	o, ok := v.(Obj)
	if !ok {
		return nil, ErrInvalid
	}
	ops, ok := delegationField(o, "operations").(Arr)
	if !ok {
		return nil, ErrInvalid
	}
	out := map[string][]Value{}
	for _, v := range ops {
		o, ok := v.(Obj)
		if !ok {
			return nil, ErrInvalid
		}
		name, ok := delegationField(o, "name").(Str)
		if !ok {
			return nil, ErrInvalid
		}
		sels, ok := delegationField(o, "selectors").(Arr)
		if !ok {
			return nil, ErrInvalid
		}
		out[string(name)] = append([]Value{}, sels...)
	}
	return out, nil
}

// CheckDelegationChain verifies every delegation link and the signed withdrawal evidence.
func CheckDelegationChain(chain DelegationChain, e ExpectedDelegation) (f DelegationChainFacts, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(e.Bounds)
	if err != nil || e.MaxDepth < 1 || e.MaxDepth > 16 || e.MaxWithdrawalAge < 1 || e.MaxWithdrawalAge > int64(b.IntegerMagnitude) || len(chain.Grants) < 2 || len(chain.Grants)-1 > e.MaxDepth {
		return f, ErrInvalid
	}
	if !validateBudgetAssertionExpected(BudgetAssertionExpected{RootKeys: e.RootKeys, Issuer: e.Issuer, Audience: e.Audience, MinSeq: 1, Now: e.EvaluationTime, Bounds: &b}, b) {
		return f, ErrInvalid
	}
	root := chain.Grants[0]
	parent, limits, err := delegationRoot(root, b)
	if err != nil {
		return f, ErrInvalid
	}
	key, err := budgetRootKey(e.RootKeys, parent.KeyID)
	if err != nil || parent.IssuedAt < key.ValidFrom || (!key.ValidBeforeUnbounded && parent.IssuedAt >= key.ValidBefore) {
		return f, ErrInvalid
	}
	var offlinePath []OfflinePathEntry
	if limits != nil {
		offlinePath = append(offlinePath, OfflinePathEntry{sha256.Sum256([]byte(root)), limits.Count, limits.Value})
	}
	mode := "standard"
	if limits != nil {
		mode = "offline"
	}
	_, _, err = successor.verifyGrantProfileCore(root, TrustedIssuer{key.KeyID, key.PublicKey}, ExpectedGrant{Issuer: e.Issuer, Audience: parent.Audiences[0], EvaluationTime: e.EvaluationTime, ClockSkew: e.ClockSkew, Bounds: &b}, b, mode)
	if err != nil {
		return f, ErrInvalid
	}
	fresh := e.MaxWithdrawalAge
	if limits != nil && limits.Freshness < fresh {
		fresh = limits.Freshness
	}
	depth := int64(e.MaxDepth)
	parentWire := root
	for _, wire := range chain.Grants[1:] {
		child, err := DecodeDelegatedGrant(wire, &b)
		if err != nil {
			return f, ErrInvalid
		}
		thumb, err := PublicKeyThumbprintRaw(child.SignerPublicKey, &b)
		if err != nil || child.ParentDigest != sha256.Sum256([]byte(parentWire)) || thumb != parent.HolderThumbprint || delegationSignature(wire, child.SignerPublicKey, b) != nil {
			return f, ErrInvalid
		}
		for _, k := range e.RootKeys {
			if bytes.Equal(k.PublicKey, child.SignerPublicKey) {
				return f, ErrInvalid
			}
		}
		g := child.Grant
		if g.NotBefore < parent.NotBefore || g.ExpiresAt > parent.ExpiresAt || child.Depth > depth-1 {
			return f, ErrInvalid
		}
		for _, a := range g.Audiences {
			found := false
			for _, p := range parent.Audiences {
				if a == p {
					found = true
				}
			}
			if !found {
				return f, ErrInvalid
			}
		}
		po, err := delegationOperations(parentWire, b)
		if err != nil {
			return f, ErrInvalid
		}
		co, err := delegationOperations(wire, b)
		if err != nil {
			return f, ErrInvalid
		}
		for name, sels := range co {
			required, ok := po[name]
			if !ok {
				return f, ErrInvalid
			}
			for _, r := range required {
				found := false
				for _, s := range sels {
					if semanticEqual(r, s) {
						found = true
					}
				}
				if !found {
					return f, ErrInvalid
				}
			}
		}
		if child.Limits != nil {
			c := child.Limits
			if limits == nil || c.Count > limits.Count || c.Value > limits.Value || c.WindowEnd > limits.WindowEnd || c.Freshness > limits.Freshness || c.Currency != limits.Currency {
				return f, ErrInvalid
			}
			if c.Freshness < fresh {
				fresh = c.Freshness
			}
		}
		if child.Limits != nil {
			offlinePath = append(offlinePath, OfflinePathEntry{sha256.Sum256([]byte(wire)), child.Limits.Count, child.Limits.Value})
		}
		parentWire, parent, limits, depth = wire, g, child.Limits, child.Depth
	}
	found := false
	for _, a := range parent.Audiences {
		if a == e.Audience {
			found = true
		}
	}
	if !found || parent.Issuer != e.Issuer || parent.IssuedAt > e.EvaluationTime+e.ClockSkew || parent.NotBefore > e.EvaluationTime+e.ClockSkew || parent.ExpiresAt <= e.EvaluationTime-e.ClockSkew {
		return f, ErrInvalid
	}
	raw := chain.WithdrawalContent
	if len(raw) < 32 || len(raw)%32 != 0 || len(raw) > b.ContentBytes {
		return f, ErrInvalid
	}
	rd := sha256.Sum256([]byte(root))
	var declared [32]byte
	copy(declared[:], raw[:32])
	if declared != rd {
		return f, ErrInvalid
	}
	withdrawn := [][32]byte{}
	for i := 32; i < len(raw); i += 32 {
		var d [32]byte
		copy(d[:], raw[i:i+32])
		withdrawn = append(withdrawn, d)
	}
	canonical, err := WithdrawalContent(rd, withdrawn, &b)
	if err != nil || !bytes.Equal(canonical, raw) {
		return f, ErrInvalid
	}
	assertion, err := DecodeContentAssertion(chain.WithdrawalAssertion, &b)
	if err != nil {
		return f, ErrInvalid
	}
	attestor, err := budgetRootKey(e.RootKeys, assertion.AttestorKeyID())
	if err != nil {
		return f, ErrInvalid
	}
	cd, err := ContentDigest(raw, &b)
	if err != nil {
		return f, ErrInvalid
	}
	_, err = VerifyContentAssertion(chain.WithdrawalAssertion, ExpectedContentAssertion{Attestor: attestor, Issuer: e.Issuer, Audience: e.Audience, Subject: Base64urlEncode(rd[:]), Profile: WithdrawalListFormat, ProfileDigest: sha256.Sum256([]byte(WithdrawalListFormat)), ContentDigest: cd, Now: e.EvaluationTime, Bounds: &b})
	if err != nil || e.EvaluationTime-assertion.Iat() > fresh {
		return f, ErrInvalid
	}
	for _, g := range chain.Grants {
		d := sha256.Sum256([]byte(g))
		for _, w := range withdrawn {
			if d == w {
				return f, ErrInvalid
			}
		}
	}
	fp, err := PublicKeyThumbprintRaw(key.PublicKey, &b)
	if err != nil {
		return f, ErrInvalid
	}
	var win *int64
	if limits != nil {
		v := limits.WindowEnd
		win = &v
	}
	if limits == nil {
		offlinePath = nil
	}
	return DelegationChainFacts{2, rd, sha256.Sum256([]byte(parentWire)), e.Issuer, fp, parent.HolderThumbprint, e.Audience, len(chain.Grants) - 1, cd, assertion.Iat(), win, AuthorizationNotEvaluated, offlinePath}, nil
}

// CheckDelegationEnvelope verifies the delegation path and its bound holder request.
func CheckDelegationEnvelope(chain DelegationChain, proof string, e ExpectedDelegation, leaf ExpectedDelegationLeaf) (DelegationEnvelopeFacts, error) {
	f, err := CheckDelegationChain(chain, e)
	if err != nil {
		return DelegationEnvelopeFacts{}, ErrInvalid
	}
	wire := chain.Grants[len(chain.Grants)-1]
	g, err := DecodeDelegatedGrant(wire, e.Bounds)
	if err != nil {
		return DelegationEnvelopeFacts{}, ErrInvalid
	}
	envelope, err := successor.checkEnvelopeProfileFor(Credentials{wire, proof}, ExpectedRequest{TrustedIssuer: TrustedIssuer{g.Grant.KeyID, g.SignerPublicKey}, Issuer: e.Issuer, Audience: e.Audience, EvaluationTime: e.EvaluationTime, ClockSkew: e.ClockSkew, Method: leaf.Method, TargetURI: leaf.TargetURI, InvocationID: leaf.InvocationID, Operation: leaf.Operation, CastArguments: leaf.CastArguments, ProofMaxAge: leaf.ProofMaxAge, Nonce: leaf.Nonce, Bounds: e.Bounds}, proofProfileStandard, nil, "delegated")
	if err != nil {
		return DelegationEnvelopeFacts{}, ErrInvalid
	}
	return DelegationEnvelopeFacts{f, envelope}, nil
}

// String returns the fixed redacted diagnostic for DelegationEnvelopeFacts.
func (DelegationEnvelopeFacts) String() string { return "DelegationEnvelopeFacts(<redacted>)" }

// GoString returns the fixed redacted diagnostic for DelegationEnvelopeFacts.
func (DelegationEnvelopeFacts) GoString() string { return "DelegationEnvelopeFacts(<redacted>)" }
