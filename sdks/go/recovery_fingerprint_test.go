package verifier

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
)

// These compile-time assignments pin the ruled API types; Go's static signatures
// and fixed arrays prevent wrong-type/extra-field/31-byte/33-byte API values.
var _ func(RecoveryMembers, *Bounds) ([32]byte, error) = RecoveryFingerprint
var _ func(ArtifactFacts, RecoveryContext, *Bounds) ([32]byte, error) = RecoveryFingerprintForFacts

type recoveryArrival struct {
	credentials                Credentials
	expected                   ExpectedArtifact
	proof                      DetachedArtifactProof
	issuerSecret, holderSecret ed25519.PrivateKey
}

func recoveryArrivalFor(t *testing.T, args Value) recoveryArrival {
	t.Helper()
	c, e, p, issuerSecret, holderSecret := artifactFixture(t)
	// Both audiences and operations are actually granted, so changing a receiver
	// or operation below reaches successful real verification rather than denial.
	c.Grant = artifactReplace(t, c.Grant, false, "aud", Arr{Str("receiver"), Str("receiver-other")}, issuerSecret)
	operation := func(name string) Value {
		return Obj{{Key: "name", Val: Str(name)}, {Key: "selectors", Val: Arr{Obj{{Key: "kind", Val: Str("all")}}}}}
	}
	c.Grant = artifactReplace(t, c.Grant, false, "operations", Arr{operation("ingest"), operation("ingest-other")}, issuerSecret)
	p.CastArguments, e.CastArguments = args, args
	a := recoveryArrival{c, e, p, issuerSecret, holderSecret}
	a.sign(t)
	return a
}

func (a *recoveryArrival) sign(t *testing.T) {
	t.Helper()
	a.proof.GrantCompact = a.credentials.Grant
	input, err := DetachedArtifactProofSigningInput(a.proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(a.holderSecret, signingInputMessage(input))
	a.credentials.Proof, err = AssembleDetachedArtifactCompact(input, signature, nil)
	if err != nil {
		t.Fatal(err)
	}
}

func (a recoveryArrival) members(c RecoveryContext) RecoveryMembers {
	// Service inputs come from independent expected context and exact raw grant,
	// not by copying a verifier's facts or reimplementing recovery framing.
	return RecoveryMembers{
		AuthorityScope: c.AuthorityScope, CallerIdentity: c.CallerIdentity,
		InvocationID:   a.expected.InvocationID,
		GrantHash:      sha256.Sum256([]byte(a.credentials.Grant)),
		ArtifactDigest: a.expected.ArtifactDigest, ArtifactFormat: a.expected.ArtifactFormat,
		Operation: a.expected.Operation, CastArguments: c.CastArguments,
	}
}

func recoveryContextFor(a recoveryArrival) RecoveryContext {
	return RecoveryContext{AuthorityScope: "authority", CallerIdentity: "caller", CastArguments: a.expected.CastArguments}
}

func recoveryBoth(t *testing.T, a recoveryArrival, c RecoveryContext, b *Bounds) ([32]byte, ArtifactFacts) {
	t.Helper()
	// Service computation occurs before verifying this arrival.
	service, err := RecoveryFingerprint(a.members(c), b)
	if err != nil {
		t.Fatalf("members: %v", err)
	}
	facts, err := CheckDetachedArtifactEnvelope(a.credentials, a.expected)
	if err != nil {
		t.Fatalf("real envelope: %v", err)
	}
	host, err := RecoveryFingerprintForFacts(facts, c, b)
	if err != nil {
		t.Fatalf("facts: %v", err)
	}
	if service != host {
		t.Fatal("service/host fingerprint mismatch")
	}
	if service == ([32]byte{}) {
		t.Fatal("unexpected zero test digest")
	}
	return service, facts
}

func recoveryInvalidMembers(t *testing.T, m RecoveryMembers, b *Bounds) {
	t.Helper()
	if got, err := RecoveryFingerprint(m, b); err != ErrInvalid || got != ([32]byte{}) {
		t.Fatalf("members refusal: got %x, err %v", got, err)
	}
}
func recoveryInvalidFacts(t *testing.T, f ArtifactFacts, c RecoveryContext, b *Bounds) {
	t.Helper()
	if got, err := RecoveryFingerprintForFacts(f, c, b); err != ErrInvalid || got != ([32]byte{}) {
		t.Fatalf("facts refusal: got %x, err %v", got, err)
	}
}

func TestRecoveryClosedTypes(t *testing.T) {
	for _, tc := range []struct {
		value  any
		fields []string
	}{
		{RecoveryMembers{}, []string{"AuthorityScope", "CallerIdentity", "InvocationID", "GrantHash", "ArtifactDigest", "ArtifactFormat", "Operation", "CastArguments"}},
		{RecoveryContext{}, []string{"AuthorityScope", "CallerIdentity", "CastArguments"}},
	} {
		typ := reflect.TypeOf(tc.value)
		if typ.NumField() != len(tc.fields) {
			t.Fatalf("%s field count", typ.Name())
		}
		for _, field := range tc.fields {
			if _, ok := typ.FieldByName(field); !ok {
				t.Fatalf("%s missing %s", typ.Name(), field)
			}
		}
	}
	for _, field := range []string{"GrantHash", "ArtifactDigest"} {
		f, _ := reflect.TypeOf(RecoveryMembers{}).FieldByName(field)
		if f.Type != reflect.TypeOf([32]byte{}) {
			t.Fatalf("%s lost fixed width", field)
		}
	}
	recoveryInvalidMembers(t, RecoveryMembers{}, nil)
}

func TestRecoveryServiceFactsGeneratedRealArrivals(t *testing.T) {
	for i := 0; i < 32; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			args := Obj{
				{Key: "amount", Val: Int(i)},
				{Key: "typed", Val: Arr{Null{}, Bool(i%2 == 0), Float(float64(i)), Str(fmt.Sprintf("record-%d", i))}},
				{Key: "nested", Val: Obj{{Key: "value", Val: Str("actual received work")}}},
			}
			a := recoveryArrivalFor(t, args)
			c := recoveryContextFor(a)
			c.AuthorityScope, c.CallerIdentity = fmt.Sprintf("scope-%d", i), fmt.Sprintf("caller-%d", i)
			first, _ := recoveryBoth(t, a, c, nil)
			again, _ := recoveryBoth(t, a, c, nil)
			if first != again {
				t.Fatal("nondeterministic fingerprint")
			}
		})
	}
}

func TestRecoveryEveryMemberSensitivityWithRealVerification(t *testing.T) {
	base := recoveryArrivalFor(t, Obj{{Key: "amount", Val: Int(3)}})
	baseContext := recoveryContextFor(base)
	want, _ := recoveryBoth(t, base, baseContext, nil)
	cases := []struct {
		name   string
		change func(*recoveryArrival, *RecoveryContext)
	}{
		{"scope", func(_ *recoveryArrival, c *RecoveryContext) { c.AuthorityScope = "other-authority" }},
		{"caller", func(_ *recoveryArrival, c *RecoveryContext) { c.CallerIdentity = "other-caller" }},
		{"invocation", func(a *recoveryArrival, _ *RecoveryContext) {
			a.proof.InvocationID = "550e8400-e29b-41d4-a716-446655440001"
			a.expected.InvocationID = a.proof.InvocationID
		}},
		{"grant", func(a *recoveryArrival, _ *RecoveryContext) {
			a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, "jti", Str("reissued-grant"), a.issuerSecret)
		}},
		{"artifact", func(a *recoveryArrival, _ *RecoveryContext) {
			digest, err := ArtifactDigest([]byte("different actually received artifact"), nil)
			if err != nil {
				t.Fatal(err)
			}
			a.proof.ArtifactDigest, a.expected.ArtifactDigest = digest, digest
		}},
		{"format", func(a *recoveryArrival, _ *RecoveryContext) {
			a.proof.ArtifactFormat, a.expected.ArtifactFormat = "alternate-message", "alternate-message"
		}},
		{"operation", func(a *recoveryArrival, _ *RecoveryContext) {
			a.proof.Operation, a.expected.Operation = "ingest-other", "ingest-other"
		}},
		{"arguments", func(a *recoveryArrival, c *RecoveryContext) {
			args := Obj{{Key: "amount", Val: Int(4)}}
			a.proof.CastArguments, a.expected.CastArguments, c.CastArguments = args, args, args
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, c := base, baseContext
			tc.change(&a, &c)
			a.sign(t)
			got, facts := recoveryBoth(t, a, c, nil)
			if got == want {
				t.Fatal("changed member omitted")
			}
			if tc.name == "grant" && facts.GrantHash == sha256.Sum256([]byte(base.credentials.Grant)) {
				t.Fatal("reissue did not change actual grant bytes")
			}
		})
	}
}

func TestRecoveryRealResigningAndAudienceInvariance(t *testing.T) {
	a := recoveryArrivalFor(t, Int(7))
	c := recoveryContextFor(a)
	want, _ := recoveryBoth(t, a, c, nil)
	cases := []struct {
		name   string
		change func(*recoveryArrival)
	}{
		{"nonce", func(x *recoveryArrival) {
			x.proof.HasNonce, x.proof.Nonce = true, "fresh-challenge"
			x.expected.Nonce = NonceRequired(x.proof.Nonce)
		}},
		{"proof-id", func(x *recoveryArrival) { x.proof.ProofID = "fresh-proof" }},
		{"proof-time", func(x *recoveryArrival) { x.proof.IssuedAt, x.expected.EvaluationTime = 1001, 1001 }},
		{"audience", func(x *recoveryArrival) { x.expected.Audience = "receiver-other" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := a
			tc.change(&x)
			x.sign(t)
			got, _ := recoveryBoth(t, x, c, nil)
			if got != want {
				t.Fatal("excluded transport/receiver member included")
			}
			if tc.name != "audience" {
				if x.credentials.Proof == a.credentials.Proof {
					t.Fatal("positive control did not actually re-sign different proof bytes")
				}
				if strings.Split(x.credentials.Proof, ".")[2] == strings.Split(a.credentials.Proof, ".")[2] {
					t.Fatal("positive control did not change the real signature")
				}
			}
		})
	}
	// A holder key cannot actually change under the same grant hash. Exercise
	// the ruled facts-value exclusion using a thumbprint from another genuinely
	// verified arrival; this asserts no provenance for the constructed value.
	_, facts := recoveryBoth(t, a, c, nil)
	other := recoveryArrivalFor(t, Int(7))
	_, otherFacts := recoveryBoth(t, other, recoveryContextFor(other), nil)
	if otherFacts.HolderThumbprint == facts.HolderThumbprint {
		t.Fatal("distinct real holder control")
	}
	facts.HolderThumbprint = otherFacts.HolderThumbprint
	got, err := RecoveryFingerprintForFacts(facts, c, nil)
	if err != nil || got != want {
		t.Fatal("excluded holder thumbprint included")
	}
}

func TestRecoveryArgumentTagsZeroAndObjectOrder(t *testing.T) {
	pairs := []struct {
		name        string
		left, right Value
		equal       bool
	}{
		{"integer-float", Int(1), Float(1), false},
		{"negative-zero", Float(math.Copysign(0, -1)), Float(0), true},
		{"object-order", Obj{{Key: "z", Val: Int(1)}, {Key: "a", Val: Float(2)}}, Obj{{Key: "a", Val: Float(2)}, {Key: "z", Val: Int(1)}}, true},
		{"nested-object-order", Arr{Obj{{Key: "z", Val: Bool(true)}, {Key: "a", Val: Null{}}}}, Arr{Obj{{Key: "a", Val: Null{}}, {Key: "z", Val: Bool(true)}}}, true},
		{"array-order", Arr{Int(1), Int(2)}, Arr{Int(2), Int(1)}, false},
	}
	for _, tc := range pairs {
		t.Run(tc.name, func(t *testing.T) {
			a := recoveryArrivalFor(t, tc.left)
			left, _ := recoveryBoth(t, a, recoveryContextFor(a), nil)
			b := a
			b.proof.CastArguments, b.expected.CastArguments = tc.right, tc.right
			b.sign(t)
			right, _ := recoveryBoth(t, b, recoveryContextFor(b), nil)
			if (left == right) != tc.equal {
				t.Fatal("argument identity law")
			}
		})
	}
}

func TestRecoveryIdentifiersAndFraming(t *testing.T) {
	a := recoveryArrivalFor(t, Int(1))
	c := recoveryContextFor(a)
	_, facts := recoveryBoth(t, a, c, nil)
	valid := []string{"x", "urn:example:scope", "opaque\x00identifier", strings.Repeat("x", 512), strings.Repeat("é", 256), " scope ", "é", "e\u0301"}
	invalid := []string{"", "scope:a b", "1bad:value", ":missing", "https://example.test/%zz", strings.Repeat("x", 513), strings.Repeat("é", 257), string([]byte{0xff}), "a" + string([]byte{0xc0, 0x80})}
	for _, field := range []string{"scope", "caller"} {
		for i, value := range valid {
			t.Run(fmt.Sprintf("%s-valid-%d", field, i), func(t *testing.T) {
				x := c
				if field == "scope" {
					x.AuthorityScope = value
				} else {
					x.CallerIdentity = value
				}
				recoveryBoth(t, a, x, nil)
			})
		}
		for i, value := range invalid {
			t.Run(fmt.Sprintf("%s-invalid-%d", field, i), func(t *testing.T) {
				x := c
				if field == "scope" {
					x.AuthorityScope = value
				} else {
					x.CallerIdentity = value
				}
				recoveryInvalidMembers(t, a.members(x), nil)
				recoveryInvalidFacts(t, facts, x, nil)
			})
		}
	}
	for _, pair := range [][4]string{
		{"a", "bc", "ab", "c"}, {"ab\x00", "c", "ab", "\x00c"},
		{"scope", "caller", "Scope", "caller"}, {"scope", "caller", "scope ", "caller"},
		{"é", "caller", "e\u0301", "caller"},
	} {
		left, right := c, c
		left.AuthorityScope, left.CallerIdentity = pair[0], pair[1]
		right.AuthorityScope, right.CallerIdentity = pair[2], pair[3]
		l, _ := recoveryBoth(t, a, left, nil)
		r, _ := recoveryBoth(t, a, right, nil)
		if l == r {
			t.Fatal("framing collision or unwanted identifier normalization")
		}
	}
}

func TestRecoveryPrintableOperationAndFormat(t *testing.T) {
	for _, operation := range []string{"ingest", "bad operation", " leading", "trailing ", " "} {
		t.Run("operation-"+operation, func(t *testing.T) {
			a := recoveryArrivalFor(t, Null{})
			operations := Arr{Obj{{Key: "name", Val: Str(operation)}, {Key: "selectors", Val: Arr{Obj{{Key: "kind", Val: Str("all")}}}}}}
			a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, "operations", operations, a.issuerSecret)
			a.proof.Operation, a.expected.Operation = operation, operation
			a.sign(t)
			recoveryBoth(t, a, recoveryContextFor(a), nil)
		})
	}
	for _, format := range []string{"wire", "tool call", " leading", "trailing ", " "} {
		t.Run("format-"+format, func(t *testing.T) {
			a := recoveryArrivalFor(t, Null{})
			a.proof.ArtifactFormat, a.expected.ArtifactFormat = format, format
			a.sign(t)
			recoveryBoth(t, a, recoveryContextFor(a), nil)
		})
	}
}

func TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude(t *testing.T) {
	for _, args := range []Value{Null{}, Int(0), Float(0)} {
		t.Run(fmt.Sprintf("%T", args), func(t *testing.T) {
			a := recoveryArrivalFor(t, args)
			context := recoveryContextFor(a)
			baseline, facts := recoveryBoth(t, a, context, nil)
			if facts.IssuedAt <= 1 || facts.ProofIssuedAt <= 1 {
				t.Fatal("control must contain ordinary facts times above the argument ceiling")
			}
			bounds, err := BoundsNew(map[string]int{"integer_magnitude": 1})
			if err != nil {
				t.Fatal(err)
			}
			service, err := RecoveryFingerprint(a.members(context), &bounds)
			if err != nil || service != baseline {
				t.Fatal("excluded times changed members recovery", err)
			}
			host, err := RecoveryFingerprintForFacts(facts, context, &bounds)
			if err != nil || host != baseline {
				t.Fatal("excluded facts times inherited argument magnitude", err)
			}
		})
	}
}

func TestRecoveryMalformedMembersAndArguments(t *testing.T) {
	a := recoveryArrivalFor(t, Int(3))
	c := recoveryContextFor(a)
	_, facts := recoveryBoth(t, a, c, nil)
	good := a.members(c)
	changes := []struct {
		name   string
		change func(*RecoveryMembers)
	}{
		{"invocation-empty", func(m *RecoveryMembers) { m.InvocationID = "" }},
		{"invocation-uppercase", func(m *RecoveryMembers) { m.InvocationID = "550E8400-e29b-41d4-a716-446655440000" }},
		{"invocation-malformed", func(m *RecoveryMembers) { m.InvocationID = "not-a-uuid" }},
		{"grant-zero", func(m *RecoveryMembers) { m.GrantHash = [32]byte{} }},
		{"artifact-zero", func(m *RecoveryMembers) { m.ArtifactDigest = [32]byte{} }},
		{"operation-empty", func(m *RecoveryMembers) { m.Operation = "" }},
		{"operation-tab", func(m *RecoveryMembers) { m.Operation = "bad\toperation" }},
		{"operation-nonascii", func(m *RecoveryMembers) { m.Operation = "op-é" }},
		{"operation-long", func(m *RecoveryMembers) { m.Operation = strings.Repeat("a", 129) }},
		{"format-empty", func(m *RecoveryMembers) { m.ArtifactFormat = "" }},
		{"format-nonascii", func(m *RecoveryMembers) { m.ArtifactFormat = "format-é" }},
		{"format-long", func(m *RecoveryMembers) { m.ArtifactFormat = strings.Repeat("a", 129) }},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) { m := good; tc.change(&m); recoveryInvalidMembers(t, m, nil) })
	}
	var absent *Obj
	deep := Value(Int(1))
	for i := 0; i < 40; i++ {
		deep = Arr{deep}
	}
	cycle := make(Arr, 1)
	cycle[0] = cycle
	largeObject := make(Obj, 65)
	for i := range largeObject {
		largeObject[i] = Member{Key: fmt.Sprint(i), Val: Null{}}
	}
	largeArray := make(Arr, 257)
	for i := range largeArray {
		largeArray[i] = Null{}
	}
	bad := []Value{
		nil, absent, Arr{nil}, Obj{{Key: "x", Val: nil}},
		Obj{{Key: "x", Val: Int(1)}, {Key: "x", Val: Int(2)}},
		Obj{{Key: string([]byte{0xff}), Val: Int(1)}}, Str(string([]byte{0xff})),
		Float(math.NaN()), Float(math.Inf(1)), Float(math.Inf(-1)),
		Int(int64(BoundsMaximum().IntegerMagnitude) + 1), Int(-int64(BoundsMaximum().IntegerMagnitude) - 1),
		Float(float64(BoundsMaximum().FloatMagnitude) * 2), Float(-float64(BoundsMaximum().FloatMagnitude) * 2),
		Str(strings.Repeat("x", 8193)), Obj{{Key: strings.Repeat("x", 129), Val: Int(1)}},
		largeObject, largeArray, deep, cycle,
	}
	for i, args := range bad {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			m := good
			m.CastArguments = args
			recoveryInvalidMembers(t, m, nil)
			x := c
			x.CastArguments = args
			recoveryInvalidFacts(t, facts, x, nil)
		})
	}
}

func TestRecoveryFactsValidationAndRequestBinding(t *testing.T) {
	a := recoveryArrivalFor(t, Int(3))
	c := recoveryContextFor(a)
	_, good := recoveryBoth(t, a, c, nil)
	cases := []struct {
		name   string
		change func(*ArtifactFacts)
	}{
		{"version-zero", func(f *ArtifactFacts) { f.Version = 0 }}, {"version-one", func(f *ArtifactFacts) { f.Version = 1 }}, {"version-three", func(f *ArtifactFacts) { f.Version = 3 }},
		{"marker", func(f *ArtifactFacts) { f.Authorization = Authorization(1) }},
		{"issuer", func(f *ArtifactFacts) { f.Issuer = "" }}, {"grant-id", func(f *ArtifactFacts) { f.GrantID = "scope:a b" }},
		{"audience", func(f *ArtifactFacts) { f.MatchedAudience = string([]byte{0xff}) }}, {"proof-id", func(f *ArtifactFacts) { f.ProofID = "" }},
		{"invocation", func(f *ArtifactFacts) { f.InvocationID = "invalid" }}, {"operation", func(f *ArtifactFacts) { f.Operation = "bad\toperation" }},
		{"format", func(f *ArtifactFacts) { f.ArtifactFormat = "" }}, {"zero-grant", func(f *ArtifactFacts) { f.GrantHash = [32]byte{} }},
		{"zero-artifact", func(f *ArtifactFacts) { f.ArtifactDigest = [32]byte{} }},
		{"request-mismatch", func(f *ArtifactFacts) { f.RequestHash[0] ^= 1 }}, {"request-zero", func(f *ArtifactFacts) { f.RequestHash = [32]byte{} }},
		{"iat-equals-exp", func(f *ArtifactFacts) { f.IssuedAt = f.ExpiresAt }}, {"iat-after-exp", func(f *ArtifactFacts) { f.IssuedAt = f.ExpiresAt + 1 }},
		{"nbf-equals-exp", func(f *ArtifactFacts) { f.NotBefore = f.ExpiresAt }}, {"nbf-after-exp", func(f *ArtifactFacts) { f.NotBefore = f.ExpiresAt + 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { f := good; tc.change(&f); recoveryInvalidFacts(t, f, c, nil) })
	}
	x := c
	x.CastArguments = Int(4)
	recoveryInvalidFacts(t, good, x, nil)
	x = c
	x.CastArguments = nil
	recoveryInvalidFacts(t, good, x, nil)
	// Time integrality is static int64. RF-8 names coherence, so these tests do
	// not invent an additional facts-time magnitude or proof-window predicate.
	// Preserve the actual verifier's coherence rule: no iat<=nbf or positive-time
	// rule may be invented. Both controls pass raw signature verification first.
	for _, times := range [][4]int64{{1000, 900, 1100, 1000}, {-2, -5, 1, 0}} {
		b := a
		for _, change := range []struct {
			key   string
			value int64
		}{{"iat", times[0]}, {"nbf", times[1]}, {"exp", times[2]}} {
			b.credentials.Grant = artifactReplace(t, b.credentials.Grant, false, change.key, Int(change.value), b.issuerSecret)
		}
		b.proof.IssuedAt, b.expected.EvaluationTime = times[3], times[3]
		b.sign(t)
		recoveryBoth(t, b, recoveryContextFor(b), nil)
	}
}

func recoveryLowTime(t *testing.T, a recoveryArrival) recoveryArrival {
	t.Helper()
	for _, change := range []struct {
		key   string
		value int64
	}{{"iat", 0}, {"nbf", 0}, {"exp", 9}} {
		a.credentials.Grant = artifactReplace(t, a.credentials.Grant, false, change.key, Int(change.value), a.issuerSecret)
	}
	a.proof.IssuedAt, a.expected.EvaluationTime = 5, 5
	a.sign(t)
	return a
}

func TestRecoveryTightenedBoundsReachTheTypedValues(t *testing.T) {
	cases := []struct {
		name, key string
		exact     int
		args      Value
	}{
		{"string", "string_bytes", 8, Str("12345678")},
		{"key", "key_bytes", 8, Obj{{Key: "eightkey", Val: Int(7)}}},
		{"object-members", "object_members", 3, Obj{{Key: "a", Val: Int(1)}, {Key: "b", Val: Int(2)}, {Key: "c", Val: Int(3)}}},
		{"array-items", "array_items", 4, Arr{Int(1), Int(2), Int(3), Int(4)}},
		// P=["ingest",["array",[["array",[["integer",7]]]]]] has depth6.
		{"projected-depth", "depth", 6, Arr{Arr{Int(7)}}},
		// P=["ingest",["integer",7]] has five total nodes.
		{"projected-nodes", "total_nodes", 5, Int(7)},
		{"integer-positive", "integer_magnitude", 11, Int(11)},
		{"integer-negative", "integer_magnitude", 11, Int(-11)},
		{"float-positive", "float_magnitude", 11, Float(11)},
		{"float-negative", "float_magnitude", 11, Float(-11)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := recoveryLowTime(t, recoveryArrivalFor(t, tc.args))
			c := recoveryContextFor(a)
			recoveryBoth(t, a, c, nil)
			exact, err := BoundsNew(map[string]int{tc.key: tc.exact})
			if err != nil {
				t.Fatal(err)
			}
			_, facts := recoveryBoth(t, a, c, &exact)
			tight, err := BoundsNew(map[string]int{tc.key: tc.exact - 1})
			if err != nil {
				t.Fatal(err)
			}
			recoveryInvalidMembers(t, a.members(c), &tight)
			recoveryInvalidFacts(t, facts, c, &tight)
		})
	}
	// Use the current major-2 projected JCS only to measure its existing byte
	// limit, not as an independent recovery oracle or expected fingerprint.
	a := recoveryArrivalFor(t, Obj{{Key: "amount", Val: Int(3)}})
	c := recoveryContextFor(a)
	body, err := JcsEncode(Arr{Str(a.expected.Operation), typedProjection(c.CastArguments)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	exact, err := BoundsNew(map[string]int{"jcs_bytes": len(body)})
	if err != nil {
		t.Fatal(err)
	}
	_, facts := recoveryBoth(t, a, c, &exact)
	tight, err := BoundsNew(map[string]int{"jcs_bytes": len(body) - 1})
	if err != nil {
		t.Fatal(err)
	}
	recoveryInvalidMembers(t, a.members(c), &tight)
	recoveryInvalidFacts(t, facts, c, &tight)
	for _, tc := range []struct {
		key   string
		exact int
	}{{"identifier_bytes", 9}, {"operation_bytes", 13}} {
		b, err := BoundsNew(map[string]int{tc.key: tc.exact})
		if err != nil {
			t.Fatal(err)
		}
		recoveryBoth(t, a, c, &b)
		b, err = BoundsNew(map[string]int{tc.key: tc.exact - 1})
		if err != nil {
			t.Fatal(err)
		}
		recoveryInvalidMembers(t, a.members(c), &b)
		recoveryInvalidFacts(t, facts, c, &b)
	}
	// Isolate operation length from the shared format ceiling.
	a.proof.ArtifactFormat, a.expected.ArtifactFormat = "wire", "wire"
	a.sign(t)
	exact, err = BoundsNew(map[string]int{"operation_bytes": 6})
	if err != nil {
		t.Fatal(err)
	}
	_, facts = recoveryBoth(t, a, recoveryContextFor(a), &exact)
	tight, err = BoundsNew(map[string]int{"operation_bytes": 5})
	if err != nil {
		t.Fatal(err)
	}
	recoveryInvalidMembers(t, a.members(c), &tight)
	recoveryInvalidFacts(t, facts, c, &tight)
	for _, bad := range []Bounds{{}, func() Bounds { b := BoundsMaximum(); b.IdentifierBytes = 513; return b }(), func() Bounds { b := BoundsMaximum(); b.DigestBytes = 31; return b }()} {
		recoveryInvalidMembers(t, a.members(c), &bad)
		recoveryInvalidFacts(t, facts, c, &bad)
	}
}

// PENDING, deliberately not invented here: a certified corpus test must pin the
// independent detached-artifact-digests index and compare both public entry
// points with its exact raw preimage/hash bytes after real envelope verification.
// Malformed widths that cannot inhabit fixed arrays require actual compiler
// rejection controls, reported separately from API calls. Never pad/copy a bad
// width and report a loader error as runtime refusal. Add framing-width/order/omission/excluded-field mutation proofs
// after these authored tests have executed RED and implementation exists.
