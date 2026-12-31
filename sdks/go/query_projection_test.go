// Pure descriptor tests exercise the ruled table; engine acceptance belongs to its integration drill.
package verifier

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"math"
	"strings"
	"testing"
)

const qpFormat = "io.bounded-authority/query-projection"

func qpPath(segments ...string) Value {
	out := make(Arr, len(segments))
	for i, s := range segments {
		out[i] = Str(s)
	}
	return out
}
func qpPredicate(op string, path Value, values ...Value) Value {
	out := Arr{Str(op), path}
	return append(out, values...)
}
func qpTrue() Value { return Arr{Str("true")} }
func qpOutput(args Value, filter Value, selections Value, sort Value, page Value) Value {
	return Obj{{Key: "resource", Val: Str("records")}, {Key: "field", Val: Str("search")}, {Key: "arguments", Val: args}, {Key: "filter", Val: filter}, {Key: "selections", Val: selections}, {Key: "sort", Val: sort}, {Key: "page", Val: page}}
}
func qpBase() Value {
	return qpOutput(Obj{{Key: "amount", Val: Int(3)}}, qpTrue(), Arr{qpPath("id")}, Arr{}, Obj{})
}

// Expected container types become assertion witnesses, including under source
// mutations. No unchecked assertion may turn a semantic failure into a panic.
func qpObject(t *testing.T, value Value, context string) Obj {
	t.Helper()
	object, ok := value.(Obj)
	if !ok {
		t.Fatalf("%s: expected Obj, got %T", context, value)
	}
	return object
}
func qpArray(t *testing.T, value Value, context string) Arr {
	t.Helper()
	array, ok := value.(Arr)
	if !ok {
		t.Fatalf("%s: expected Arr, got %T", context, value)
	}
	return array
}
func qpArrayItem(t *testing.T, value Value, index int, context string) Value {
	t.Helper()
	array := qpArray(t, value, context)
	if index < 0 || index >= len(array) {
		t.Fatalf("%s: expected element %d, got length %d", context, index, len(array))
	}
	return array[index]
}
func qpField(t *testing.T, v Value, key string) Value {
	t.Helper()
	for _, m := range qpObject(t, v, "field lookup for "+key) {
		if m.Key == key {
			return m.Val
		}
	}
	t.Fatal("missing expected field", key)
	return nil
}
func qpSet(t *testing.T, v Value, key string, value Value) Value {
	t.Helper()
	out := append(Obj{}, qpObject(t, v, "set object member "+key)...)
	for i := range out {
		if out[i].Key == key {
			out[i].Val = value
			return out
		}
	}
	return append(out, Member{Key: key, Val: value})
}
func qpBytes(t *testing.T, v Value, b *Bounds) []byte {
	t.Helper()
	raw, err := QueryArtifact(v, b)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func qpRequest(t *testing.T, v Value, b *Bounds) string {
	t.Helper()
	d, err := (Profile{}).RequestDigest("query", v, b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func qpRefuseOutput(t *testing.T, v Value, b *Bounds) {
	t.Helper()
	raw, err := QueryArtifact(v, b)
	if err != ErrInvalid || raw != nil {
		t.Fatalf("artifact refusal: %q %v", raw, err)
	}
	// Construct canonical bytes using the CURRENT inherited typed primitive only
	// to target decoder grammar; this is not an independent known-answer oracle.
	encoded, e := JcsEncode(typedProjection(v), nil)
	if e == nil {
		qpRefuseBytes(t, encoded, b)
	}
}
func qpRefuseBytes(t *testing.T, raw []byte, b *Bounds) {
	t.Helper()
	v, err := DecodeQueryArtifact(raw, b)
	if err != ErrInvalid || v != nil {
		t.Fatalf("decode refusal: %#v %v", v, err)
	}
}
func qpCanonical(t *testing.T, raw []byte) {
	t.Helper()
	v, err := JsonDecode(raw, nil)
	if err != nil {
		t.Fatal("negative sidecar is not JSON", err)
	}
	again, err := JcsEncode(v, nil)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("negative sidecar is not canonical: guard would be masked")
	}
}

func TestQueryArtifactInverseAndCanonicalFloatReconstruction(t *testing.T) {
	for _, value := range []Value{Null{}, Bool(false), Bool(true), Int(3), Float(3), Float(3.5), Str("ID-003"), Arr{Int(1), Float(2)}, Obj{{Key: "default", Val: Bool(true)}}} {
		projected := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: value}})
		raw := qpBytes(t, projected, nil)
		decoded, err := DecodeQueryArtifact(raw, nil)
		if err != nil || !semanticEqual(projected, decoded) {
			t.Fatal("typed inverse", err)
		}
		if !bytes.Equal(raw, qpBytes(t, decoded, nil)) || qpRequest(t, projected, nil) != qpRequest(t, decoded, nil) {
			t.Fatal("inverse artifact/request identity")
		}
	}
	floating := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Float(3)}})
	raw := qpBytes(t, floating, nil)
	if !bytes.Contains(raw, []byte(`["float",3]`)) {
		t.Fatal("integral float did not retain explicit type tag")
	}
	decoded, err := DecodeQueryArtifact(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := qpField(t, qpField(t, decoded, "arguments"), "value").(Float); !ok {
		t.Fatal("integer lexeme under float tag was not reconstructed as float")
	}
	positiveZero := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Float(0)}})
	negativeZero := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Float(math.Copysign(0, -1))}})
	if !bytes.Equal(qpBytes(t, positiveZero, nil), qpBytes(t, negativeZero, nil)) || qpRequest(t, positiveZero, nil) != qpRequest(t, negativeZero, nil) {
		t.Fatal("negative-zero identity")
	}
	zero, err := DecodeQueryArtifact(qpBytes(t, negativeZero, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	number, isFloat := qpField(t, qpField(t, zero, "arguments"), "value").(Float)
	if !isFloat {
		t.Fatalf("decoded zero: expected Float, got %T", qpField(t, qpField(t, zero, "arguments"), "value"))
	}
	if math.Signbit(float64(number)) {
		t.Fatal("decoder did not return canonical positive float zero")
	}
	integer := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Int(3)}})
	if bytes.Equal(qpBytes(t, integer, nil), raw) || qpRequest(t, integer, nil) == qpRequest(t, floating, nil) {
		t.Fatal("integer/integral-float tag collapse")
	}
}

func TestQueryIntegerTagGuardIsIndependentOfCanonicalBytes(t *testing.T) {
	raw := qpBytes(t, qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Int(3)}}), nil)
	if !bytes.Contains(raw, []byte(`["integer",3]`)) {
		t.Fatal("integer payload positive control")
	}
	for _, payload := range []string{`3.5`, `true`, `"3"`, `null`, `[]`, `{}`} {
		changed := bytes.Replace(raw, []byte(`["integer",3]`), []byte(`["integer",`+payload+`]`), 1)
		qpCanonical(t, changed) // This MUST stay green when only integer-kind guard is removed.
		qpRefuseBytes(t, changed, nil)
	}
	// Separate canonical-byte guard control: 3.0 is a float lexeme but JCS writes 3.
	// This refusal cannot count as the isolated integer-kind mutation's RED proof.
	noncanonical := bytes.Replace(raw, []byte(`["integer",3]`), []byte(`["integer",3.0]`), 1)
	v, err := JsonDecode(noncanonical, nil)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := JcsEncode(v, nil)
	if err != nil || bytes.Equal(canonical, noncanonical) {
		t.Fatal("noncanonical control did not differ")
	}
	qpRefuseBytes(t, noncanonical, nil)
}

func TestQueryDecoderEveryTagKindArityAndRawClosure(t *testing.T) {
	raw := qpBytes(t, qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Int(3)}}), nil)
	for _, replacement := range []string{
		`["unknown",3]`, `["integer"]`, `["integer",3,4]`,
		`["float","3"]`, `["float",true]`, `["float",null]`, `["float",[]]`, `["float",{}]`, `["float"]`, `["float",3,4]`,
		`["boolean",0]`, `["boolean","true"]`, `["boolean"]`, `["boolean",true,false]`,
		`["string",3]`, `["string",null]`, `["string"]`, `["string","x","y"]`,
		`["null",null]`, `["null",1]`, `["array",{}]`, `["array"]`, `["array",[],[]]`,
		`["object",[]]`, `["object"]`, `["object",{},{}]`,
	} {
		changed := bytes.Replace(raw, []byte(`["integer",3]`), []byte(replacement), 1)
		qpCanonical(t, changed)
		qpRefuseBytes(t, changed, nil)
	}
	for _, malformed := range [][]byte{
		nil, []byte(`null`), []byte(`[]`), []byte(`{}`), append(append([]byte{}, raw...), []byte(`[]`)...),
		append(append([]byte{}, raw...), byte(' ')), append([]byte("\n"), raw...),
		bytes.Replace(raw, []byte(`"arguments":`), []byte(`"arguments":["object",{}],"arguments":`), 1),
		bytes.Replace(raw, []byte(`"arguments":`), []byte(`"argum\u0065nts":["object",{}],"arguments":`), 1),
		bytes.Replace(raw, []byte(`"records"`), []byte(`"\ud800"`), 1),
		bytes.Replace(raw, []byte("records"), []byte{0xff}, 1),
		bytes.Replace(raw, []byte(`["integer",3]`), []byte(`["integer",9007199254740992]`), 1),
		bytes.Replace(raw, []byte(`["integer",3]`), []byte(`["float",-9007199254740992]`), 1),
		bytes.Replace(raw, []byte(`["integer",3]`), []byte(`["float",NaN]`), 1),
	} {
		qpRefuseBytes(t, malformed, nil)
	}
}

func TestQueryOutputAndPageGrammar(t *testing.T) {
	base := qpBase()
	for _, key := range []string{"resource", "field", "arguments", "filter", "selections", "sort", "page"} {
		out := Obj{}
		for _, m := range qpObject(t, base, "base query") {
			if m.Key != key {
				out = append(out, m)
			}
		}
		qpRefuseOutput(t, out, nil)
	}
	for _, extra := range []string{"alias", "fragments", "directives", "cursor", "nested_arguments", "relationship", "computed", "null_order", "unknown"} {
		qpRefuseOutput(t, qpSet(t, base, extra, Str("unsupported")), nil)
	}
	qpRefuseOutput(t, append(append(Obj{}, qpObject(t, base, "base query")...), Member{Key: "resource", Val: Str("duplicate")}), nil)
	for _, key := range []string{"resource", "field"} {
		for _, bad := range []Value{Str(string([]byte{0xff})), Int(3), Null{}, Arr{}} {
			qpRefuseOutput(t, qpSet(t, base, key, bad), nil)
		}
	}
	for _, key := range []string{"arguments", "page"} {
		for _, bad := range []Value{Null{}, Arr{}, Str("object"), Bool(true)} {
			qpRefuseOutput(t, qpSet(t, base, key, bad), nil)
		}
	}
	for _, key := range []string{"filter", "selections", "sort"} {
		for _, bad := range []Value{Null{}, Obj{}, Str("array"), Bool(true)} {
			qpRefuseOutput(t, qpSet(t, base, key, bad), nil)
		}
	}
	for _, page := range []Value{Obj{}, Obj{{Key: "limit", Val: Int(0)}}, Obj{{Key: "offset", Val: Int(0)}}, Obj{{Key: "limit", Val: Int(5)}, {Key: "offset", Val: Int(2)}}} {
		q := qpSet(t, base, "page", page)
		raw := qpBytes(t, q, nil)
		if _, err := DecodeQueryArtifact(raw, nil); err != nil {
			t.Fatal("page positive", err)
		}
	}
	for _, page := range []Value{
		Obj{{Key: "limit", Val: Float(3)}}, Obj{{Key: "offset", Val: Float(0)}}, Obj{{Key: "limit", Val: Int(-1)}}, Obj{{Key: "offset", Val: Bool(false)}}, Obj{{Key: "limit", Val: Str("3")}}, Obj{{Key: "cursor", Val: Str("x")}}, Obj{{Key: "cursor", Val: Int(1)}}, Obj{{Key: "limit", Val: Int(3)}, {Key: "limit", Val: Int(4)}},
	} {
		qpRefuseOutput(t, qpSet(t, base, "page", page), nil)
	}
	before := qpRequest(t, base, nil)
	for _, page := range []Value{Obj{{Key: "limit", Val: Int(1)}}, Obj{{Key: "offset", Val: Int(1)}}} {
		q := qpSet(t, base, "page", page)
		if bytes.Equal(qpBytes(t, base, nil), qpBytes(t, q, nil)) || before == qpRequest(t, q, nil) {
			t.Fatal("page member omitted")
		}
	}
}

func TestQueryFilterAlgebraArityNullAndDuplicatePolicy(t *testing.T) {
	path := qpPath("amount")
	predicate := qpPredicate("eq", path, Int(3))
	isnull := qpPredicate("is_null", path)
	valid := []Value{qpTrue(), Arr{Str("false")}, Arr{Str("not"), isnull}, isnull}
	for _, op := range []string{"eq", "ne", "lt", "lte", "gt", "gte"} {
		valid = append(valid, qpPredicate(op, path, Int(3)))
	}
	valid = append(valid, qpPredicate("in", path, Arr{Float(3), Int(3)}), Arr{Str("and"), Arr{predicate, predicate}}, Arr{Str("or"), Arr{predicate, predicate}})
	for _, filter := range valid {
		q := qpSet(t, qpBase(), "filter", filter)
		raw := qpBytes(t, q, nil)
		if _, err := DecodeQueryArtifact(raw, nil); err != nil {
			t.Fatal("filter positive", err)
		}
	}
	invalid := []Value{Arr{}, Arr{Str("unknown")}, Arr{Str("true"), Bool(true)}, Arr{Str("false"), Bool(false)}, Arr{Str("and"), Arr{}}, Arr{Str("or"), Arr{}}, Arr{Str("and"), predicate}, Arr{Str("or"), Arr{predicate}, predicate}, Arr{Str("not")}, Arr{Str("not"), predicate, predicate}, Arr{Str("not"), Null{}}, qpPredicate("eq", path, Null{}), qpPredicate("ne", path, Null{}), qpPredicate("in", path, Arr{}), qpPredicate("in", path, Int(3)), qpPredicate("in", path, Arr{Int(3), Int(3)}), Arr{Str("is_null"), path, Int(3)}}
	for _, op := range []string{"eq", "ne", "lt", "lte", "gt", "gte"} {
		invalid = append(invalid, Arr{Str(op), path}, Arr{Str(op), path, Int(3), Int(4)})
	}
	for _, badPath := range []Value{Arr{}, Arr{Str("")}, Arr{Int(0)}, Str("amount"), Null{}} {
		invalid = append(invalid, qpPredicate("eq", badPath, Int(3)))
	}
	for _, filter := range invalid {
		qpRefuseOutput(t, qpSet(t, qpBase(), "filter", filter), nil)
	}
	grouped := qpSet(t, qpBase(), "filter", Arr{Str("and"), Arr{Arr{Str("and"), Arr{predicate, predicate}}, predicate}})
	flat := qpSet(t, qpBase(), "filter", Arr{Str("and"), Arr{predicate, predicate, predicate}})
	// Inner "and" sorts before "eq" under the same typed-byte ordering, so both
	// inputs are canonical already. Grouping and duplicate children remain distinct.
	if bytes.Equal(qpBytes(t, grouped, nil), qpBytes(t, flat, nil)) || qpRequest(t, grouped, nil) == qpRequest(t, flat, nil) {
		t.Fatal("filter grouping or duplicates were folded")
	}
	for _, filter := range []Value{qpPredicate("eq", path, Int(4)), qpPredicate("ne", path, Int(3)), qpPredicate("eq", qpPath("other"), Int(3))} {
		q := qpSet(t, qpBase(), "filter", filter)
		base := qpSet(t, qpBase(), "filter", predicate)
		if bytes.Equal(qpBytes(t, q, nil), qpBytes(t, base, nil)) || qpRequest(t, q, nil) == qpRequest(t, base, nil) {
			t.Fatal("predicate member omitted")
		}
	}
}

func TestQueryUTF8CollectionOrderVersusUTF16ObjectOrder(t *testing.T) {
	const private = "\ue000"
	const supplementary = "\U0001f600"
	object, err := JcsEncode(Obj{{Key: private, Val: Int(1)}, {Key: supplementary, Val: Int(2)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Index(object, []byte(supplementary)) >= bytes.Index(object, []byte(private)) {
		t.Fatal("known JCS UTF16 ordering positive control failed")
	}
	if bytes.Compare([]byte(private), []byte(supplementary)) >= 0 {
		t.Fatal("known UTF8 ordering positive control failed")
	}
	paths := Arr{qpPath(private), qpPath(supplementary)}
	selections := qpSet(t, qpBase(), "selections", paths)
	qpBytes(t, selections, nil)
	qpRefuseOutput(t, qpSet(t, qpBase(), "selections", Arr{paths[1], paths[0]}), nil)
	for _, op := range []string{"and", "or"} {
		a, b := qpPredicate("eq", qpPath(private), Int(3)), qpPredicate("eq", qpPath(supplementary), Int(3))
		qpBytes(t, qpSet(t, qpBase(), "filter", Arr{Str(op), Arr{a, b}}), nil)
		qpRefuseOutput(t, qpSet(t, qpBase(), "filter", Arr{Str(op), Arr{b, a}}), nil)
	}
	qpBytes(t, qpSet(t, qpBase(), "filter", qpPredicate("in", qpPath("value"), Arr{Str(private), Str(supplementary)})), nil)
	qpRefuseOutput(t, qpSet(t, qpBase(), "filter", qpPredicate("in", qpPath("value"), Arr{Str(supplementary), Str(private)})), nil)
	// Distinct type tags are part of set ordering: float sorts before integer.
	qpBytes(t, qpSet(t, qpBase(), "filter", qpPredicate("in", qpPath("value"), Arr{Float(3), Int(3)})), nil)
	qpRefuseOutput(t, qpSet(t, qpBase(), "filter", qpPredicate("in", qpPath("value"), Arr{Int(3), Float(3)})), nil)
}

func TestQuerySelectionSortAndPathClosure(t *testing.T) {
	q := qpBase()
	a, b := Arr{qpPath("a"), Str("asc")}, Arr{qpPath("b"), Str("desc")}
	left := qpSet(t, q, "sort", Arr{a, b})
	right := qpSet(t, q, "sort", Arr{b, a})
	if bytes.Equal(qpBytes(t, left, nil), qpBytes(t, right, nil)) || qpRequest(t, left, nil) == qpRequest(t, right, nil) {
		t.Fatal("sort precedence erased")
	}
	for _, sort := range []Value{Arr{a, a}, Arr{Arr{qpPath("a"), Str("ASC")}}, Arr{Arr{qpPath("a")}}, Arr{Arr{qpPath("a"), Str("asc"), Str("extra")}}, Arr{Arr{Arr{}, Str("asc")}}} {
		qpRefuseOutput(t, qpSet(t, q, "sort", sort), nil)
	}
	for _, paths := range []Value{Arr{qpPath("id"), qpPath("id")}, Arr{Arr{}}, Arr{Arr{Str("")}}, Arr{Arr{Int(1)}}, Arr{Str("id")}} {
		qpRefuseOutput(t, qpSet(t, q, "selections", paths), nil)
	}
	// An empty selection set is an explicit collection, not an omitted member.
	qpBytes(t, qpSet(t, q, "selections", Arr{}), nil)
}

func TestQueryObjectPermutationAndOutputSensitivity(t *testing.T) {
	first := qpSet(t, qpBase(), "arguments", Obj{{Key: "z", Val: Int(3)}, {Key: "a", Val: Float(3)}})
	second := qpSet(t, qpBase(), "arguments", Obj{{Key: "a", Val: Float(3)}, {Key: "z", Val: Int(3)}})
	if !bytes.Equal(qpBytes(t, first, nil), qpBytes(t, second, nil)) || qpRequest(t, first, nil) != qpRequest(t, second, nil) {
		t.Fatal("object insertion order leaked")
	}
	// Omission and explicit null remain different; include a declared default only
	// when supplied as a source descriptor, never manufacture it in this helper.
	omitted := qpSet(t, qpBase(), "arguments", Obj{})
	null := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: Null{}}})
	if bytes.Equal(qpBytes(t, omitted, nil), qpBytes(t, null, nil)) || qpRequest(t, omitted, nil) == qpRequest(t, null, nil) {
		t.Fatal("omission/null collapsed")
	}
	for _, key := range []string{"resource", "field"} {
		changed := qpSet(t, qpBase(), key, Str("other"))
		if bytes.Equal(qpBytes(t, qpBase(), nil), qpBytes(t, changed, nil)) || qpRequest(t, qpBase(), nil) == qpRequest(t, changed, nil) {
			t.Fatal("query identity omitted", key)
		}
	}
}

func qpNodeCount(v Value) int {
	n := 1
	switch x := v.(type) {
	case Arr:
		for _, v := range x {
			n += qpNodeCount(v)
		}
	case Obj:
		for _, m := range x {
			n += qpNodeCount(m.Val)
		}
	}
	return n
}
func TestQueryArtifactDecoderAndTransformedBounds(t *testing.T) {
	base := qpBase()
	artifact := qpBytes(t, base, nil)
	for _, key := range []string{"json_bytes", "artifact_bytes"} {
		b, err := BoundsNew(map[string]int{key: len(artifact)})
		if err != nil {
			t.Fatal(err)
		}
		qpBytes(t, base, &b)
		if _, err := DecodeQueryArtifact(artifact, &b); err != nil {
			t.Fatal("exact artifact byte limit", err)
		}
		b, err = BoundsNew(map[string]int{key: len(artifact) - 1})
		if err != nil {
			t.Fatal(err)
		}
		qpRefuseOutput(t, base, &b)
	}
	// Raw query is smaller than both the artifact's typed tree and P. Check the
	// larger actual tree; neither a raw-JCS gate nor re-resolving maxima suffices.
	encodedTree := typedProjection(base)
	pTree := Arr{Str("q"), encodedTree}
	if qpNodeCount(base) >= qpNodeCount(encodedTree) {
		t.Fatal("transformed-node fixture is vacuous")
	}
	nodes := qpNodeCount(pTree)
	b, err := BoundsNew(map[string]int{"total_nodes": nodes})
	if err != nil {
		t.Fatal(err)
	}
	qpBytes(t, base, &b)
	qpRequest(t, base, &b)
	b, err = BoundsNew(map[string]int{"total_nodes": nodes - 1})
	if err != nil {
		t.Fatal(err)
	}
	// Every nonempty operation needs these wrapper nodes. Query APIs perform
	// the settled necessary one-byte preflight; the host still checks its actual
	// operation separately. No request hash is computed by the query constructor.
	qpRefuseOutput(t, base, &b)
	if _, err := (Profile{}).RequestDigest("query", base, &b); err != ErrInvalid {
		t.Fatal("inherited transformed request-node positive control")
	}
	for _, bad := range []Bounds{{}, func() Bounds { b := BoundsMaximum(); b.Depth = 33; return b }(), func() Bounds { b := BoundsMaximum(); b.DigestBytes = 31; return b }()} {
		qpRefuseOutput(t, base, &bad)
	}
	for _, bad := range []Value{nil, Arr{nil}, Obj{{Key: "x", Val: nil}}, Obj{{Key: "x", Val: Int(1)}, {Key: "x", Val: Int(2)}}, Str(string([]byte{0xff})), Float(math.NaN()), Float(math.Inf(1)), Float(math.Inf(-1))} {
		qpRefuseOutput(t, qpSet(t, base, "arguments", Obj{{Key: "bad", Val: bad}}), nil)
	}
	for _, sign := range []int64{-1, 1} {
		limit := int64(BoundsMaximum().IntegerMagnitude)
		q := qpSet(t, base, "arguments", Obj{{Key: "n", Val: Int(sign * limit)}})
		qpBytes(t, q, nil)
		qpRefuseOutput(t, qpSet(t, base, "arguments", Obj{{Key: "n", Val: Int(sign * (limit + 1))}}), nil)
		q = qpSet(t, base, "arguments", Obj{{Key: "n", Val: Float(float64(sign * limit))}})
		qpBytes(t, q, nil)
		qpRefuseOutput(t, qpSet(t, base, "arguments", Obj{{Key: "n", Val: Float(float64(sign * (limit + 1)))}}), nil)
	}
	// The independent cold corpus pins depth6 accepted and depth7 refused.

}

func TestQuerySelectorReachabilityWithActualSignedProofs(t *testing.T) {
	args := Obj{{Key: "root", Val: Str("ID-003")}, {Key: "nested", Val: Obj{{Key: "value", Val: Int(7)}}}, {Key: "list", Val: Arr{Int(1), Int(2)}}}
	q := qpOutput(args, qpTrue(), Arr{qpPath("id")}, Arr{Arr{qpPath("id"), Str("asc")}}, Obj{{Key: "limit", Val: Int(5)}, {Key: "offset", Val: Int(2)}})
	raw := qpBytes(t, q, nil)
	decoded, err := DecodeQueryArtifact(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path  Arr
		value Value
	}{
		{Arr{Str("resource")}, Str("records")}, {Arr{Str("field")}, Str("search")},
		{Arr{Str("arguments"), Str("root")}, Str("ID-003")}, {Arr{Str("arguments"), Str("nested"), Str("value")}, Int(7)},
		{Arr{Str("page"), Str("limit")}, Int(5)}, {Arr{Str("page"), Str("offset")}, Int(2)},
		{Arr{Str("arguments"), Str("list")}, Arr{Int(1), Int(2)}},
		{Arr{Str("filter")}, qpField(t, q, "filter")}, {Arr{Str("selections")}, qpField(t, q, "selections")}, {Arr{Str("sort")}, qpField(t, q, "sort")},
	}
	for i, tc := range cases {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			c, e, p, is, hs := artifactFixture(t)
			digest, err := ArtifactDigest(raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			p.CastArguments, e.CastArguments = decoded, decoded
			p.ArtifactDigest, e.ArtifactDigest = digest, digest
			p.ArtifactFormat, e.ArtifactFormat = qpFormat, qpFormat
			for _, kind := range []string{"equals", "one_of"} {
				selector := Obj{{Key: "kind", Val: Str(kind)}, {Key: "path", Val: tc.path}}
				if kind == "equals" {
					selector = append(selector, Member{Key: "value", Val: tc.value})
				} else {
					selector = append(selector, Member{Key: "values", Val: Arr{tc.value}})
				}
				c.Grant = artifactReplace(t, c.Grant, false, "operations", Arr{Obj{{Key: "name", Val: Str("ingest")}, {Key: "selectors", Val: Arr{selector}}}}, is)
				p.GrantCompact = c.Grant
				si, err := DetachedArtifactProofSigningInput(p, nil)
				if err != nil {
					t.Fatal(err)
				}
				c.Proof, err = AssembleDetachedArtifactCompact(si, ed25519.Sign(hs, signingInputMessage(si)), nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := CheckDetachedArtifactEnvelope(c, e); err != nil {
					t.Fatal("reachable path control", err)
				}
			}
		})
	}
	for _, tc := range []struct {
		path  Arr
		value Value
	}{
		{Arr{Str("filter"), Str("0")}, Str("true")},
		{Arr{Str("selections"), Str("0")}, qpPath("id")},
		{Arr{Str("sort"), Str("0")}, Arr{qpPath("id"), Str("asc")}},
		{Arr{Str("arguments"), Str("list"), Str("0")}, Int(1)},
	} {
		c, e, p, is, hs := artifactFixture(t)
		digest, err := ArtifactDigest(raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		p.CastArguments, e.CastArguments = decoded, decoded
		p.ArtifactDigest, e.ArtifactDigest = digest, digest
		p.ArtifactFormat, e.ArtifactFormat = qpFormat, qpFormat
		// Each value matches the actual indexed element: denial isolates object-only traversal.
		selector := Obj{{Key: "kind", Val: Str("equals")}, {Key: "path", Val: tc.path}, {Key: "value", Val: tc.value}}
		c.Grant = artifactReplace(t, c.Grant, false, "operations", Arr{Obj{{Key: "name", Val: Str("ingest")}, {Key: "selectors", Val: Arr{selector}}}}, is)
		p.GrantCompact = c.Grant
		si, err := DetachedArtifactProofSigningInput(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Proof, err = AssembleDetachedArtifactCompact(si, ed25519.Sign(hs, signingInputMessage(si)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CheckDetachedArtifactEnvelope(c, e); err != ErrInvalid {
			t.Fatal("selector indexed an array")
		}
	}
}

// Source input uses only the existing closed Value algebra. The seven query
// members match the output; argument/filter literals use explicit descriptors.
func qpD(kind string, payload ...Value) Value { return append(Arr{Str(kind)}, payload...) }
func qpSource(t *testing.T) Value {
	t.Helper()
	return qpSet(t, qpBase(), "arguments", Obj{{Key: "amount", Val: qpD("integer", Int(3))}})
}
func qpProject(t *testing.T, source Value, b *Bounds) Value {
	t.Helper()
	v, err := ProjectQuery(source, b)
	if err != nil {
		t.Fatal("project", err)
	}
	return v
}
func qpRefuseSource(t *testing.T, source Value, b *Bounds) {
	t.Helper()
	v, err := ProjectQuery(source, b)
	if err != ErrInvalid || v != nil {
		t.Fatalf("project refusal: %#v %v", v, err)
	}
}
func TestQueryProjectEverySourceDescriptor(t *testing.T) {
	cases := []struct {
		name             string
		descriptor, want Value
	}{
		{"null", qpD("null"), Null{}}, {"boolean", qpD("boolean", Bool(true)), Bool(true)},
		{"integer", qpD("integer", Int(3)), Int(3)},
		{"float", qpD("float", Float(3)), Float(3)},
		{"fraction", qpD("float", Float(3.5)), Float(3.5)},
		{"id-string", qpD("string", Str("ID-003")), Str("ID-003")},
		{"enum-schema-name", qpD("enumeration", Str("READY")), Str("READY")},
		{"ordered-list", qpD("list", Arr{qpD("integer", Int(2)), qpD("float", Float(1))}), Arr{Int(2), Float(1)}},
		{"default-supplied", qpD("object", Obj{{Key: "default", Val: qpD("boolean", Bool(true))}}), Obj{{Key: "default", Val: Bool(true)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			source := qpSet(t, qpSource(t), "arguments", Obj{{Key: "value", Val: tc.descriptor}})
			got := qpProject(t, source, nil)
			want := qpSet(t, qpBase(), "arguments", Obj{{Key: "value", Val: tc.want}})
			if !semanticEqual(got, want) {
				t.Fatal("table mismatch")
			}
			encoded := qpBytes(t, got, nil)
			decoded, err := DecodeQueryArtifact(encoded, nil)
			if err != nil || !semanticEqual(decoded, got) {
				t.Fatal("inverse", err)
			}
		})
	}
	for _, bad := range []Value{
		qpD("float", Int(3)),
		nil, Int(3), Null{}, Arr{}, qpD("null", Null{}), qpD("boolean", Int(1)), qpD("integer", Float(3)), qpD("integer", Bool(true)),
		qpD("string", Int(3)), qpD("string", Str(string([]byte{0xff}))), qpD("enumeration"), qpD("enumeration", Str("")), qpD("enumeration", Int(1)),
		qpD("unresolved-default"), qpD("custom-scalar", Obj{}), qpD("array", Arr{}), qpD("list", Obj{}), qpD("object", Arr{}),
		qpD("object", Obj{{Key: "x", Val: qpD("null")}, {Key: "x", Val: qpD("null")}}),
		qpD("float", Float(math.NaN())), qpD("float", Float(math.Inf(1))), qpD("float", Float(math.Inf(-1))),
	} {
		qpRefuseSource(t, qpSet(t, qpSource(t), "arguments", Obj{{Key: "value", Val: bad}}), nil)
	}
	for _, kind := range []string{"null", "boolean", "integer", "float", "string", "enumeration", "list", "object"} {
		qpRefuseSource(t, qpSet(t, qpSource(t), "arguments", Obj{{Key: "bad", Val: Arr{Str(kind), Int(1), Int(2)}}}), nil)
	}
}
func TestQueryProjectClosedSevenFieldsAndFilterGrammar(t *testing.T) {
	for _, key := range []string{"resource", "field", "arguments", "filter", "selections", "sort", "page"} {
		q := Obj{}
		for _, m := range qpObject(t, qpSource(t), "source query") {
			if m.Key != key {
				q = append(q, m)
			}
		}
		qpRefuseSource(t, q, nil)
	}
	for _, extra := range []string{"alias", "fragments", "directives", "nested_arguments", "relationship", "computed", "null_order", "cursor"} {
		qpRefuseSource(t, qpSet(t, qpSource(t), extra, Str("unsupported")), nil)
	}
	for _, op := range []string{"eq", "ne", "lt", "lte", "gt", "gte"} {
		q := qpSet(t, qpSource(t), "filter", qpPredicate(op, qpPath("amount"), qpD("integer", Int(3))))
		got := qpProject(t, q, nil)
		if !semanticEqual(qpField(t, got, "filter"), qpPredicate(op, qpPath("amount"), Int(3))) {
			t.Fatal("literal conversion", op)
		}
	}
	for _, filter := range []Value{Arr{Str("true")}, Arr{Str("false")}, Arr{Str("is_null"), qpPath("x")}, Arr{Str("not"), Arr{Str("is_null"), qpPath("x")}}} {
		qpProject(t, qpSet(t, qpSource(t), "filter", filter), nil)
	}
	for _, op := range []string{"eq", "ne"} {
		qpRefuseSource(t, qpSet(t, qpSource(t), "filter", qpPredicate(op, qpPath("x"), qpD("null"))), nil)
	}
	for _, filter := range []Value{Arr{}, Arr{Str("unknown")}, Arr{Str("and"), Arr{}}, Arr{Str("or"), Arr{}}, Arr{Str("not")}, Arr{Str("not"), qpTrue(), qpTrue()}, Arr{Str("true"), Bool(true)}, qpPredicate("in", qpPath("x"), Arr{}), qpPredicate("eq", Arr{Str("")}, qpD("integer", Int(3)))} {
		qpRefuseSource(t, qpSet(t, qpSource(t), "filter", filter), nil)
	}
	for _, page := range []Value{Obj{}, Obj{{Key: "limit", Val: Int(0)}}, Obj{{Key: "offset", Val: Int(0)}}} {
		qpProject(t, qpSet(t, qpSource(t), "page", page), nil)
	}
	for _, page := range []Value{Obj{{Key: "limit", Val: Float(0)}}, Obj{{Key: "offset", Val: Int(-1)}}, Obj{{Key: "limit", Val: Bool(true)}}, Obj{{Key: "cursor", Val: Str("x")}}, Obj{{Key: "cursor", Val: Int(1)}}} {
		qpRefuseSource(t, qpSet(t, qpSource(t), "page", page), nil)
	}
	// Identities are exact opaque UTF-8 strings; no operation, identifier, URI,
	// ASCII, or noncharacter policy is imported from unrelated protocol fields.
	for _, s := range []string{"resource with spaces", "資源", "x\x00y", "\ufdd0", strings.Repeat("x", 129)} {
		q := qpSet(t, qpSet(t, qpSource(t), "resource", Str(s)), "field", Str(s))
		got := qpProject(t, q, nil)
		if qpField(t, got, "resource") != Str(s) || qpField(t, got, "field") != Str(s) {
			t.Fatal("identity normalization")
		}
	}
}
func TestQueryProjectPermutationAndPrecedenceLaws(t *testing.T) {
	paths := Arr{qpPath("a"), qpPath("z"), qpPath("\ue000"), qpPath("\U0001f600")}
	predicates := Arr{}
	descriptors := Arr{}
	for _, path := range paths {
		predicates = append(predicates, qpPredicate("eq", path, qpD("integer", Int(3))))
		descriptors = append(descriptors, qpD("string", qpArrayItem(t, path, 0, "source permutation path")))
	}
	check := func(left, right Value, equal bool) {
		t.Helper()
		l, r := qpProject(t, left, nil), qpProject(t, right, nil)
		sameBytes := bytes.Equal(qpBytes(t, l, nil), qpBytes(t, r, nil))
		sameRequest := qpRequest(t, l, nil) == qpRequest(t, r, nil)
		if sameBytes != equal || sameRequest != equal {
			t.Fatal("permutation/inequality law")
		}
	}
	for i := 0; i < 4; i++ {
		for j := 0; j < 4; j++ {
			for k := 0; k < 4; k++ {
				for l := 0; l < 4; l++ {
					if i == j || i == k || i == l || j == k || j == l || k == l {
						continue
					}
					indices := []int{i, j, k, l}
					p, c, d := Arr{}, Arr{}, Arr{}
					for _, n := range indices {
						p = append(p, paths[n])
						c = append(c, predicates[n])
						d = append(d, descriptors[n])
					}
					check(qpSet(t, qpSource(t), "selections", paths), qpSet(t, qpSource(t), "selections", append(p, paths[i])), true)
					for _, op := range []string{"and", "or"} {
						left := qpSet(t, qpSource(t), "filter", Arr{Str(op), predicates})
						right := qpSet(t, qpSource(t), "filter", Arr{Str(op), c})
						check(left, right, true)
						check(left, qpSet(t, right, "filter", Arr{Str(op), append(append(Arr{}, c...), predicates[i])}), false)
					}
					check(qpSet(t, qpSource(t), "filter", qpPredicate("in", qpPath("x"), descriptors)), qpSet(t, qpSource(t), "filter", qpPredicate("in", qpPath("x"), append(d, descriptors[i]))), true)
				}
			}
		}
	}
	a, b := Arr{qpPath("a"), Str("asc")}, Arr{qpPath("b"), Str("desc")}
	check(qpSet(t, qpSource(t), "sort", Arr{a, b}), qpSet(t, qpSource(t), "sort", Arr{b, a}), false)
	qpRefuseSource(t, qpSet(t, qpSource(t), "sort", Arr{a, a}), nil)
	check(qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD("integer", Int(3))}}), qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD("float", Float(3))}}), false)
	check(qpSet(t, qpSource(t), "arguments", Obj{}), qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD("null")}}), false)
	check(qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD("float", Float(math.Copysign(0, -1)))}}), qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD("float", Float(0))}}), true)
	two := Arr{qpD("integer", Int(3)), qpD("float", Float(3))}
	got := qpProject(t, qpSet(t, qpSource(t), "filter", qpPredicate("in", qpPath("x"), two)), nil)
	if len(qpArray(t, qpArrayItem(t, qpField(t, got, "filter"), 2, "projected in filter"), "projected in members")) != 2 {
		t.Fatal("in set merged numeric tags")
	}
}
func TestQueryProjectSymmetricAndTypedBounds(t *testing.T) {
	for _, sign := range []int64{-1, 1} {
		for _, kind := range []string{"integer", "float"} {
			for _, delta := range []int64{0, 1} {
				n := sign * (9007199254740991 + delta)
				var scalar Value = Int(n)
				if kind == "float" {
					scalar = Float(float64(n))
				}
				q := qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD(kind, scalar)}})
				if delta == 0 {
					qpProject(t, q, nil)
				} else {
					qpRefuseSource(t, q, nil)
				}
			}
		}
	}
	for _, key := range []string{"integer_magnitude", "float_magnitude"} {
		b, err := BoundsNew(map[string]int{key: 3})
		if err != nil {
			t.Fatal(err)
		}
		kind := "integer"
		var scalar Value = Int(3)
		if key == "float_magnitude" {
			kind = "float"
			scalar = Float(3)
		}
		qpProject(t, qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD(kind, scalar)}}), &b)
		for _, n := range []int64{-4, 4} {
			scalar = Int(n)
			if kind == "float" {
				scalar = Float(float64(n))
			}
			qpRefuseSource(t, qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD(kind, scalar)}}), &b)
		}
	}
	for _, invalid := range []Bounds{{}, func() Bounds { b := BoundsMaximum(); b.Depth++; return b }()} {
		qpRefuseSource(t, qpSource(t), &invalid)
	}
	q := qpSet(t, qpSource(t), "arguments", Obj{{Key: "value", Val: qpD("string", Str(strings.Repeat("x", 8192)))}})
	qpProject(t, q, nil)
	q = qpSet(t, qpSource(t), "arguments", Obj{{Key: "value", Val: qpD("string", Str(strings.Repeat("x", 8193)))}})
	qpRefuseSource(t, q, nil)
	q = qpSet(t, qpSource(t), "selections", Arr{qpPath("a", "b")})
	b, err := BoundsNew(map[string]int{"path_segments": 2})
	if err != nil {
		t.Fatal(err)
	}
	qpProject(t, q, &b)
	b.PathSegments = 1
	qpRefuseSource(t, q, &b)
	cyclic := Arr{}
	cyclic = append(cyclic, nil)
	cyclic[0] = cyclic
	qpRefuseSource(t, qpSet(t, qpSource(t), "arguments", Obj{{Key: "x", Val: cyclic}}), nil)
	// Discover actual accepted nesting at promotion time with real source/output/
	// artifact/decode/major-2 request calls. No guessed maximum is frozen here.
	accepted := 0
	for depth := 0; depth <= BoundsMaximum().Depth; depth++ {
		f := qpTrue()
		for n := 0; n < depth; n++ {
			f = Arr{Str("and"), Arr{f}}
		}
		source := qpSet(t, qpSource(t), "filter", f)
		p, err := ProjectQuery(source, nil)
		if err != nil {
			break
		}
		raw, e := QueryArtifact(p, nil)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = DecodeQueryArtifact(raw, nil); e != nil {
			t.Fatal(e)
		}
		if _, e = (Profile{}).RequestDigest("query", p, nil); e != nil {
			break
		}
		accepted++
	}
	if accepted != 7 {
		t.Fatal("nesting boundary was not observed")
	}
	t.Logf("QUERY_NESTING accepted_levels=%d maximum_junction_depth=6 first_refused_depth=7; independent cold controls agree", accepted)
}

// Independent cold checks and source-bound mutations have separate entry points.

func TestQuerySourceAndOutputStructuralBounds(t *testing.T) {
	// Every collection is bounded before normalization, including removable
	// duplicates. Source bounds are not discarded just because output gets smaller.
	source := qpSource(t)
	arrayBounds, err := BoundsNew(map[string]int{"array_items": 8})
	if err != nil {
		t.Fatal(err)
	}
	selections := Arr{}
	for i := 0; i < 8; i++ {
		selections = append(selections, qpPath("id"))
	}
	qpProject(t, qpSet(t, source, "selections", selections), &arrayBounds)
	qpRefuseSource(t, qpSet(t, source, "selections", append(selections, qpPath("id"))), &arrayBounds)
	pairs := Arr{}
	for i := 0; i < 8; i++ {
		pairs = append(pairs, Arr{qpPath(fmt.Sprintf("field-%03d", i)), Str("asc")})
	}
	qpProject(t, qpSet(t, source, "sort", pairs), &arrayBounds)
	qpRefuseSource(t, qpSet(t, source, "sort", append(pairs, Arr{qpPath("extra"), Str("asc")})), &arrayBounds)
	object := Obj{}
	for i := 0; i < 64; i++ {
		object = append(object, Member{Key: fmt.Sprintf("arg-%02d", i), Val: qpD("integer", Int(1))})
	}
	qpProject(t, qpSet(t, source, "arguments", object), nil)
	qpRefuseSource(t, qpSet(t, source, "arguments", append(object, Member{Key: "extra", Val: qpD("integer", Int(1))})), nil)
	for _, size := range []int{8192, 8193} {
		q := qpSet(t, source, "selections", Arr{qpPath(strings.Repeat("x", size))})
		if size == 8192 {
			qpProject(t, q, nil)
		} else {
			qpRefuseSource(t, q, nil)
		}
	}
	for _, size := range []int{128, 129} {
		q := qpSet(t, source, "arguments", Obj{{Key: strings.Repeat("x", size), Val: qpD("integer", Int(1))}})
		if size == 128 {
			qpProject(t, q, nil)
		} else {
			qpRefuseSource(t, q, nil)
		}
	}
	projected := qpProject(t, source, nil)
	nodes := qpNodeCount(Arr{Str("q"), typedProjection(projected)})
	if nodes <= qpNodeCount(source) {
		t.Fatal("typed-node fixture must exceed bounded source")
	}
	b, err := BoundsNew(map[string]int{"total_nodes": nodes})
	if err != nil {
		t.Fatal(err)
	}
	qpProject(t, source, &b)
	raw := qpBytes(t, projected, &b)
	if _, err := DecodeQueryArtifact(raw, &b); err != nil {
		t.Fatal("exact typed nodes", err)
	}
	b.TotalNodes--
	qpRefuseSource(t, source, &b)
	qpRefuseOutput(t, projected, &b)
	// A source descriptor's object member order has no effect. Ordinary list order
	// is significant and is never sorted with selections/filter set members.
	left := qpSet(t, source, "arguments", Obj{{Key: "x", Val: qpD("object", Obj{{Key: "a", Val: qpD("integer", Int(1))}, {Key: "b", Val: qpD("integer", Int(2))}})}})
	right := qpSet(t, source, "arguments", Obj{{Key: "x", Val: qpD("object", Obj{{Key: "b", Val: qpD("integer", Int(2))}, {Key: "a", Val: qpD("integer", Int(1))}})}})
	if !bytes.Equal(qpBytes(t, qpProject(t, left, nil), nil), qpBytes(t, qpProject(t, right, nil), nil)) {
		t.Fatal("object order changed artifact")
	}
	left = qpSet(t, source, "arguments", Obj{{Key: "x", Val: qpD("list", Arr{qpD("integer", Int(1)), qpD("integer", Int(2))})}})
	right = qpSet(t, source, "arguments", Obj{{Key: "x", Val: qpD("list", Arr{qpD("integer", Int(2)), qpD("integer", Int(1))})}})
	if bytes.Equal(qpBytes(t, qpProject(t, left, nil), nil), qpBytes(t, qpProject(t, right, nil), nil)) {
		t.Fatal("ordinary list order was sorted")
	}
}

func TestQueryProjectionCompilerBoundary(t *testing.T) {
	run := compilerBoundary(t, "query-projection")
	run("positive", `var _ func(v.Value,*v.Bounds)(v.Value,error)=v.ProjectQuery
var _ func(v.Value,*v.Bounds)([]byte,error)=v.QueryArtifact
var _ func([]byte,*v.Bounds)(v.Value,error)=v.DecodeQueryArtifact
var _ v.Value=v.Obj{}
`, "")
	for _, tc := range []struct{ name, body, diagnostic string }{
		{"untyped-source", `func check(){_,_=v.ProjectQuery(map[string]any{},nil)}`, "does not implement"},
		{"untyped-arguments", `func check(){_,_=v.QueryArtifact([]any{},nil)}`, "does not implement"},
		{"raw-string", `func check(){_,_=v.DecodeQueryArtifact("bytes",nil)}`, "cannot use"},
		{"bounds-value", `func check(){_,_=v.ProjectQuery(v.Obj{},v.BoundsMaximum())}`, "cannot use"},
		{"foreign-algebra", `type foreign struct{}
func(foreign)isValue(){}
var _ v.Value=foreign{}`, "does not implement"},
		{"projection-as-authority", `func check(){p,_:=v.ProjectQuery(v.Obj{},nil);_,_=v.CheckDetachedArtifactEnvelope(p,v.ExpectedArtifact{})}`, "cannot use"},
	} {
		run(tc.name, tc.body, tc.diagnostic)
	}
	t.Log("QUERY_COMPILER positive=1 negative=6; compiler controls are not runtime API refusals")
}

func TestQueryCanonicalNumberReadbackUsesSameBounds(t *testing.T) {
	for _, number := range []float64{-1e15, 1e15} {
		token, err := JcsEncode(Float(number), nil)
		if err != nil {
			t.Fatal(err)
		}
		projected := qpSet(t, qpBase(), "arguments", Obj{{Key: "n", Val: Float(number)}})
		source := qpSet(t, qpSource(t), "arguments", Obj{{Key: "n", Val: qpD("float", Float(number))}})
		b, err := BoundsNew(map[string]int{"number_lexeme_bytes": len(token)})
		if err != nil {
			t.Fatal(err)
		}
		qpProject(t, source, &b)
		raw := qpBytes(t, projected, &b)
		if _, err = DecodeQueryArtifact(raw, &b); err != nil {
			t.Fatal("exact canonical number ceiling", err)
		}
		b.NumberLexemeBytes--
		qpProject(t, source, &b)
		qpRefuseOutput(t, projected, &b)
		qpRefuseBytes(t, raw, &b)
	}
}

func TestQueryActualRequestBindingAndNoAuthority(t *testing.T) {
	projected := qpProject(t, qpSource(t), nil)
	raw := qpBytes(t, projected, nil)
	decoded, err := DecodeQueryArtifact(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(qpObject(t, decoded, "decoded query")) != 7 {
		t.Fatal("query returned extra result members")
	}
	digest, err := ArtifactDigest(raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, e, p, _, hs := artifactFixture(t)
	p.CastArguments, e.CastArguments = decoded, decoded
	p.ArtifactDigest, e.ArtifactDigest = digest, digest
	p.ArtifactFormat, e.ArtifactFormat = qpFormat, qpFormat
	si, err := DetachedArtifactProofSigningInput(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Proof, err = AssembleDetachedArtifactCompact(si, ed25519.Sign(hs, signingInputMessage(si)), nil)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := CheckDetachedArtifactEnvelope(c, e)
	if err != nil {
		t.Fatal("real signed binding control", err)
	}
	if facts.Authorization != AuthorizationNotEvaluated {
		t.Fatal("verification became authority")
	}
	e.CastArguments = qpSet(t, decoded, "resource", Str("different"))
	if _, err = CheckDetachedArtifactEnvelope(c, e); err != ErrInvalid {
		t.Fatal("request/query equality was omitted")
	}
	major2, err := (Profile{}).RequestDigest("query", decoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	major1, err := RequestDigest("query", decoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if major1 == major2 {
		t.Fatal("major-1 digest substituted for configured major-2 binding")
	}
	other, err := (Profile{}).RequestDigest("other", decoded, nil)
	if err != nil {
		t.Fatal(err)
	}
	if major2 == other {
		t.Fatal("operation omitted from native request binding")
	}
}

func TestQueryMinimumOperationPreflightAndValueNameBounds(t *testing.T) {
	source := qpSource(t)
	projected := qpProject(t, source, nil)
	raw := qpBytes(t, projected, nil)
	minimum, err := canonicalRequestBytes("q", projected, BoundsMaximum())
	if err != nil {
		t.Fatal(err)
	}
	if len(minimum) <= len(raw) {
		t.Fatal("minimum-request bound fixture is vacuous")
	}
	b, err := BoundsNew(map[string]int{"jcs_bytes": len(minimum)})
	if err != nil {
		t.Fatal(err)
	}
	qpProject(t, source, &b)
	qpBytes(t, projected, &b)
	if _, err = DecodeQueryArtifact(raw, &b); err != nil {
		t.Fatal("exact necessary request ceiling", err)
	}
	b.JCSBytes--
	qpRefuseSource(t, source, &b)
	qpRefuseOutput(t, projected, &b)
	qpRefuseBytes(t, raw, &b)
	// A legal one-byte operation is necessary only. A longer host-configured
	// operation may exceed the same actual P byte limit and still must be checked.
	b.JCSBytes++
	if _, err = (Profile{}).RequestDigest(strings.Repeat("q", 128), projected, &b); err != ErrInvalid {
		t.Fatal("minimum preflight became actual operation approval")
	}
	b, err = BoundsNew(map[string]int{"operation_bytes": 1, "key_bytes": 10, "string_bytes": 129})
	if err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("x", 129)
	q := qpSet(t, qpSet(t, qpSet(t, source, "resource", Str(value)), "field", Str("query field with spaces")), "selections", Arr{qpPath(value)})
	p := qpProject(t, q, &b)
	encoded := qpBytes(t, p, &b)
	if _, err = DecodeQueryArtifact(encoded, &b); err != nil {
		t.Fatal("path/resource/field values used a name/operation ceiling", err)
	}
	if _, err = (Profile{}).RequestDigest("query", p, &b); err != ErrInvalid {
		t.Fatal("host operation bound was bypassed")
	}
	qpRefuseSource(t, qpSet(t, q, "selections", Arr{qpPath(value + "x")}), &b)
	qpRefuseSource(t, qpSet(t, q, "resource", Str(value+"x")), &b)
	qpRefuseSource(t, qpSet(t, q, "field", Str(value+"x")), &b)
	qpRefuseSource(t, qpSet(t, q, "arguments", Obj{{Key: strings.Repeat("k", 11), Val: qpD("null")}}), &b)
}

func TestQueryProjectionDoesNotPromiseArtifactSuccess(t *testing.T) {
	// Descriptor-kind labels are structural metadata, not projected string data.
	// The actual output's longest string here is the seven-byte resource identity.
	labels, err := BoundsNew(map[string]int{"string_bytes": 7})
	if err != nil {
		t.Fatal(err)
	}
	enumSource := qpSet(t, qpSource(t), "arguments", Obj{{Key: "value", Val: qpD("enumeration", Str("READY"))}})
	enumProjected := qpProject(t, enumSource, &labels)
	if qpField(t, qpField(t, enumProjected, "arguments"), "value") != Str("READY") {
		t.Fatal("source label affected projected string")
	}
	source := qpSet(t, qpSource(t), "arguments", Obj{{Key: "value", Val: qpD("float", Float(3))}})
	b, err := BoundsNew(map[string]int{"integer_magnitude": 1})
	if err != nil {
		t.Fatal(err)
	}
	projected := qpProject(t, source, &b)
	if qpField(t, qpField(t, projected, "arguments"), "value") != Float(3) {
		t.Fatal("pure projection changed native Float")
	}
	if _, err = (Profile{}).RequestDigest("query", projected, &b); err != nil {
		t.Fatal("typed request rejected independent Float magnitude", err)
	}
	negativeSource := qpSet(t, source, "arguments", Obj{{Key: "value", Val: qpD("float", Float(-3))}})
	negative := qpProject(t, negativeSource, &b)
	if _, err = (Profile{}).RequestDigest("query", negative, &b); err != nil {
		t.Fatal("negative Float request rejected by integer ceiling", err)
	}
	qpRefuseOutput(t, negative, &b)
	raw := qpBytes(t, projected, nil)
	// Canonical typed Float3 renders payload3. Artifact readback applies its
	// ordinary integer-lexeme ceiling; pure projection must not inherit that gate.
	qpRefuseOutput(t, projected, &b)
	qpRefuseBytes(t, raw, &b)
	for _, key := range []string{"artifact_bytes", "json_bytes"} {
		bounds, err := BoundsNew(map[string]int{key: 1})
		if err != nil {
			t.Fatal(err)
		}
		p := qpProject(t, source, &bounds)
		if !semanticEqual(p, projected) {
			t.Fatal("artifact-only ceiling changed pure projection")
		}
		qpRefuseOutput(t, p, &bounds)
		qpRefuseBytes(t, raw, &bounds)
	}
}

// Descriptor wrappers are carriage grammar. Budget the semantic source before
// any duplicate removal, then independently check the smaller normalized P.
func qpRepeatedInSource(t *testing.T, count int, literal Value) Value {
	t.Helper()
	values := make(Arr, count)
	for i := range values {
		values[i] = literal
	}
	query := qpOutput(Obj{}, qpPredicate("in", qpPath("n"), values), Arr{}, Arr{}, Obj{})
	return qpSet(t, qpSet(t, query, "resource", Str("r")), "field", Str("f"))
}

func TestQuerySourceSemanticBudget(t *testing.T) {
	for _, scenario := range []struct {
		limit          int
		valid, invalid []int
	}{
		{42, []int{1, 30}, []int{31}},
		{100, []int{1, 30, 88}, []int{89, 100}},
	} {
		b, err := BoundsNew(map[string]int{"total_nodes": scenario.limit})
		if err != nil {
			t.Fatal(err)
		}
		for _, count := range append(append([]int{}, scenario.valid...), scenario.invalid...) {
			t.Run(fmt.Sprintf("nodes%d-members%d", scenario.limit, count), func(t *testing.T) {
				source := qpRepeatedInSource(t, count, qpD("integer", Int(1)))
				maximum := qpProject(t, source, nil)
				if nodes := qpNodeCount(Arr{Str("q"), typedProjection(maximum)}); nodes != 41 {
					t.Fatalf("normalized typed P nodes: got %d want41", nodes)
				}
				if _, err := canonicalRequestBytes("q", maximum, b); err != nil {
					t.Fatal("normalized P must fit", err)
				}
				expectedArtifact := qpBytes(t, maximum, &b)
				valid := false
				for _, n := range scenario.valid {
					if n == count {
						valid = true
					}
				}
				if valid {
					projected := qpProject(t, source, &b)
					if !semanticEqual(projected, maximum) || !bytes.Equal(qpBytes(t, projected, &b), expectedArtifact) {
						t.Fatal("source budget changed normalized value")
					}
				} else {
					qpRefuseSource(t, source, &b)
				}
			})
		}
	}
	// Raw width remains bounded even though normalization can remove duplicates.
	b, err := BoundsNew(map[string]int{"total_nodes": 100, "array_items": 30})
	if err != nil {
		t.Fatal(err)
	}
	qpProject(t, qpRepeatedInSource(t, 30, qpD("integer", Int(1))), &b)
	b.ArrayItems--
	qpRefuseSource(t, qpRepeatedInSource(t, 30, qpD("integer", Int(1))), &b)
}
func TestQuerySourceSemanticBudgetContexts(t *testing.T) {
	b, err := BoundsNew(map[string]int{"total_nodes": 100})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		extra  int
		change func(Value) Value
	}{
		{"argument-scalar", 1, func(q Value) Value { return qpSet(t, q, "arguments", Obj{{Key: "x", Val: qpD("integer", Int(1))}}) }},
		{"argument-object-list", 4, func(q Value) Value {
			return qpSet(t, q, "arguments", Obj{{Key: "x", Val: qpD("object", Obj{{Key: "items", Val: qpD("list", Arr{qpD("integer", Int(1)), qpD("float", Float(1))})}})}})
		}},
		{"filter-junction", 3, func(q Value) Value { return qpSet(t, q, "filter", Arr{Str("and"), Arr{qpField(t, q, "filter")}}) }},
		{"filter-comparison-object-list", 11, func(q Value) Value {
			operand := qpD("object", Obj{{Key: "items", Val: qpD("list", Arr{qpD("integer", Int(1)), qpD("float", Float(1))})}})
			return qpSet(t, q, "filter", Arr{Str("and"), Arr{qpField(t, q, "filter"), qpPredicate("eq", qpPath("x"), operand)}})
		}},
		{"filter-not", 2, func(q Value) Value { return qpSet(t, q, "filter", Arr{Str("not"), qpField(t, q, "filter")}) }},
		{"filter-path-kind-names", 1, func(q Value) Value {
			values := qpArrayItem(t, qpField(t, q, "filter"), 2, "in members")
			return qpSet(t, q, "filter", qpPredicate("in", qpPath("integer", "list"), values))
		}},
		{"selection-kind-names", 3, func(q Value) Value { return qpSet(t, q, "selections", Arr{qpPath("object", "null")}) }},
		{"sort-kind-names", 5, func(q Value) Value { return qpSet(t, q, "sort", Arr{Arr{qpPath("list", "integer"), Str("asc")}}) }},
		{"page", 2, func(q Value) Value {
			return qpSet(t, q, "page", Obj{{Key: "limit", Val: Int(1)}, {Key: "offset", Val: Int(0)}})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, delta := range []int{0, 1} {
				count := 88 - tc.extra + delta
				source := tc.change(qpRepeatedInSource(t, count, qpD("integer", Int(1))))
				maximum := qpProject(t, source, nil)
				if _, err := canonicalRequestBytes("q", maximum, b); err != nil {
					t.Fatal("normalized sibling P must fit", err)
				}
				if delta == 0 {
					qpProject(t, source, &b)
				} else {
					qpRefuseSource(t, source, &b)
				}
			}
		})
	}
	for _, literal := range []Value{qpD("boolean", Bool(true)), qpD("integer", Int(1)), qpD("float", Float(1)), qpD("string", Str("integer")), qpD("enumeration", Str("READY"))} {
		qpProject(t, qpRepeatedInSource(t, 88, literal), &b)
		qpRefuseSource(t, qpRepeatedInSource(t, 89, literal), &b)
	}
	composite := qpD("object", Obj{{Key: "items", Val: qpD("list", Arr{qpD("integer", Int(1)), qpD("float", Float(1))})}})
	for _, count := range []int{22, 23} {
		source := qpRepeatedInSource(t, count, composite)
		maximum := qpProject(t, source, nil)
		if _, err := canonicalRequestBytes("q", maximum, b); err != nil {
			t.Fatal("normalized composite P must fit", err)
		}
		if count == 22 {
			qpProject(t, source, &b)
		} else {
			qpRefuseSource(t, source, &b)
		}
	}

}

func TestQuerySourceBudgetWalkBounds(t *testing.T) {
	walk := func(source Value, b Bounds) (bool, int) {
		nodes := 0
		valid := queryProjectionSourceShape(source, b, 1, &nodes)
		return valid, nodes
	}
	b := BoundsMaximum()
	for _, count := range []int{1, 30, 88} {
		valid, nodes := walk(qpRepeatedInSource(t, count, qpD("integer", Int(1))), b)
		if !valid || nodes != 12+count {
			t.Fatalf("semantic nodes: valid=%v got%d want%d", valid, nodes, 12+count)
		}
	}
	// Source depth is semantic: each list payload is one level, not the DTO
	// array that carries its label. This check concerns the pre-copy budget;
	// the independent transformed-P depth check still runs in ProjectQuery.
	b.Depth = 3
	one := qpSet(t, qpRepeatedInSource(t, 1, qpD("integer", Int(1))), "arguments", Obj{{Key: "x", Val: qpD("list", Arr{qpD("null")})}})
	if valid, _ := walk(one, b); !valid {
		t.Fatal("exact source list depth")
	}
	two := qpSet(t, one, "arguments", Obj{{Key: "x", Val: qpD("list", Arr{qpD("list", Arr{qpD("null")})})}})
	if valid, _ := walk(two, b); valid {
		t.Fatal("source depth plusone accepted")
	}
	objectOne := qpSet(t, one, "arguments", Obj{{Key: "x", Val: qpD("object", Obj{})}})
	if valid, _ := walk(objectOne, b); !valid {
		t.Fatal("exact source object depth")
	}
	objectTwo := qpSet(t, one, "arguments", Obj{{Key: "x", Val: qpD("object", Obj{{Key: "child", Val: qpD("object", Obj{})}})}})
	if valid, _ := walk(objectTwo, b); valid {
		t.Fatal("source object depth plusone accepted")
	}
	b = BoundsMaximum()
	b.ObjectMembers = 7
	members := Obj{}
	for i := 0; i < 7; i++ {
		members = append(members, Member{Key: fmt.Sprint(i), Val: qpD("null")})
	}
	query := qpSet(t, qpRepeatedInSource(t, 1, qpD("integer", Int(1))), "arguments", members)
	if valid, _ := walk(query, b); !valid {
		t.Fatal("exact source object width")
	}
	if valid, _ := walk(qpSet(t, query, "arguments", append(members, Member{Key: "extra", Val: qpD("null")})), b); valid {
		t.Fatal("source object width plusone accepted")
	}
	if valid, _ := walk(qpSet(t, query, "extra", Str("value")), b); valid {
		t.Fatal("source root width plusone accepted")
	}
	b = BoundsMaximum()
	b.ArrayItems = 4
	items := Arr{qpD("null"), qpD("integer", Int(1)), qpD("float", Float(1)), qpD("string", Str("list"))}
	query = qpSet(t, qpRepeatedInSource(t, 1, qpD("integer", Int(1))), "arguments", Obj{{Key: "x", Val: qpD("list", items)}})
	if valid, _ := walk(query, b); !valid {
		t.Fatal("exact source array width")
	}
	query = qpSet(t, query, "arguments", Obj{{Key: "x", Val: qpD("list", append(items, qpD("null")))}})
	if valid, _ := walk(query, b); valid {
		t.Fatal("source array width plusone accepted")
	}
	// An empty container or scalar can be the last semantic source node. A
	// later sibling must not be needed to enforce the aggregate node ceiling.
	for _, literal := range []Value{qpD("list", Arr{}), qpD("integer", Int(1))} {
		last := qpSet(t, qpRepeatedInSource(t, 1, qpD("integer", Int(1))), "arguments", Obj{{Key: "last", Val: literal}})
		ordered := Obj{}
		for _, member := range qpObject(t, last, "source order") {
			if member.Key != "arguments" {
				ordered = append(ordered, member)
			}
		}
		ordered = append(ordered, Member{Key: "arguments", Val: qpField(t, last, "arguments")})
		exact := BoundsMaximum()
		exact.TotalNodes = 14
		if valid, nodes := walk(ordered, exact); !valid || nodes != 14 {
			t.Fatal("last source node exact bound", valid, nodes)
		}
		exact.TotalNodes--
		if valid, _ := walk(ordered, exact); valid {
			t.Fatal("last source node exceeded aggregate bound")
		}
	}
	// Caller-constructed descriptor/filter cycles terminate at native bounds.
	cyclic := make(Arr, 2)
	cyclic[0] = Str("list")
	cyclic[1] = Arr{cyclic}
	query = qpSet(t, qpRepeatedInSource(t, 1, qpD("integer", Int(1))), "arguments", Obj{{Key: "cycle", Val: cyclic}})
	if valid, _ := walk(query, BoundsMaximum()); valid {
		t.Fatal("descriptor cycle accepted")
	}
	filter := Arr{Str("not"), nil}
	filter[1] = filter
	if valid, _ := walk(qpSet(t, qpRepeatedInSource(t, 1, qpD("integer", Int(1))), "filter", filter), BoundsMaximum()); valid {
		t.Fatal("filter cycle accepted")
	}
}

func TestQueryNonemptyIdentitiesAndInNullPolicy(t *testing.T) {
	qpProject(t, qpSource(t), nil)
	output := qpProject(t, qpSource(t), nil)
	qpBytes(t, output, nil)
	for _, key := range []string{"resource", "field"} {
		t.Run("empty "+key, func(t *testing.T) {
			qpRefuseSource(t, qpSet(t, qpSource(t), key, Str("")), nil)
			qpRefuseOutput(t, qpSet(t, output, key, Str("")), nil)
		})
	}
	for _, values := range []Arr{{qpD("null")}, {qpD("integer", Int(1)), qpD("null")}, {qpD("null"), qpD("integer", Int(1))}} {
		t.Run(fmt.Sprintf("in null %d", len(values)), func(t *testing.T) {
			qpRefuseSource(t, qpSet(t, qpSource(t), "filter", qpPredicate("in", qpPath("x"), values)), nil)
		})
	}
	for _, values := range []Arr{{Null{}}, {Int(1), Null{}}, {Null{}, Int(1)}} {
		t.Run(fmt.Sprintf("output in null %d", len(values)), func(t *testing.T) {
			qpRefuseOutput(t, qpSet(t, output, "filter", qpPredicate("in", qpPath("x"), values)), nil)
		})
	}
	// Explicit null remains an argument value; is_null is its predicate encoding.
	qpProject(t, qpSet(t, qpSource(t), "arguments", Obj{{Key: "nullable", Val: qpD("null")}}), nil)
	qpProject(t, qpSet(t, qpSource(t), "filter", qpPredicate("is_null", qpPath("x"))), nil)
}
