package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// One official corpus pin. Saved engine-linked rows carry capture provenance;
// this pure consumer compares their bytes and does not execute a query engine.
const queryProjectionCorpusIndexPin = "c1d5798a67ac9e6e7cfb1b57b02fcf1990d83119c46199d7f863fbc744267cec"
const queryProjectionCorpusRoot = "conformance/priv/conformance/application-profiles/query-projection"

type qpCorpusFile struct {
	Path   string `json:"path"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type qpCorpusIndex struct {
	Format            string         `json:"artifact_format"`
	Reference         string         `json:"reference_source_sha256"`
	DigestReference   string         `json:"independent_digest_reference_sha256"`
	Schema            string         `json:"input_schema_sha256"`
	Files             []qpCorpusFile `json:"files"`
	CaseCount         int            `json:"case_count"`
	Counts            map[string]int `json:"counts"`
	RelationCount     int            `json:"relation_count"`
	Capture           *string        `json:"engine_capture_receipt_sha256"`
	EngineOriginCount int            `json:"engine_origin_count"`
}
type qpCorpusVerdict struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}
type qpCorpusRequest struct {
	Verdict  string   `json:"verdict"`
	Preimage []string `json:"preimage_hex_chunks"`
	Digest   string   `json:"digest_hex"`
	Base64   string   `json:"digest_base64url"`
}
type qpCorpusExpected struct {
	Verdict              string          `json:"verdict"`
	Reason               string          `json:"reason"`
	Phase                string          `json:"phase"`
	APIExecuted          *bool           `json:"api_executed"`
	Typed                []string        `json:"projected_typed_json_hex_chunks"`
	Projection           []string        `json:"projection_jcs_hex_chunks"`
	Artifact             qpCorpusVerdict `json:"artifact"`
	Decode               qpCorpusVerdict `json:"decode_artifact"`
	ArtifactHex          []string        `json:"artifact_hex_chunks"`
	ArtifactBase64       []string        `json:"artifact_base64url_chunks"`
	ArtifactDigest       string          `json:"artifact_digest_hex"`
	ArtifactDigestBase64 string          `json:"artifact_digest_base64url"`
	Request              qpCorpusRequest `json:"configured_request"`
}
type qpCorpusRecipe struct {
	Path  []any  `json:"path"`
	Kind  string `json:"kind"`
	Value any    `json:"value"`
}
type qpCorpusCase struct {
	ID        string            `json:"id"`
	Surface   string            `json:"surface"`
	Bounds    map[string]int    `json:"bounds"`
	Operation string            `json:"configured_operation"`
	Origin    map[string]string `json:"origin"`
	Class     string            `json:"obligation_class"`
	Input     []string          `json:"input_json_hex_chunks"`
	Recipes   []qpCorpusRecipe  `json:"runtime_recipes"`
	Expected  qpCorpusExpected  `json:"expected"`
}
type qpCorpusRelation struct {
	Kind  string `json:"kind"`
	Left  string `json:"left"`
	Right string `json:"right"`
}
type qpCorpusMaterial struct {
	Projection []byte
	Artifact   []byte
}

func qpCorpusJSON(t *testing.T, raw []byte, target any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		t.Fatal("independent metadata", err)
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		t.Fatal("metadata trailing value")
	}
}
func qpCorpusHex(t *testing.T, chunks []string) []byte {
	t.Helper()
	out, err := hex.DecodeString(strings.Join(chunks, ""))
	if err != nil {
		t.Fatal(err)
	}
	return out
}
func qpCorpusLoad(t *testing.T) (qpCorpusIndex, []qpCorpusCase, []qpCorpusRelation) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(queryProjectionCorpusRoot, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != queryProjectionCorpusIndexPin {
		t.Fatal("query corpus index drift")
	}
	var index qpCorpusIndex
	qpCorpusJSON(t, raw, &index)
	names := []string{"projection-cases-a.json", "projection-cases-b.json", "projection-cases-c.json", "projection-cases-d.json", "projection-cases-e.json", "projection-cases-f.json", "relations.json"}
	entries, err := os.ReadDir(queryProjectionCorpusRoot)
	if err != nil {
		t.Fatal(err)
	}
	actual := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			t.Fatal("unexpected corpus directory")
		}
		actual = append(actual, entry.Name())
	}
	sort.Strings(actual)
	wanted := append(append([]string{}, names...), "index.json")
	sort.Strings(wanted)
	if !qpCorpusStringsEqual(actual, wanted) || len(index.Files) != len(names) {
		t.Fatal("closed corpus file census")
	}
	rows := []qpCorpusCase{}
	relations := []qpCorpusRelation{}
	seen := map[string]bool{}
	for _, file := range index.Files {
		if seen[file.Path] || !qpCorpusStringIn(file.Path, names) {
			t.Fatal("indexed file identity")
		}
		seen[file.Path] = true
		data, e := os.ReadFile(filepath.Join(queryProjectionCorpusRoot, file.Path))
		if e != nil {
			t.Fatal(e)
		}
		if len(data) != file.Bytes || len(data) > 65536 || fmt.Sprintf("%x", sha256.Sum256(data)) != file.SHA256 {
			t.Fatal("indexed file hash/bytes", file.Path)
		}
		if file.Path == "relations.json" {
			qpCorpusJSON(t, data, &relations)
		} else {
			var part struct {
				Cases []qpCorpusCase `json:"cases"`
			}
			qpCorpusJSON(t, data, &part)
			rows = append(rows, part.Cases...)
		}
	}
	ids := map[string]bool{}
	counts := map[string]int{}
	captures := map[string]bool{}
	for _, row := range rows {
		if row.ID == "" || ids[row.ID] || !qpCorpusStringIn(row.Class, []string{"native_runtime", "runtime_or_static", "raw_bytes"}) {
			t.Fatal("case identity/obligation class")
		}
		switch row.Origin["kind"] {
		case "constructed_table":
			if len(row.Origin) != 1 {
				t.Fatal("constructed origin shape")
			}
		case "engine_capture":
			capture := row.Origin["capture_id"]
			if len(row.Origin) != 2 || capture == "" || captures[capture] || len(row.Recipes) != 0 || row.Class != "native_runtime" {
				t.Fatal("engine capture origin/unaltered input")
			}
			captures[capture] = true
		default:
			t.Fatal("unknown origin")
		}
		ids[row.ID] = true
		counts[row.Expected.Verdict]++
	}
	if index.Format != qpFormat || len(rows) != 152 || index.CaseCount != 152 || index.RelationCount != 31 || len(relations) != 31 || index.EngineOriginCount != 8 || len(captures) != 8 || index.Capture == nil || *index.Capture != "ed3d1a7b6f5e009750d39ea60e1a2884fd2d1de5460ddfb40746b99ff5550659" {
		t.Fatal("provisional corpus census")
	}
	for k, v := range map[string]int{"valid": 69, "invalid": 80, "construction_refusal": 3} {
		if counts[k] != v || index.Counts[k] != v {
			t.Fatal("corpus verdict census")
		}
	}
	for _, r := range relations {
		if !ids[r.Left] || !ids[r.Right] || !qpCorpusStringIn(r.Kind, []string{"equal", "unequal", "projection_equal"}) {
			t.Fatal("relation identity")
		}
	}
	return index, rows, relations
}
func qpCorpusStringsEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
func qpCorpusStringIn(value string, values []string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func TestQueryProjectionColdCorpus(t *testing.T) {
	_, rows, relations := qpCorpusLoad(t)
	materials := map[string]qpCorpusMaterial{}
	partition := map[string]int{}
	verdicts := map[string]int{}
	surfaces := map[string]int{}
	calls := map[string]int{}
	for _, row := range rows {
		t.Run(row.ID, func(t *testing.T) {
			b, err := BoundsNew(row.Bounds)
			if row.Expected.Verdict == "construction_refusal" {
				if err != ErrInvalid || row.Class != "native_runtime" {
					t.Fatal("actual Bounds constructor refusal required", err)
				}
				partition["bounds_constructor"]++
				t.Log("phase=bounds_constructor; ProjectQuery not invoked")
				return
			}
			if err != nil {
				t.Fatal("bounds unexpectedly unconstructible", err)
			}
			var input any
			qpCorpusJSON(t, qpCorpusHex(t, row.Input), &input)
			input = qpCorpusRestore(t, input, row.Recipes)
			var value Value
			var raw []byte
			switch row.Surface {
			case "project":
				value, err = ProjectQuery(qpCorpusSource(t, input), &b)
			case "artifact":
				value = qpCorpusRuntime(t, input.(map[string]any)["runtime_algebra"])
				raw, err = QueryArtifact(value, &b)
			case "decode":
				raw = qpCorpusHex(t, []string{input.(map[string]any)["raw_hex"].(string)})
				value, err = DecodeQueryArtifact(raw, &b)
			default:
				t.Fatal("unknown named surface")
			}
			partition["api"]++
			surfaces[row.Surface]++
			calls[row.Surface]++
			if row.Expected.Verdict == "invalid" {
				if err != ErrInvalid || value != nil && row.Surface != "artifact" || raw != nil && row.Surface == "artifact" {
					t.Fatalf("actual API refusal: value=%#v raw=%q err=%v", value, raw, err)
				}
				verdicts["invalid"]++
				t.Log("phase=api; verdict=invalid; original kind/value preserved")
				return
			}
			if row.Expected.Verdict != "valid" || err != nil {
				t.Fatal("unexpected named API verdict", err)
			}
			verdicts["valid"]++
			material := qpCorpusCompare(t, row, value, &b, calls)
			materials[row.ID] = material
			if row.Surface == "artifact" && !bytes.Equal(raw, material.Artifact) {
				t.Fatal("primary artifact bytes")
			}
			t.Log("phase=api; verdict=valid")
		})
	}
	if t.Failed() {
		t.FailNow()
	}
	for _, r := range relations {
		left, lok := materials[r.Left]
		right, rok := materials[r.Right]
		if !lok || !rok {
			t.Fatal("relation valid material")
		}
		switch r.Kind {
		case "projection_equal":
			if !bytes.Equal(left.Projection, right.Projection) {
				t.Fatal("projection relation", r)
			}
		case "equal", "unequal":
			if left.Artifact == nil || right.Artifact == nil || bytes.Equal(left.Artifact, right.Artifact) != (r.Kind == "equal") {
				t.Fatal("artifact relation", r)
			}
		}
	}
	if partition["api"]+partition["bounds_constructor"] != 152 || partition["bounds_constructor"] != 3 {
		t.Fatal("actual obligation partition")
	}
	t.Logf("QUERY_COLD rows=152 primary_partition=%v primary_api_surfaces=%v primary_api_verdicts=%v actual_calls=%v relations=%d scalar_constructor=0 static=0 engine_origin=8; saved_capture_provenance_not_engine_execution=true", partition, surfaces, verdicts, calls, len(relations))
}
func qpCorpusCompare(t *testing.T, row qpCorpusCase, value Value, b *Bounds, calls map[string]int) qpCorpusMaterial {
	t.Helper()
	e := row.Expected
	var expected any
	qpCorpusJSON(t, qpCorpusHex(t, e.Typed), &expected)
	if !toolCallCorpusTypedEqual(value, expected) {
		t.Fatal("independent typed projection differs")
	}
	body, err := JcsEncode(typedProjection(value), b)
	calls["typed_jcs"]++
	if err != nil || !bytes.Equal(body, qpCorpusHex(t, e.Projection)) {
		t.Fatal("independent typed JCS bytes", err)
	}
	actual, err := QueryArtifact(value, b)
	calls["artifact"]++
	if e.Artifact.Verdict == "invalid" {
		if err != ErrInvalid || actual != nil || e.Decode.Verdict != "not_invoked" || len(e.ArtifactHex) != 0 {
			t.Fatal("independent Project/artifact stage separation")
		}
	} else {
		want := qpCorpusHex(t, e.ArtifactHex)
		if err != nil || !bytes.Equal(actual, want) || Base64urlEncode(actual) != strings.Join(e.ArtifactBase64, "") {
			t.Fatal("independent artifact bytes/base64", err)
		}
		digest, digestErr := ArtifactDigest(actual, b)
		calls["artifact_digest"]++
		if digestErr != nil || fmt.Sprintf("%x", digest) != e.ArtifactDigest || Base64urlEncode(digest[:]) != e.ArtifactDigestBase64 {
			t.Fatal("independent artifact digest", digestErr)
		}
		decoded, decodeErr := DecodeQueryArtifact(actual, b)
		calls["decode"]++
		if decodeErr != nil || e.Decode.Verdict != "valid" {
			t.Fatal("independent artifact inverse", decodeErr)
		}
		again, encodeErr := JcsEncode(typedProjection(decoded), b)
		calls["typed_jcs"]++
		if encodeErr != nil || !bytes.Equal(body, again) {
			t.Fatal("typed inverse byte identity", encodeErr)
		}
	}
	request, requestErr := canonicalRequestBytes(row.Operation, value, *b)
	calls["request_preimage"]++
	digest, digestErr := (Profile{}).RequestDigest(row.Operation, value, b)
	calls["request_digest"]++
	if e.Request.Verdict == "invalid" {
		if requestErr != ErrInvalid || request != nil || digestErr != ErrInvalid || digest != "" {
			t.Fatal("separate configured operation refusal")
		}
	} else {
		if requestErr != nil || digestErr != nil || !bytes.Equal(request, qpCorpusHex(t, e.Request.Preimage)) || digest != e.Request.Base64 {
			t.Fatal("independent configured request P/digest", requestErr, digestErr)
		}
		decoded, decodeErr := Base64urlDecode(digest)
		if decodeErr != nil || fmt.Sprintf("%x", decoded) != e.Request.Digest {
			t.Fatal("independent request digest hex", decodeErr)
		}
	}
	return qpCorpusMaterial{Projection: body, Artifact: actual}
}

// This metadata codec preserves native numeric kinds, duplicate member lists,
// unknown descriptors, and every additional/missing source member. It performs
// no query normalization and computes no expected projection or digest.
func qpCorpusSource(t *testing.T, input any) Value {
	t.Helper()
	m := input.(map[string]any)
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := Obj{}
	for _, key := range keys {
		var value Value
		switch key {
		case "resource", "field":
			value = qpCorpusNative(t, m[key])
		case "arguments":
			value = qpCorpusMembers(t, m[key])
		case "filter":
			value = qpCorpusFilter(t, m[key])
		default:
			value = qpCorpusNative(t, m[key])
		}
		out = append(out, Member{Key: key, Val: value})
	}
	return out
}
func qpCorpusMembers(t *testing.T, input any) Value {
	t.Helper()
	items := input.([]any)
	out := Obj{}
	for _, item := range items {
		pair := item.([]any)
		out = append(out, Member{Key: pair[0].(string), Val: qpCorpusDescriptor(t, pair[1])})
	}
	return out
}
func qpCorpusDescriptor(t *testing.T, input any) Value {
	t.Helper()
	m, ok := input.(map[string]any)
	if !ok {
		return qpCorpusNative(t, input)
	}
	kind, ok := m["kind"].(string)
	if !ok {
		return qpCorpusNative(t, input)
	}
	if len(m) == 1 {
		return Arr{Str(kind)}
	}
	if kind == "list" && len(m) == 2 {
		if items, ok := m["items"].([]any); ok {
			out := Arr{}
			for _, v := range items {
				out = append(out, qpCorpusDescriptor(t, v))
			}
			return Arr{Str(kind), out}
		}
	}
	if kind == "object" && len(m) == 2 {
		if _, ok := m["members"]; ok {
			return Arr{Str(kind), qpCorpusMembers(t, m["members"])}
		}
	}
	if len(m) == 2 {
		if v, ok := m["value"]; ok {
			return Arr{Str(kind), qpCorpusNative(t, v)}
		}
	}
	return qpCorpusNative(t, input)
}
func qpCorpusFilter(t *testing.T, input any) Value {
	t.Helper()
	switch v := input.(type) {
	case []any:
		out := Arr{}
		for _, item := range v {
			out = append(out, qpCorpusFilter(t, item))
		}
		return out
	case map[string]any:
		return qpCorpusDescriptor(t, v)
	default:
		return qpCorpusNative(t, v)
	}
}
func qpCorpusRuntime(t *testing.T, input any) Value {
	t.Helper()
	tag := input.([]any)
	kind := tag[0].(string)
	if kind == "null" && len(tag) == 1 {
		return Null{}
	}
	if len(tag) != 2 {
		t.Fatal("runtime metadata arity")
	}
	switch kind {
	case "array":
		out := Arr{}
		for _, v := range tag[1].([]any) {
			out = append(out, qpCorpusRuntime(t, v))
		}
		return out
	case "object":
		out := Obj{}
		for _, v := range tag[1].([]any) {
			p := v.([]any)
			out = append(out, Member{Key: p[0].(string), Val: qpCorpusRuntime(t, p[1])})
		}
		return out
	case "boolean", "integer", "float", "string":
		value := qpCorpusNative(t, tag[1])
		switch kind {
		case "boolean":
			if _, ok := value.(Bool); !ok {
				t.Fatal("Boolean runtime construction")
			}
		case "integer":
			if _, ok := value.(Int); !ok {
				t.Fatal("integer runtime construction")
			}
		case "float":
			if _, ok := value.(Float); !ok {
				t.Fatal("Float runtime construction")
			}
		case "string":
			if _, ok := value.(Str); !ok {
				t.Fatal("string runtime construction")
			}
		}
		return value
	}
	t.Fatal("unknown native algebra metadata")
	return nil
}
func qpCorpusNative(t *testing.T, input any) Value {
	t.Helper()
	switch v := input.(type) {
	case nil:
		return Null{}
	case bool:
		return Bool(v)
	case string:
		return Str(v)
	case float64:
		return Float(v)
	case json.Number:
		if strings.ContainsAny(string(v), ".eE") {
			n, e := v.Float64()
			if e != nil {
				t.Fatal(e)
			}
			return Float(n)
		}
		n, e := v.Int64()
		if e != nil {
			t.Fatal("native integer constructor", e)
		}
		return Int(n)
	case []any:
		out := Arr{}
		for _, item := range v {
			out = append(out, qpCorpusNative(t, item))
		}
		return out
	case map[string]any:
		keys := []string{}
		for key := range v {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := Obj{}
		for _, key := range keys {
			out = append(out, Member{Key: key, Val: qpCorpusNative(t, v[key])})
		}
		return out
	}
	t.Fatalf("unknown metadata native type %T", input)
	return nil
}
func qpCorpusRestore(t *testing.T, input any, recipes []qpCorpusRecipe) any {
	t.Helper()
	if len(recipes) > 32 {
		t.Fatal("recipe ceiling")
	}
	paths := []string{}
	for _, recipe := range recipes {
		if len(recipe.Path) == 0 || len(recipe.Path) > 64 {
			t.Fatal("recipe path ceiling")
		}
		encoded, _ := json.Marshal(recipe.Path)
		for _, old := range paths {
			if old == string(encoded) {
				t.Fatal("duplicate recipe path")
			}
		}
		paths = append(paths, string(encoded))
		var value any
		switch recipe.Kind {
		case "float_lexeme":
			switch recipe.Value {
			case "nan":
				value = math.NaN()
			case "inf":
				value = math.Inf(1)
			case "-inf":
				value = math.Inf(-1)
			default:
				t.Fatal("unknown nonfinite recipe")
			}
		case "integer_decimal":
			n, e := strconv.ParseInt(recipe.Value.(string), 10, 64)
			if e != nil {
				t.Fatal("integer recipe constructor", e)
			}
			value = json.Number(strconv.FormatInt(n, 10))
		case "string_code_points":
			points := recipe.Value.([]any)
			runes := []rune{}
			for _, point := range points {
				n, e := point.(json.Number).Int64()
				if e != nil || n < 0 || n > utf8.MaxRune || n >= 0xD800 && n <= 0xDFFF {
					t.Fatal("unrepresentable Unicode recipe requires constructor control")
				}
				runes = append(runes, rune(n))
			}
			value = string(runes)
		default:
			t.Fatal("unknown recipe")
		}
		input = qpCorpusReplace(t, input, recipe.Path, value)
	}
	return input
}
func qpCorpusReplace(t *testing.T, owner any, path []any, value any) any {
	t.Helper()
	part := path[0]
	switch container := owner.(type) {
	case map[string]any:
		key, ok := part.(string)
		if !ok {
			t.Fatal("recipe map key")
		}
		old, exists := container[key]
		if !exists {
			t.Fatal("recipe target missing")
		}
		if len(path) == 1 {
			container[key] = value
		} else {
			container[key] = qpCorpusReplace(t, old, path[1:], value)
		}
	case []any:
		index, e := part.(json.Number).Int64()
		if e != nil || index < 0 || index >= int64(len(container)) {
			t.Fatal("recipe array index")
		}
		if len(path) == 1 {
			container[index] = value
		} else {
			container[index] = qpCorpusReplace(t, container[index], path[1:], value)
		}
	default:
		t.Fatal("recipe traversal kind")
	}
	return owner
}
