package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

const recoveryCorpusPin = "e403790a3a98474497b973823a84aab80aee981a233cc4ef0964e87c29e395a3"

var rcOnce sync.Once
var rcSaved *rcSnapshot
var rcLoadError error

type rcSnapshot struct {
	arrivals  map[string]Obj
	facts     map[string]ArtifactFacts
	cases     []Obj
	relations []Obj
	prepared  map[string]*rcInputs
}
type rcBlock struct{ caseID, surface, record, field, kind, expression string }
type rcInputs struct {
	members       Obj
	context       Obj
	facts         Obj
	bounds        Bounds
	constructor   bool
	blocks        map[string]*rcBlock
	nativeMembers RecoveryMembers
	nativeContext RecoveryContext
	nativeFacts   ArtifactFacts
}

var rcNames = map[string]string{
	"authority_scope": "AuthorityScope", "caller_identity": "CallerIdentity", "invocation_id": "InvocationID", "grant_hash": "GrantHash", "artifact_digest": "ArtifactDigest", "artifact_format": "ArtifactFormat", "operation": "Operation", "cast_arguments": "CastArguments", "version": "Version", "issuer": "Issuer", "grant_id": "GrantID", "issuer_key_fingerprint": "IssuerKeyFingerprint", "holder_thumbprint": "HolderThumbprint", "matched_audience": "MatchedAudience", "issued_at": "IssuedAt", "not_before": "NotBefore", "expires_at": "ExpiresAt", "authorization": "Authorization", "proof_id": "ProofID", "request_hash": "RequestHash", "proof_issued_at": "ProofIssuedAt",
}
var rcMemberFields = []string{"authority_scope", "caller_identity", "invocation_id", "grant_hash", "artifact_digest", "artifact_format", "operation", "cast_arguments"}
var rcContextFields = []string{"authority_scope", "caller_identity", "cast_arguments"}
var rcFactFields = []string{"version", "issuer", "grant_id", "issuer_key_fingerprint", "holder_thumbprint", "matched_audience", "issued_at", "not_before", "expires_at", "authorization", "proof_id", "invocation_id", "operation", "grant_hash", "request_hash", "proof_issued_at", "artifact_digest", "artifact_format"}
var rcMaterialFields = []string{"request_jcs_hex", "preimage_hex", "fingerprint_hex", "fingerprint_base64url", "fingerprint_raw"}

func rcNeed(ok bool, message string) {
	if !ok {
		panic(message)
	}
}
func rcObj(v Value) Obj { x, ok := v.(Obj); rcNeed(ok, "metadata object required"); return x }
func rcArr(v Value) Arr { x, ok := v.(Arr); rcNeed(ok, "metadata array required"); return x }
func rcStr(v Value) string {
	x, ok := v.(Str)
	rcNeed(ok, "metadata string required")
	return string(x)
}
func rcInt(v Value) int64 { x, ok := v.(Int); rcNeed(ok, "metadata integer required"); return int64(x) }
func rcGet(o Obj, k string) Value {
	for _, m := range o {
		if m.Key == k {
			return m.Val
		}
	}
	return nil
}
func rcSet(o Obj, k string, v Value) Obj {
	for i := range o {
		if o[i].Key == k {
			o[i].Val = v
			return o
		}
	}
	return append(o, Member{Key: k, Val: v})
}
func rcDelete(o Obj, k string) Obj {
	out := Obj{}
	found := false
	for _, m := range o {
		if m.Key == k {
			found = true
		} else {
			out = append(out, m)
		}
	}
	rcNeed(found, "missing removal target")
	return out
}
func rcClone(v Value) Value {
	switch x := v.(type) {
	case Obj:
		o := make(Obj, len(x))
		for i, m := range x {
			o[i] = Member{Key: m.Key, Val: rcClone(m.Val)}
		}
		return o
	case Arr:
		a := make(Arr, len(x))
		for i, m := range x {
			a[i] = rcClone(m)
		}
		return a
	default:
		return v
	}
}
func rcShape(o Obj, required, optional []string) {
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
		rcNeed(rcGet(o, k) != nil, "missing metadata field "+k)
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for _, m := range o {
		rcNeed(allowed[m.Key], "unknown metadata field "+m.Key)
	}
}
func rcB64(v Value) []byte {
	s := rcStr(v)
	if s == "" {
		return []byte{}
	}
	b, e := Base64urlDecode(s)
	rcNeed(e == nil && Base64urlEncode(b) == s, "noncanonical base64url metadata")
	return b
}
func rcHash(v Value) [32]byte {
	b := rcB64(v)
	rcNeed(len(b) == 32, "positive digest width")
	var a [32]byte
	copy(a[:], b)
	return a
}
func rcRead(path string) Value {
	b, e := os.ReadFile(path)
	rcNeed(e == nil, "read metadata "+path)
	v, e := JsonDecode(b, nil)
	rcNeed(e == nil, "bounded metadata decode "+path)
	return v
}

func rcSnapshotFor(t *testing.T) *rcSnapshot {
	t.Helper()
	rcOnce.Do(func() {
		defer func() {
			if e := recover(); e != nil {
				rcLoadError = fmt.Errorf("recovery corpus loader: %v", e)
			}
		}()
		rcSaved = rcLoad()
	})
	if rcLoadError != nil {
		t.Fatal(rcLoadError)
	}
	return rcSaved
}
func rcLoad() *rcSnapshot {
	folder := filepath.Join("conformance", "priv", "conformance", "application-profiles", "detached-artifact-digests")
	raw, e := os.ReadFile(filepath.Join(folder, "index.json"))
	rcNeed(e == nil, "official recovery corpus required; no scratch fallback")
	digest := sha256.Sum256(raw)
	rcNeed(hex.EncodeToString(digest[:]) == recoveryCorpusPin, "uncertified recovery index")
	index := rcObj(rcRead(filepath.Join(folder, "index.json")))
	rcShape(index, []string{"profile", "status", "revision", "private_material_tracked", "arrival_count", "case_count", "relation_count", "public_key_fingerprints", "canonicalization", "facts_time_policy", "builder_sha256", "files", "ingestion"}, nil)
	rcNeed(rcStr(rcGet(index, "profile")) == "bap-detached-artifact-digests" && rcStr(rcGet(index, "status")) == "independent-reference-bytes" && rcInt(rcGet(index, "revision")) == 1 && rcGet(index, "private_material_tracked") == Bool(false), "profile identity")
	rcNeed(rcStr(rcGet(index, "builder_sha256")) == "8579ff9815b7703ab7e9bf501354afeb17a8871b065f259bd73f1c18c5532de8", "reference source identity")
	ingestion := rcObj(rcGet(index, "ingestion"))
	rcShape(ingestion, []string{"case_files", "encoder_control_files", "relations_file", "case_count", "valid_count", "invalid_count", "verified_context_count", "encoder_control_count", "relation_count", "integer_encoding", "length_encoding", "maximum_preimage_bytes", "saved_reference_sha256"}, nil)
	rcNeed(rcInt(rcGet(ingestion, "case_count")) == 278 && rcInt(rcGet(ingestion, "valid_count")) == 108 && rcInt(rcGet(ingestion, "invalid_count")) == 170 && rcInt(rcGet(ingestion, "verified_context_count")) == 32 && rcInt(rcGet(ingestion, "encoder_control_count")) == 17 && rcInt(rcGet(ingestion, "relation_count")) == 37, "ingestion certified counts")
	rcNeed(rcStr(rcGet(ingestion, "saved_reference_sha256")) == "892a74cc8e107975d0bb5f59e78541138de5f318557b73ae8f2564a61250be8f" && rcStr(rcGet(ingestion, "integer_encoding")) == "signed-int64-big-endian-after-symmetric-magnitude" && rcStr(rcGet(ingestion, "length_encoding")) == "uint64-big-endian", "ingestion encoder identity")
	maximum := rcObj(rcGet(ingestion, "maximum_preimage_bytes"))
	rcShape(maximum, []string{"inline", "pointer"}, nil)
	rcNeed(rcInt(rcGet(maximum, "inline")) == 3298 && rcInt(rcGet(maximum, "pointer")) == 11978, "ingestion preimage maxima")
	caseFiles := rcArr(rcGet(ingestion, "case_files"))
	rcNeed(len(caseFiles) == 18, "18 ingestion case files")
	for i, name := range caseFiles {
		rcNeed(rcStr(name) == fmt.Sprintf("ingestion-cases-%d.json", i+1), "ingestion ordered case roster")
	}
	encoderFiles := rcArr(rcGet(ingestion, "encoder_control_files"))
	rcNeed(len(encoderFiles) == 1 && rcStr(encoderFiles[0]) == "encoder-controls-1.json" && rcStr(rcGet(ingestion, "relations_file")) == "ingestion-relations.json", "ingestion control/relations roster")
	files := map[string]bool{"arrivals-1.json": true, "arrivals-2.json": true, "relations.json": true}
	for i := 1; i <= 6; i++ {
		files[fmt.Sprintf("recovery-cases-%d.json", i)] = true
	}
	for i := 1; i <= 18; i++ {
		files[fmt.Sprintf("ingestion-cases-%d.json", i)] = true
	}
	files["encoder-controls-1.json"] = true
	files["ingestion-relations.json"] = true
	directory, e := os.ReadDir(folder)
	rcNeed(e == nil, "read corpus directory")
	dataFiles := 0
	for _, entry := range directory {
		if entry.Name() == "README.md" {
			continue
		}
		rcNeed(entry.Name() == "index.json" || files[entry.Name()], "unexpected corpus data file")
		dataFiles++
	}
	rcNeed(dataFiles == 30, "exact30 certified data files")
	s := &rcSnapshot{arrivals: map[string]Obj{}, facts: map[string]ArtifactFacts{}, prepared: map[string]*rcInputs{}}
	seen := map[string]bool{}
	for _, item := range rcArr(rcGet(index, "files")) {
		entry := rcObj(item)
		rcShape(entry, []string{"path", "sha256", "bytes"}, nil)
		name := rcStr(rcGet(entry, "path"))
		rcNeed(files[name] && !seen[name], "closed unique filename")
		seen[name] = true
		b, e := os.ReadFile(filepath.Join(folder, name))
		rcNeed(e == nil && len(b) == int(rcInt(rcGet(entry, "bytes"))) && len(b) <= 65536, "file byte identity")
		h := sha256.Sum256(b)
		rcNeed(hex.EncodeToString(h[:]) == rcStr(rcGet(entry, "sha256")), "file checksum")
		values := rcArr(rcRead(filepath.Join(folder, name)))
		for _, value := range values {
			o := rcObj(value)
			if strings.HasPrefix(name, "arrivals-") {
				rcShape(o, []string{"id", "expected", "grant_compact", "proof_compact", "artifact_base64url", "facts"}, nil)
				id := rcStr(rcGet(o, "id"))
				rcNeed(s.arrivals[id] == nil, "duplicate arrival ID")
				s.arrivals[id] = o
			} else if strings.HasPrefix(name, "ingestion-cases-") || name == "encoder-controls-1.json" || name == "ingestion-relations.json" {
				// All indexed bytes are certified here; ingestion owns these case semantics.
			} else if name == "relations.json" {
				rcShape(o, []string{"left", "right", "relation"}, nil)
				s.relations = append(s.relations, o)
			} else {
				s.cases = append(s.cases, o)
			}
		}
	}
	rcNeed(len(seen) == 29 && len(s.arrivals) == 31 && len(s.cases) == 134 && len(s.relations) == 26, "certified counts")
	rcNeed(rcInt(rcGet(index, "arrival_count")) == 31 && rcInt(rcGet(index, "case_count")) == 134 && rcInt(rcGet(index, "relation_count")) == 26, "index counts")
	census := map[string]bool{}
	for id, a := range s.arrivals {
		e := rcObj(rcGet(a, "expected"))
		rcShape(e, []string{"trusted_issuer", "issuer", "audience", "invocation_id", "operation", "cast_arguments", "artifact_digest", "artifact_format", "evaluation_time", "clock_skew", "proof_max_age", "nonce"}, nil)
		key := rcObj(rcGet(e, "trusted_issuer"))
		rcShape(key, []string{"key_id", "public_key"}, nil)
		nonce := NonceNotRequired()
		if _, ok := rcGet(e, "nonce").(Null); !ok {
			nonce = NonceRequired(rcStr(rcGet(e, "nonce")))
		}
		expected := ExpectedArtifact{TrustedIssuer: TrustedIssuer{KeyID: rcStr(rcGet(key, "key_id")), PublicKey: rcB64(rcGet(key, "public_key"))}, Issuer: rcStr(rcGet(e, "issuer")), Audience: rcStr(rcGet(e, "audience")), InvocationID: rcStr(rcGet(e, "invocation_id")), Operation: rcStr(rcGet(e, "operation")), CastArguments: rcGet(e, "cast_arguments"), ArtifactDigest: rcHash(rcGet(e, "artifact_digest")), ArtifactFormat: rcStr(rcGet(e, "artifact_format")), EvaluationTime: rcInt(rcGet(e, "evaluation_time")), ClockSkew: rcInt(rcGet(e, "clock_skew")), ProofMaxAge: rcInt(rcGet(e, "proof_max_age")), Nonce: nonce}
		h, err := ArtifactDigest(rcB64(rcGet(a, "artifact_base64url")), nil)
		rcNeed(err == nil && h == expected.ArtifactDigest, "actual received artifact digest "+id)
		facts, err := CheckDetachedArtifactEnvelope(Credentials{Grant: rcStr(rcGet(a, "grant_compact")), Proof: rcStr(rcGet(a, "proof_compact"))}, expected)
		rcNeed(err == nil, "real envelope verification "+id)
		reference := rcObj(rcGet(a, "facts"))
		rcShape(reference, rcFactFields, nil)
		native, block := rcNative("ArtifactFacts", reference, id, "facts")
		rcNeed(block == nil && reflect.DeepEqual(facts, native.Interface()), "all18 actual facts "+id)
		rcNeed(sha256.Sum256([]byte(rcStr(rcGet(a, "grant_compact")))) == facts.GrantHash, "independent raw grant hash")
		s.facts[id] = facts
		census[Base64urlEncode(facts.IssuerKeyFingerprint[:])] = true
		census[Base64urlEncode(facts.HolderThumbprint[:])] = true
	}
	declared := rcArr(rcGet(index, "public_key_fingerprints"))
	rcNeed(len(declared) == 2 && len(census) == 2, "two-key census")
	for _, x := range declared {
		rcNeed(census[rcStr(x)], "public-key census identity")
	}
	ids := map[string]bool{}
	recipes := 0
	runtimeFloats := 0
	for _, c := range s.cases {
		id := rcStr(rcGet(c, "id"))
		rcNeed(!ids[id], "duplicate case ID")
		ids[id] = true
		switch rcStr(rcGet(c, "surface")) {
		case "both":
			rcShape(c, []string{"id", "arrival_id", "surface", "members", "context", "bounds", "expected"}, []string{"facts_overrides", "remove_member", "remove_fact", "runtime_argument", "programmatic_mutations"})
			rcNeed(s.arrivals[rcStr(rcGet(c, "arrival_id"))] != nil, "arrival reference")
			if v := rcGet(c, "programmatic_mutations"); v != nil {
				recipes += len(rcArr(v))
			}
			if rcGet(c, "runtime_argument") != nil {
				runtimeFloats++
			}
			s.prepared[id] = rcPrepare(s, c)
			for _, surface := range []string{"members", "facts"} {
				rcOutcome(c, surface)
			}
		case "json_boundary_before_recovery":
			rcShape(c, []string{"id", "surface", "raw_json_base64url", "expected"}, nil)
			rcNeed(rcStr(rcGet(rcObj(rcGet(c, "expected")), "verdict")) == "invalid", "raw boundary expectation")
		default:
			panic("unknown or unresolved corpus surface")
		}
	}
	rcNeed(recipes == 14 && runtimeFloats == 3, "all programmatic/nonfinite recipes retained")
	for _, r := range s.relations {
		rcNeed(ids[rcStr(rcGet(r, "left"))] && ids[rcStr(rcGet(r, "right"))], "relation references")
		v := rcStr(rcGet(r, "relation"))
		rcNeed(v == "equal" || v == "different", "closed relation")
	}
	// Known-positive metadata controls: numeric kinds, signed zero, and input order.
	rcNeed(reflect.TypeOf(rcGet(rcObj(rcGet(s.arrivals["integer-arrival"], "expected")), "cast_arguments")) == reflect.TypeOf(Int(0)), "integer metadata tag")
	rcNeed(reflect.TypeOf(rcGet(rcObj(rcGet(s.arrivals["integral-float-arrival"], "expected")), "cast_arguments")) == reflect.TypeOf(Float(0)), "float metadata tag")
	negative := rcGet(rcObj(rcGet(s.arrivals["negative-zero-arrival"], "expected")), "cast_arguments").(Float)
	rcNeed(math.Signbit(float64(negative)), "negative zero metadata")
	rcNeed(rcObj(rcGet(rcObj(rcGet(s.arrivals["object-za-arrival"], "expected")), "cast_arguments"))[0].Key == "z", "source object order")
	return s
}

func rcOutcome(c Obj, surface string) (string, Obj) {
	e := rcObj(rcGet(c, "expected"))
	if x, ok := rcGet(e, surface).(Str); ok {
		rcNeed(string(x) == "valid", "flattened outcome")
		rcShape(e, append([]string{"members", "facts"}, rcMaterialFields...), nil)
		return "valid", e
	}
	rcShape(e, []string{"members", "facts"}, nil)
	o := rcObj(rcGet(e, surface))
	verdict := rcStr(rcGet(o, "verdict"))
	if verdict == "invalid" {
		rcShape(o, []string{"verdict", "evidence"}, nil)
		return verdict, nil
	}
	rcNeed(verdict == "valid", "no pending verdicts")
	rcShape(o, []string{"verdict", "material"}, nil)
	m := rcObj(rcGet(o, "material"))
	rcShape(m, rcMaterialFields, nil)
	return verdict, m
}
func rcRecipeValue(o Obj) Value {
	rcShape(o, []string{"path", "kind", "value"}, nil)
	kind := rcStr(rcGet(o, "kind"))
	v := rcGet(o, "value")
	switch kind {
	case "integer_decimal":
		s := rcStr(v)
		n, e := strconv.ParseInt(s, 10, 64)
		rcNeed(e == nil && strconv.FormatInt(n, 10) == s, "finite native integer recipe")
		return Int(n)
	case "float_lexeme":
		n, e := strconv.ParseFloat(rcStr(v), 64)
		rcNeed(e == nil, "native floating recipe")
		return Float(n)
	case "utf8_hex_chunks":
		b := []byte{}
		for _, chunk := range rcArr(v) {
			s := rcStr(chunk)
			part, e := hex.DecodeString(s)
			rcNeed(e == nil && len(part) <= 2048 && hex.EncodeToString(part) == s, "bounded hex chunk")
			rcNeed(len(b)+len(part) <= 8193, "finite recipe allocation bound")
			b = append(b, part...)
		}
		rcNeed(utf8.Valid(b), "exact finite UTF8 expansion")
		return Str(string(b))
	case "string_code_points":
		b := []byte{}
		for _, cp := range rcArr(v) {
			n := rcInt(cp)
			rcNeed(n >= 0 && n <= 0x10ffff, "codepoint range")
			if n >= 0xd800 && n <= 0xdfff {
				b = append(b, byte(0xe0|n>>12), byte(0x80|(n>>6)&63), byte(0x80|n&63))
			} else {
				b = append(b, []byte(string(rune(n)))...)
			}
		}
		return Str(string(b))
	default:
		panic("unknown recipe kind")
	}
}
func rcReplace(v Value, path Arr, replacement Value) Value {
	rcNeed(len(path) > 0, "nonempty recipe path")
	switch x := v.(type) {
	case Obj:
		key := rcStr(path[0])
		old := rcGet(x, key)
		rcNeed(old != nil, "existing recipe target")
		if len(path) == 1 {
			_, n := old.(Null)
			s, ok := old.(Str)
			rcNeed(n || (ok && s == Str("programmatic-value")), "exact bounded placeholder")
			return rcSet(x, key, replacement)
		}
		return rcSet(x, key, rcReplace(old, path[1:], replacement))
	case Arr:
		index := rcInt(path[0])
		rcNeed(index >= 0 && index < int64(len(x)), "array recipe index")
		if len(path) == 1 {
			_, n := x[index].(Null)
			text, ok := x[index].(Str)
			rcNeed(n || (ok && text == Str("programmatic-value")), "array placeholder")
			x[index] = replacement
		} else {
			x[index] = rcReplace(x[index], path[1:], replacement)
		}
		return x
	default:
		panic("scalar recipe traversal")
	}
}
func rcPrepare(s *rcSnapshot, encoded Obj) *rcInputs {
	c := rcClone(encoded).(Obj)
	seen := map[string]bool{}
	if ms := rcGet(c, "programmatic_mutations"); ms != nil {
		for _, value := range rcArr(ms) {
			m := rcObj(value)
			path := rcArr(rcGet(m, "path"))
			rcNeed(len(path) > 0, "recipe path")
			first := rcStr(path[0])
			rcNeed(first == "members" || first == "context" || first == "facts_overrides" || first == "bounds", "recipe root")
			key := fmt.Sprint(path)
			rcNeed(!seen[key], "duplicate recipe path")
			seen[key] = true
			c = rcReplace(c, path, rcRecipeValue(m)).(Obj)
		}
	}
	m := rcObj(rcGet(c, "members"))
	context := rcObj(rcGet(c, "context"))
	if r := rcGet(c, "runtime_argument"); r != nil {
		o := rcObj(r)
		rcShape(o, []string{"float_lexeme"}, nil)
		var f float64
		switch rcStr(rcGet(o, "float_lexeme")) {
		case "nan":
			f = math.NaN()
		case "inf":
			f = math.Inf(1)
		case "-inf":
			f = math.Inf(-1)
		default:
			panic("nonfinite recipe")
		}
		m = rcSet(m, "cast_arguments", Float(f))
		context = rcSet(context, "cast_arguments", Float(f))
	}
	facts := rcFactsValues(s.facts[rcStr(rcGet(c, "arrival_id"))])
	if changes := rcGet(c, "facts_overrides"); changes != nil {
		for _, x := range rcObj(changes) {
			facts = rcSet(facts, x.Key, x.Val)
		}
	}
	if key := rcGet(c, "remove_fact"); key != nil {
		facts = rcDelete(facts, rcStr(key))
	}
	if key := rcGet(c, "remove_member"); key != nil {
		rcNeed(rcGet(m, rcStr(key)) == nil, "removed member retained")
	}
	p := &rcInputs{members: m, context: context, facts: facts, blocks: map[string]*rcBlock{}}
	p.bounds, p.constructor = rcBounds(rcObj(rcGet(c, "bounds")))
	id := rcStr(rcGet(c, "id"))
	a, block := rcNative("RecoveryMembers", m, id, "members")
	if block != nil {
		p.blocks["members"] = block
	} else {
		p.nativeMembers = a.Interface().(RecoveryMembers)
	}
	f, block := rcNative("ArtifactFacts", facts, id, "facts")
	if block != nil {
		p.blocks["facts"] = block
	} else {
		p.nativeFacts = f.Interface().(ArtifactFacts)
	}
	x, block := rcNative("RecoveryContext", context, id, "facts")
	if block != nil {
		rcNeed(p.blocks["facts"] == nil, "one isolated native blocker")
		p.blocks["facts"] = block
	} else {
		p.nativeContext = x.Interface().(RecoveryContext)
	}
	return p
}
func rcFactsValues(f ArtifactFacts) Obj {
	out := Obj{}
	v := reflect.ValueOf(f)
	for _, key := range rcFactFields {
		field := v.FieldByName(rcNames[key])
		var value Value
		if key == "authorization" {
			value = Str("not_evaluated")
		} else {
			switch field.Kind() {
			case reflect.String:
				value = Str(field.String())
			case reflect.Int, reflect.Int64:
				value = Int(field.Int())
			case reflect.Array:
				b := make([]byte, 32)
				reflect.Copy(reflect.ValueOf(b), field)
				value = Str(Base64urlEncode(b))
			}
		}
		rcNeed(value != nil, "facts field conversion")
		out = append(out, Member{Key: key, Val: value})
	}
	return out
}
func rcNative(name string, o Obj, id, surface string) (reflect.Value, *rcBlock) {
	var value any
	var fields []string
	switch name {
	case "RecoveryMembers":
		value = RecoveryMembers{}
		fields = rcMemberFields
	case "RecoveryContext":
		value = RecoveryContext{}
		fields = rcContextFields
	case "ArtifactFacts":
		value = ArtifactFacts{}
		fields = rcFactFields
	default:
		panic("closed native type")
	}
	native := reflect.New(reflect.TypeOf(value)).Elem()
	rcNeed(native.NumField() == len(fields), "exact native struct layout")
	block := func(field, kind, expression string) (reflect.Value, *rcBlock) {
		return reflect.Value{}, &rcBlock{id, surface, name, field, kind, expression}
	}
	allowed := map[string]bool{}
	for _, key := range fields {
		allowed[key] = true
		if rcGet(o, key) == nil {
			return block(rcNames[key], "missing", "")
		}
	}
	for _, item := range o {
		if !allowed[item.Key] {
			return block("Extra", "extra", "true")
		}
	}
	for _, key := range fields {
		field := native.FieldByName(rcNames[key])
		v := rcGet(o, key)
		if key == "cast_arguments" {
			field.Set(reflect.ValueOf(v))
			continue
		}
		if key == "authorization" {
			if v == Str("not_evaluated") {
				field.SetInt(int64(AuthorizationNotEvaluated))
				continue
			}
			return block(rcNames[key], "type", strconv.Quote(rcStr(v)))
		}
		switch field.Kind() {
		case reflect.String:
			x, ok := v.(Str)
			if !ok {
				return block(rcNames[key], "type", rcScalarExpression(v))
			}
			field.SetString(string(x))
		case reflect.Int, reflect.Int64:
			x, ok := v.(Int)
			if !ok {
				return block(rcNames[key], "type", rcScalarExpression(v))
			}
			field.SetInt(int64(x))
		case reflect.Array:
			b := rcB64(v)
			if len(b) != 32 {
				return block(rcNames[key], "width", fmt.Sprintf("[%d]byte{}", len(b)))
			}
			reflect.Copy(field, reflect.ValueOf(b))
		default:
			panic("unexpected native field")
		}
	}
	return native, nil
}
func rcScalarExpression(v Value) string {
	switch x := v.(type) {
	case Int:
		return fmt.Sprintf("int64(%d)", x)
	case Float:
		return fmt.Sprintf("float64(%s)", strconv.FormatFloat(float64(x), 'g', -1, 64))
	case Bool:
		return strconv.FormatBool(bool(x))
	case Str:
		return strconv.Quote(string(x))
	default:
		panic("compiler scalar recipe")
	}
}
func rcBounds(o Obj) (Bounds, bool) {
	values := map[string]int{}
	for _, m := range o {
		values[m.Key] = int(rcInt(m.Val))
	}
	b, e := BoundsNew(values)
	if e == nil {
		return b, false
	}
	rcNeed(e == ErrInvalid, "closed bounds error")
	b = BoundsMaximum()
	fields := map[string]string{"identifier_bytes": "IdentifierBytes", "digest_bytes": "DigestBytes", "jcs_bytes": "JCSBytes", "depth": "Depth", "total_nodes": "TotalNodes", "operation_bytes": "OperationBytes"}
	for k, n := range values {
		field, ok := fields[k]
		if !ok {
			rcNeed(k == "unknown", "unclassified invalid bound")
			return b, true
		}
		reflect.ValueOf(&b).Elem().FieldByName(field).SetInt(int64(n))
	}
	return b, false
}

func rcKnown(t *testing.T, id, surface string, p *rcInputs, got [32]byte, material Obj) {
	t.Helper()
	m := p.nativeMembers
	if surface == "facts" {
		f := p.nativeFacts
		m = RecoveryMembers{AuthorityScope: p.nativeContext.AuthorityScope, CallerIdentity: p.nativeContext.CallerIdentity, InvocationID: f.InvocationID, GrantHash: f.GrantHash, ArtifactDigest: f.ArtifactDigest, ArtifactFormat: f.ArtifactFormat, Operation: f.Operation, CastArguments: p.nativeContext.CastArguments}
	}
	canonical, e := JcsEncode(Arr{Str(m.Operation), typedProjection(m.CastArguments)}, &p.bounds)
	if e != nil || hex.EncodeToString(canonical) != rcStr(rcGet(material, "request_jcs_hex")) {
		t.Fatalf("known P %s/%s", id, surface)
	}
	preimage, e := hex.DecodeString(rcStr(rcGet(material, "preimage_hex")))
	prefix := []byte("BAP-ARTIFACT-PROOF\x00RECOVERY\x00")
	if e != nil || !bytes.HasPrefix(preimage, prefix) {
		t.Fatalf("known domain %s/%s", id, surface)
	}
	offset := len(prefix)
	parts := [][]byte{[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), m.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), canonical}
	for _, part := range parts {
		if offset+8 > len(preimage) {
			t.Fatal("known frame header")
		}
		n := binary.BigEndian.Uint64(preimage[offset : offset+8])
		offset += 8
		if n != uint64(len(part)) || offset+len(part) > len(preimage) || !bytes.Equal(preimage[offset:offset+len(part)], part) {
			t.Fatalf("known frame %s/%s", id, surface)
		}
		offset += len(part)
	}
	if offset != len(preimage) || sha256.Sum256(preimage) != got || hex.EncodeToString(got[:]) != rcStr(rcGet(material, "fingerprint_hex")) || Base64urlEncode(got[:]) != rcStr(rcGet(material, "fingerprint_base64url")) {
		t.Fatalf("known fingerprint %s/%s", id, surface)
	}
	raw := rcArr(rcGet(material, "fingerprint_raw"))
	if len(raw) != 32 {
		t.Fatal("raw fingerprint width")
	}
	for i, x := range raw {
		if rcInt(x) != int64(got[i]) {
			t.Fatalf("known raw fingerprint %s/%s", id, surface)
		}
	}
}
func TestRecoveryIndependentCorpus(t *testing.T) {
	s := rcSnapshotFor(t)
	apiValid, apiInvalid, static, constructors, rawCount := 0, 0, 0, 0, 0
	results := map[string]map[string][32]byte{}
	for _, c := range s.cases {
		id := rcStr(rcGet(c, "id"))
		if rcStr(rcGet(c, "surface")) == "json_boundary_before_recovery" {
			if _, e := JsonDecode(rcB64(rcGet(c, "raw_json_base64url")), nil); e != ErrInvalid {
				t.Fatal("raw duplicate boundary", id, e)
			}
			rawCount++
			continue
		}
		p := s.prepared[id]
		for _, surface := range []string{"members", "facts"} {
			expected, material := rcOutcome(c, surface)
			if p.constructor {
				if expected != "invalid" {
					t.Fatal("constructor blocked valid API input", id)
				}
				constructors++
				continue
			}
			if p.blocks[surface] != nil {
				if expected != "invalid" {
					t.Fatal("static boundary blocked valid API input", id)
				}
				static++
				continue
			}
			var got [32]byte
			var e error
			if surface == "members" {
				got, e = RecoveryFingerprint(p.nativeMembers, &p.bounds)
			} else {
				got, e = RecoveryFingerprintForFacts(p.nativeFacts, p.nativeContext, &p.bounds)
			}
			if expected == "invalid" {
				if e != ErrInvalid || got != ([32]byte{}) {
					t.Fatalf("closed API refusal %s/%s: %x %v", id, surface, got, e)
				}
				apiInvalid++
			} else {
				if e != nil {
					t.Fatalf("valid API %s/%s: %v", id, surface, e)
				}
				rcKnown(t, id, surface, p, got, material)
				apiValid++
				if results[id] == nil {
					results[id] = map[string][32]byte{}
				}
				results[id][surface] = got
			}
		}
	}
	if apiValid != 146 || apiInvalid != 81 || static != 35 || constructors != 2 || rawCount != 2 {
		t.Fatalf("actual coverage partition API valid=%d invalid=%d static=%d constructor=%d raw=%d", apiValid, apiInvalid, static, constructors, rawCount)
	}
	for _, r := range s.relations {
		for _, surface := range []string{"members", "facts"} {
			left, lok := results[rcStr(rcGet(r, "left"))][surface]
			right, rok := results[rcStr(rcGet(r, "right"))][surface]
			equal := rcStr(rcGet(r, "relation")) == "equal"
			if !lok || !rok || (left == right) != equal {
				t.Fatal("actual public relation", r, surface)
			}
		}
	}
	if _, e := JsonDecode([]byte(`{"x":1}`), nil); e != nil {
		t.Fatal("decoder positive control", e)
	}
	t.Logf("RECOVERY_API_RESULT arrivals=31 valid=%d invalid=%d static_obligations=%d constructor_obligations=%d raw=%d relations=52", apiValid, apiInvalid, static, constructors, rawCount)
}

func rcZero(field reflect.StructField) string {
	switch field.Type.Kind() {
	case reflect.String:
		return `""`
	case reflect.Array:
		return "[32]byte{}"
	case reflect.Interface:
		return "v.Null{}"
	case reflect.Int:
		if field.Type == reflect.TypeOf(AuthorizationNotEvaluated) {
			return "v.AuthorizationNotEvaluated"
		}
		return "int(0)"
	case reflect.Int64:
		return "int64(0)"
	default:
		panic("compiler positive field")
	}
}
func rcType(name string) reflect.Type {
	switch name {
	case "RecoveryMembers":
		return reflect.TypeOf(RecoveryMembers{})
	case "RecoveryContext":
		return reflect.TypeOf(RecoveryContext{})
	case "ArtifactFacts":
		return reflect.TypeOf(ArtifactFacts{})
	default:
		panic("compiler type")
	}
}
func rcLiteral(name, omit string, positional bool) string {
	typ := rcType(name)
	parts := []string{}
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if f.Name == omit {
			continue
		}
		v := rcZero(f)
		if !positional {
			v = f.Name + ":" + v
		}
		parts = append(parts, v)
	}
	return "v." + name + "{" + strings.Join(parts, ",") + "}"
}
func TestRecoveryCompilerBoundary(t *testing.T) {
	s := rcSnapshotFor(t)
	blocks := []*rcBlock{}
	for _, p := range s.prepared {
		for _, surface := range []string{"members", "facts"} {
			if b := p.blocks[surface]; b != nil {
				blocks = append(blocks, b)
			}
		}
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].caseID+blocks[i].surface < blocks[j].caseID+blocks[j].surface })
	if len(blocks) != 35 {
		t.Fatal("typed obligation count", len(blocks))
	}
	run := compilerBoundary(t, "recovery")
	positive := "var _ func(v.RecoveryMembers,*v.Bounds)([32]byte,error)=v.RecoveryFingerprint\nvar _ func(v.ArtifactFacts,v.RecoveryContext,*v.Bounds)([32]byte,error)=v.RecoveryFingerprintForFacts\nvar _ = v.ArtifactDigest\n"
	for _, name := range []string{"RecoveryMembers", "RecoveryContext", "ArtifactFacts"} {
		positive += "var _ = " + rcLiteral(name, "", false) + "\n"
	}
	omissions := 0
	for _, b := range blocks {
		if b.kind == "missing" {
			positive += "var _ = " + rcLiteral(b.record, b.field, false) + "\n"
			omissions++
		}
	}
	if omissions != 9 {
		t.Fatal("keyed omissions are legal native zero-value construction", omissions)
	}
	run("positive", positive, "")
	negatives := 0
	for i, b := range blocks {
		if b.kind == "missing" {
			continue
		}
		body := "func check(){m:=v." + b.record + "{};m." + b.field + "=" + b.expression + ";_ = m}"
		diagnostic := "cannot use"
		if b.kind == "extra" {
			body = "var _ = v." + b.record + "{Extra:true}"
			diagnostic = "unknown field Extra"
		}
		run(fmt.Sprintf("case-%02d", i), body, diagnostic)
		negatives++
	}
	run("members-arity", "var _ = "+rcLiteral("RecoveryMembers", "CastArguments", true), "too few values in struct literal")
	run("facts-arity", "var _ = "+rcLiteral("ArtifactFacts", "ArtifactFormat", true), "too few values in struct literal")
	if negatives != 26 {
		t.Fatal("case-specific compiler controls", negatives)
	}
	// These native keyed-omission values are representable. Runtime checks are
	// supplemental zero-value cases, not absent-shape API refusals.
	arrival := recoveryArrivalFor(t, Null{})
	context := recoveryContextFor(arrival)
	_, facts := recoveryBoth(t, arrival, context, nil)
	m := arrival.members(context)
	for _, field := range rcMemberFields {
		x := m
		v := reflect.ValueOf(&x).Elem().FieldByName(rcNames[field])
		v.Set(reflect.Zero(v.Type()))
		recoveryInvalidMembers(t, x, nil)
	}
	facts.ProofID = ""
	recoveryInvalidFacts(t, facts, context, nil)
	_, facts = recoveryBoth(t, arrival, context, nil)
	facts.Authorization = Authorization(1)
	recoveryInvalidFacts(t, facts, context, nil)
	t.Log("RECOVERY_COMPILER_RESULT typed_obligations=35 positive=1 case_specific=26 arity=2 keyed_omission_runtime=9 marker_runtime=1; aggregate receipt logged at cleanup")
}
