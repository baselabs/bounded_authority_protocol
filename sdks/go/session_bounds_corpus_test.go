package verifier

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/baselabs/bounded_authority_protocol_go/internal/corpuscheck"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const certifiedSessionBoundsIndexSHA256 = "5edc479f0c7a59d121228857b416409b2aad9a18de9050616250e7e0f8617382"

func sbMap(v any) map[string]any { return v.(map[string]any) }
func sbText(v any) string        { return v.(string) }
func sbInt(v any) int64          { return int64(v.(float64)) }
func sbStrings(v any) []string {
	rows := v.([]any)
	result := make([]string, len(rows))
	for i, row := range rows {
		result[i] = sbText(row)
	}
	return result
}
func sbValue(t *testing.T, v any) Value {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal("corpus JSON encoding")
	}
	value, err := JsonDecode(data, nil)
	if err != nil {
		t.Fatal("corpus typed input")
	}
	return value
}
func sbValues(t *testing.T, v any) []Value {
	t.Helper()
	rows := v.([]any)
	result := make([]Value, len(rows))
	for i, row := range rows {
		result[i] = sbValue(t, row)
	}
	return result
}
func sbLimits(t *testing.T, v any) *Bounds {
	t.Helper()
	overrides := map[string]int{}
	for key, value := range sbMap(v) {
		overrides[key] = int(sbInt(value))
	}
	b, err := BoundsNew(overrides)
	if err != nil {
		t.Fatal("corpus bounds constructor")
	}
	return &b
}
func sbDigest(t *testing.T, v any) [32]byte {
	t.Helper()
	var result [32]byte
	if v == nil {
		return result
	}
	raw := permissionRaw(t, sbText(v))
	if len(raw) != 32 {
		t.Fatal("corpus digest constructor")
	}
	copy(result[:], raw)
	return result
}
func sbPolicy(t *testing.T, v any) SandboxBounds {
	t.Helper()
	m := sbMap(v)
	p := SandboxBounds{FileSystemRoots: sbValues(t, m["file_system_roots"]), CommandPatterns: sbValues(t, m["command_patterns"]), NetworkDestinations: sbStrings(m["network_destinations"])}
	if pub, ok := m["publication"]; ok {
		p.Publication = sbValue(t, pub)
	}
	return p
}
func sbHistorical(t *testing.T, v any) HistoricalPublicKey {
	t.Helper()
	m := sbMap(v)
	key := HistoricalPublicKey{KeyID: sbText(m["key_id"]), PublicKey: permissionRaw(t, sbText(m["public_key"])), ValidFrom: sbInt(m["valid_from"]), ValidBeforeUnbounded: m["valid_before"] == nil}
	if !key.ValidBeforeUnbounded {
		key.ValidBefore = sbInt(m["valid_before"])
	}
	return key
}
func sbStatementExpected(t *testing.T, v any) ExpectedBoundsStatement {
	t.Helper()
	m := sbMap(v)
	return ExpectedBoundsStatement{TrustedIssuer: sbHistorical(t, m["trusted_issuer"]), Issuer: sbText(m["issuer"]), Audience: sbText(m["audience"]), BuildIdentity: sbText(m["build_identity"]), Nonce: sbText(m["nonce"]), DecisionID: sbText(m["decision_id"]), EvaluationTime: sbInt(m["evaluation_time"]), ClockSkew: sbInt(m["clock_skew"]), SeenNonces: sbStrings(m["seen_nonces"]), Bounds: sbLimits(t, m["bounds"])}
}
func sbContext(t *testing.T, v any, b *Bounds) SessionBoundsContext {
	t.Helper()
	m := sbMap(v)
	return SessionBoundsContext{WorkingDirectory: sbText(m["working_directory"]), Roots: sbValues(t, m["roots"]), ToolServers: sbValues(t, m["tool_servers"]), Bounds: b}
}
func sbIntent(t *testing.T, v any) SessionIntent {
	t.Helper()
	m := sbMap(v)
	return SessionIntent{WorkingDirectory: sbText(m["working_directory"]), Roots: sbValues(t, m["roots"]), ToolServers: sbValues(t, m["tool_servers"]), BoundsDigest: sbDigest(t, m["bounds_digest"]), StatementDigest: sbDigest(t, m["statement_digest"])}
}
func sbSessionExpected(t *testing.T, v any) ExpectedSession {
	t.Helper()
	m := sbMap(v)
	k := sbMap(m["trusted_issuer"])
	return ExpectedSession{TrustedIssuer: TrustedIssuer{KeyID: sbText(k["key_id"]), PublicKey: permissionRaw(t, sbText(k["public_key"]))}, Issuer: sbText(m["issuer"]), Audience: sbText(m["audience"]), TargetURI: sbText(m["target_uri"]), InvocationID: sbText(m["invocation_id"]), ProofMaxAge: sbInt(m["proof_max_age"]), Intent: sbIntent(t, m["intent"]), BoundsStatement: sbText(m["bounds_statement"]), StatementContext: sbStatementExpected(t, m["statement_context"])}
}
func sbAckExpected(t *testing.T, v any) ExpectedAcknowledgment {
	t.Helper()
	m := sbMap(v)
	sx := sbStatementExpected(t, m["statement_context"])
	return ExpectedAcknowledgment{TrustedHost: sbHistorical(t, m["trusted_host"]), InvocationID: sbText(m["invocation_id"]), SessionID: sbText(m["session_id"]), BoundsStatement: sbText(m["bounds_statement"]), StatementContext: sx, SessionContext: sbContext(t, m["session_context"], sx.Bounds)}
}

func sbCorpusProducer(t *testing.T, c, profile map[string]any, b *Bounds) {
	t.Helper()
	token := sbText(c["compact"])
	parts := strings.Split(token, ".")
	var h, p map[string]any
	permissionRead(t, permissionRaw(t, parts[0]), &h)
	permissionRead(t, permissionRaw(t, parts[1]), &p)
	var si SigningInput
	var err error
	var assemble func(SigningInput, []byte, *Bounds) (string, error)
	switch c["kind"] {
	case "statement":
		value := BoundsStatement{IssuerKeyID: sbText(h["kid"]), Issuer: sbText(p["iss"]), Audience: sbText(p["aud"]), BuildIdentity: sbText(p["build_identity"]), Nonce: sbText(p["nonce"]), IssuedAt: sbInt(p["iat"]), NotBefore: sbInt(p["nbf"]), ExpiresAt: sbInt(p["exp"]), DecisionID: sbText(p["decision_id"]), SandboxBounds: sbPolicy(t, p["bounds"])}
		si, err = BoundsStatementSigningInput(value, b)
		assemble = AssembleBoundsStatement
	case "acknowledgment":
		value := EnforcementAcknowledgment{HostKeyID: sbText(h["kid"]), BoundsDigest: sbDigest(t, p["bounds_digest"]), StatementDigest: sbDigest(t, p["statement_digest"]), InvocationID: sbText(p["ba_inv"]), SessionID: sbText(p["session_id"]), IssuedAt: sbInt(p["iat"]), Mechanisms: sbValues(t, p["mechanisms"])}
		si, err = EnforcementAcknowledgmentSigningInput(value, b)
		assemble = AssembleEnforcementAcknowledgment
	case "session":
		value := SessionProof{HolderPublicKey: permissionRaw(t, sbText(profile["holder_public_key"])), GrantCompact: sbText(c["grant_compact"]), ProofID: sbText(p["jti"]), InvocationID: sbText(p["ba_inv"]), IssuedAt: sbInt(p["iat"]), Nonce: sbText(p["nonce"]), TargetURI: sbText(p["htu"]), Intent: sbIntent(t, sbMap(c["context"])["intent"])}
		si, err = SessionProofSigningInput(value, b)
		assemble = (Profile{}).AssembleCompact
	default:
		t.Fatal("unknown corpus producer")
	}
	if err != nil || string(signingInputMessage(si)) != parts[0]+"."+parts[1] {
		t.Fatal(sbText(c["id"]) + " independent signing input")
	}
	compact, err := assemble(si, permissionRaw(t, parts[2]), b)
	if err != nil || compact != token {
		t.Fatal(sbText(c["id"]) + " exact assembly")
	}
}
func runSessionBoundsCorpus(t *testing.T) {
	t.Helper()
	root := "conformance/priv/conformance/attestation-profiles/session-bounds"
	execution := corpuscheck.New(t, root, filepath.Join("conformance", "priv", "conformance"), certifiedSessionBoundsIndexSHA256)
	data, err := os.ReadFile(filepath.Join(root, "index.json"))
	if err != nil {
		t.Fatal("session corpus missing")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != certifiedSessionBoundsIndexSHA256 {
		t.Fatal("certified session index")
	}
	var index struct {
		Files    []struct{ Path, SHA256 string }
		Count    int            `json:"case_count"`
		Families map[string]int `json:"family_counts"`
		Keys     []string       `json:"public_key_fingerprints"`
	}
	permissionRead(t, data, &index)
	documents := map[string][]byte{}
	names := map[string]bool{"index.json": true}
	for _, entry := range index.Files {
		data, err := os.ReadFile(filepath.Join(root, entry.Path))
		if err != nil {
			t.Fatal("missing indexed corpus file")
		}
		sum := sha256.Sum256(data)
		if len(data) > 65536 || hex.EncodeToString(sum[:]) != entry.SHA256 || names[entry.Path] {
			t.Fatal("indexed corpus integrity")
		}
		documents[entry.Path] = data
		names[entry.Path] = true
	}
	inventory, err := os.ReadDir(root)
	if err != nil || len(inventory) != len(names) {
		t.Fatal("exact session corpus inventory")
	}
	for _, entry := range inventory {
		if !names[entry.Name()] || entry.IsDir() {
			t.Fatal("unexpected session corpus file")
		}
	}
	var profile map[string]any
	permissionRead(t, documents["profile.json"], &profile)
	delete(documents, "profile.json")
	keys := []string{}
	for _, key := range profile["verification_keys"].([]any) {
		data, err := JcsEncode(sbValue(t, key), nil)
		if err != nil {
			t.Fatal("key census")
		}
		sum := sha256.Sum256(data)
		keys = append(keys, Base64urlEncode(sum[:]))
	}
	sort.Strings(keys)
	if !reflect.DeepEqual(keys, index.Keys) {
		t.Fatal("public key census")
	}
	ids := map[string]bool{}
	families := map[string]int{}
	for file, data := range documents {
		var rows []map[string]any
		permissionRead(t, data, &rows)
		for _, c := range rows {
			id := sbText(c["id"])
			if ids[id] {
				t.Fatal("duplicate corpus id")
			}
			ids[id] = true
			families[sbText(c["family"])]++
			kind := sbText(c["kind"])
			if kind == "canonical" || kind == "containment" {
				b := sbLimits(t, c["bounds"])
				var p SandboxBounds
				if recipe, ok := c["recipe"]; ok {
					r := sbMap(recipe)
					if r["name"] != "roots-count" {
						t.Fatal("unknown recipe")
					}
					p = SandboxBounds{}
					for i := int64(0); i < sbInt(r["count"]); i++ {
						p.FileSystemRoots = append(p.FileSystemRoots, Obj{{"path", Str("/root/" + strconv.FormatInt(i, 10))}, {"mode", Str("read")}})
					}
				} else {
					p = sbPolicy(t, c["policy"])
				}
				if kind == "canonical" {
					got, err := CanonicalSessionBounds(p, b)
					digest, de := SessionBoundsDigest(p, b)
					actual := map[string]any{"verdict": corpuscheck.Verdict(err)}
					if err == nil {
						actual["canonical"] = Base64urlEncode(got)
						actual["digest"] = Base64urlEncode(digest[:])
					}
					execution.Record(t, id, file, actual)
					valid := c["expected"] == "valid"
					if (err == nil) != valid || (de == nil) != valid {
						t.Fatal(id + " canonical verdict")
					}
					if valid && (string(got) != string(permissionRaw(t, sbText(c["canonical"]))) || digest != sbDigest(t, c["digest"])) {
						t.Fatal(id + " canonical bytes")
					}
				} else {
					within := WithinBounds(p, sbContext(t, c["context"], b))
					verdict := "invalid"
					if within {
						verdict = "valid"
					}
					execution.Record(t, id, file, map[string]any{"verdict": verdict})
					if within != (c["expected"] == "valid") {
						t.Fatal(id + " containment")
					}
				}
				continue
			}
			e := sbMap(c["context"])
			token := sbText(c["compact"])
			verdicts := sbMap(c["expected"])
			var de, ve error
			var b *Bounds
			switch kind {
			case "statement":
				x := sbStatementExpected(t, e)
				b = x.Bounds
				_, de = DecodeBoundsStatement(token, b)
				_, ve = CheckBoundsStatement(token, x)
			case "acknowledgment":
				x := sbAckExpected(t, e)
				b = x.StatementContext.Bounds
				_, de = DecodeEnforcementAcknowledgment(token, b)
				_, ve = CheckEnforcementAcknowledgment(token, x)
			case "session":
				x := sbSessionExpected(t, e)
				b = x.StatementContext.Bounds
				_, ve = CheckSessionProof(Credentials{Grant: sbText(c["grant_compact"]), Proof: token}, x)
			default:
				t.Fatal("unknown corpus case kind")
			}
			actual := map[string]any{"verify": corpuscheck.Verdict(ve)}
			if kind != "session" {
				actual["decode"] = corpuscheck.Verdict(de)
			}
			execution.Record(t, id, file, actual)
			if want, ok := verdicts["decode"]; ok && (de == nil) != (want == "valid") {
				t.Fatal(id + " decode verdict")
			}
			if (ve == nil) != (verdicts["verify"] == "valid") {
				t.Fatal(id + " verification verdict")
			}
			if c["producer"] == true {
				sbCorpusProducer(t, c, profile, b)
			}
		}
	}
	execution.Finish()
	if len(ids) != index.Count || !reflect.DeepEqual(families, index.Families) {
		t.Fatal("complete session corpus census")
	}
}
