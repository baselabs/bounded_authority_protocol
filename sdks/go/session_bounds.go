package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const sessionCreationOperation = "ba.acp.session.create"
const (
	KindSessionBounds             Kind = "session_bounds"
	KindEnforcementAcknowledgment Kind = "enforcement_acknowledgment"
)

// SessionBoundsVerification records signature and binding checks, never authority.
type SessionBoundsVerification int

const SessionBoundsSignatureAndBinding SessionBoundsVerification = iota

// SandboxBounds closed lexical sandbox policy. Empty categories deny that capability.
type SandboxBounds struct {
	FileSystemRoots     []Value
	CommandPatterns     []Value
	NetworkDestinations []string
	Publication         Value
}

// String returns the fixed redacted diagnostic for SandboxBounds.
func (SandboxBounds) String() string { return "SandboxBounds<redacted>" }

// GoString returns the fixed redacted diagnostic for SandboxBounds.
func (SandboxBounds) GoString() string { return "SandboxBounds<redacted>" }

// BoundsStatement issuer statement producer input; the producer computes the policy digest.
type BoundsStatement struct {
	IssuerKeyID   string
	Issuer        string
	Audience      string
	BuildIdentity string
	Nonce         string
	IssuedAt      int64
	NotBefore     int64
	ExpiresAt     int64
	DecisionID    string
	SandboxBounds SandboxBounds
}

// String returns the fixed redacted diagnostic for BoundsStatement.
func (BoundsStatement) String() string { return "BoundsStatement<redacted>" }

// GoString returns the fixed redacted diagnostic for BoundsStatement.
func (BoundsStatement) GoString() string { return "BoundsStatement<redacted>" }

// ExpectedBoundsStatement caller-pinned issuer, build, challenge, evaluation time, and replay snapshot.
type ExpectedBoundsStatement struct {
	TrustedIssuer  HistoricalPublicKey
	Issuer         string
	Audience       string
	BuildIdentity  string
	Nonce          string
	DecisionID     string
	EvaluationTime int64
	ClockSkew      int64
	SeenNonces     []string
	Bounds         *Bounds
}

// String returns the fixed redacted diagnostic for ExpectedBoundsStatement.
func (ExpectedBoundsStatement) String() string { return "ExpectedBoundsStatement<redacted>" }

// GoString returns the fixed redacted diagnostic for ExpectedBoundsStatement.
func (ExpectedBoundsStatement) GoString() string { return "ExpectedBoundsStatement<redacted>" }

// SessionBoundsContext complete effective roots and tool-server configuration for lexical containment.
type SessionBoundsContext struct {
	WorkingDirectory string
	Roots            []Value
	ToolServers      []Value
	Bounds           *Bounds
}

// String returns the fixed redacted diagnostic for SessionBoundsContext.
func (SessionBoundsContext) String() string { return "SessionBoundsContext<redacted>" }

// GoString returns the fixed redacted diagnostic for SessionBoundsContext.
func (SessionBoundsContext) GoString() string { return "SessionBoundsContext<redacted>" }

// SessionIntent session creation arguments bound to both policy and exact signed statement.
type SessionIntent struct {
	WorkingDirectory string
	Roots            []Value
	ToolServers      []Value
	BoundsDigest     [32]byte
	StatementDigest  [32]byte
}

// String returns the fixed redacted diagnostic for SessionIntent.
func (SessionIntent) String() string { return "SessionIntent<redacted>" }

// GoString returns the fixed redacted diagnostic for SessionIntent.
func (SessionIntent) GoString() string { return "SessionIntent<redacted>" }

// SessionProof challenged major-2 holder proof producer input for session creation.
type SessionProof struct {
	HolderPublicKey []byte
	GrantCompact    string
	ProofID         string
	InvocationID    string
	IssuedAt        int64
	Nonce           string
	TargetURI       string
	Intent          SessionIntent
}

// String returns the fixed redacted diagnostic for SessionProof.
func (SessionProof) String() string { return "SessionProof<redacted>" }

// GoString returns the fixed redacted diagnostic for SessionProof.
func (SessionProof) GoString() string { return "SessionProof<redacted>" }

// ExpectedSession raw statement and independently configured grant ctx for session verification.
type ExpectedSession struct {
	TrustedIssuer    TrustedIssuer
	Issuer           string
	Audience         string
	TargetURI        string
	InvocationID     string
	ProofMaxAge      int64
	Intent           SessionIntent
	BoundsStatement  string
	StatementContext ExpectedBoundsStatement
}

// String returns the fixed redacted diagnostic for ExpectedSession.
func (ExpectedSession) String() string { return "ExpectedSession<redacted>" }

// GoString returns the fixed redacted diagnostic for ExpectedSession.
func (ExpectedSession) GoString() string { return "ExpectedSession<redacted>" }

// EnforcementAcknowledgment host acknowledgment producer input; declares enforcement without measuring it.
type EnforcementAcknowledgment struct {
	HostKeyID       string
	BoundsDigest    [32]byte
	StatementDigest [32]byte
	InvocationID    string
	SessionID       string
	IssuedAt        int64
	Mechanisms      []Value
}

// String returns the fixed redacted diagnostic for EnforcementAcknowledgment.
func (EnforcementAcknowledgment) String() string { return "EnforcementAcknowledgment<redacted>" }

// GoString returns the fixed redacted diagnostic for EnforcementAcknowledgment.
func (EnforcementAcknowledgment) GoString() string { return "EnforcementAcknowledgment<redacted>" }

// ExpectedAcknowledgment caller-pinned host key, raw statement, and complete expected session ctx.
type ExpectedAcknowledgment struct {
	TrustedHost      HistoricalPublicKey
	InvocationID     string
	SessionID        string
	BoundsStatement  string
	StatementContext ExpectedBoundsStatement
	SessionContext   SessionBoundsContext
}

// String returns the fixed redacted diagnostic for ExpectedAcknowledgment.
func (ExpectedAcknowledgment) String() string { return "ExpectedAcknowledgment<redacted>" }

// GoString returns the fixed redacted diagnostic for ExpectedAcknowledgment.
func (ExpectedAcknowledgment) GoString() string { return "ExpectedAcknowledgment<redacted>" }

// DecodedBoundsStatement untrusted statement fields; decoding evaluates neither signature nor trust.
type DecodedBoundsStatement struct {
	Version       int
	IssuerKeyID   string
	Issuer        string
	Audience      string
	BuildIdentity string
	Nonce         string
	IssuedAt      int64
	NotBefore     int64
	ExpiresAt     int64
	DecisionID    string
	SandboxBounds SandboxBounds
	BoundsDigest  [32]byte
	Verification  DecodeStatus
}

// String returns the fixed redacted diagnostic for DecodedBoundsStatement.
func (DecodedBoundsStatement) String() string { return "DecodedBoundsStatement<redacted>" }

// GoString returns the fixed redacted diagnostic for DecodedBoundsStatement.
func (DecodedBoundsStatement) GoString() string { return "DecodedBoundsStatement<redacted>" }

// BoundsStatementFacts verified statement facts; derivation, replay reservation, and authority remain external.
type BoundsStatementFacts struct {
	Version              int
	IssuerKeyID          string
	IssuerKeyFingerprint [32]byte
	Issuer               string
	Audience             string
	BuildIdentity        string
	Nonce                string
	IssuedAt             int64
	NotBefore            int64
	ExpiresAt            int64
	DecisionID           string
	SandboxBounds        SandboxBounds
	BoundsDigest         [32]byte
	StatementDigest      [32]byte
	Verification         SessionBoundsVerification
	Trust                Trust
}

// String returns the fixed redacted diagnostic for BoundsStatementFacts.
func (BoundsStatementFacts) String() string { return "BoundsStatementFacts<redacted>" }

// GoString returns the fixed redacted diagnostic for BoundsStatementFacts.
func (BoundsStatementFacts) GoString() string { return "BoundsStatementFacts<redacted>" }

// DecodedEnforcementAcknowledgment untrusted host acknowledgment fields; decoding evaluates neither signature nor trust.
type DecodedEnforcementAcknowledgment struct {
	Version         int
	HostKeyID       string
	BoundsDigest    [32]byte
	StatementDigest [32]byte
	InvocationID    string
	SessionID       string
	IssuedAt        int64
	Mechanisms      []Value
	Verification    DecodeStatus
}

// String returns the fixed redacted diagnostic for DecodedEnforcementAcknowledgment.
func (DecodedEnforcementAcknowledgment) String() string {
	return "DecodedEnforcementAcknowledgment<redacted>"
}

// GoString returns the fixed redacted diagnostic for DecodedEnforcementAcknowledgment.
func (DecodedEnforcementAcknowledgment) GoString() string {
	return "DecodedEnforcementAcknowledgment<redacted>"
}

// EnforcementAcknowledgmentFacts verified host claim; neither sandbox measurement nor session authorization.
type EnforcementAcknowledgmentFacts struct {
	Version            int
	HostKeyID          string
	HostKeyFingerprint [32]byte
	BoundsDigest       [32]byte
	StatementDigest    [32]byte
	InvocationID       string
	SessionID          string
	IssuedAt           int64
	Mechanisms         []Value
	Verification       SessionBoundsVerification
	Trust              Trust
}

// String returns the fixed redacted diagnostic for EnforcementAcknowledgmentFacts.
func (EnforcementAcknowledgmentFacts) String() string {
	return "EnforcementAcknowledgmentFacts<redacted>"
}

// GoString returns the fixed redacted diagnostic for EnforcementAcknowledgmentFacts.
func (EnforcementAcknowledgmentFacts) GoString() string {
	return "EnforcementAcknowledgmentFacts<redacted>"
}

// Internal validation failures unwind only to the existing closed public boundary.
func sessionRequire(ok bool) {
	if !ok {
		panic(ErrInvalid)
	}
}
func sessionMust[T any](value T, err error) T { sessionRequire(err == nil); return value }
func sessionLimits(bounds *Bounds) Bounds     { return sessionMust(resolveBounds(bounds)) }
func sessionObject(value Value, keys ...string) map[string]Value {
	object, ok := value.(Obj)
	sessionRequire(ok && len(object) == len(keys))
	out := make(map[string]Value, len(object))
	for _, member := range object {
		_, duplicate := out[member.Key]
		sessionRequire(!duplicate)
		out[member.Key] = member.Val
	}
	for _, key := range keys {
		_, present := out[key]
		sessionRequire(present)
	}
	return out
}
func sessionString(value Value) string { s, ok := value.(Str); sessionRequire(ok); return string(s) }
func sessionInteger(value Value, b Bounds) int64 {
	n, ok := value.(Int)
	sessionRequire(ok && int64(n) >= -int64(b.IntegerMagnitude) && int64(n) <= int64(b.IntegerMagnitude))
	return int64(n)
}
func sessionArray(value Value, b Bounds) []Value {
	a, ok := value.(Arr)
	sessionRequire(ok && len(a) <= b.ArrayItems)
	return a
}
func sessionText(value string, maximum int, nonempty bool) bool {
	return utf8.ValidString(value) && len(value) <= maximum && (!nonempty || len(value) > 0)
}
func sessionEncode(value Value, b Bounds) []byte {
	data := sessionMust(JcsEncode(value, &b))
	sessionRequire(len(data) <= b.JSONBytes)
	return data
}
func sessionPath(path string, b Bounds) bool {
	if !sessionText(path, b.StringBytes, true) || !strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return false
	}
	for _, c := range []byte(path) {
		if c < 32 || c == 127 {
			return false
		}
	}
	if path == "/" {
		return true
	}
	parts := strings.Split(path[1:], "/")
	if len(parts) > b.PathSegments {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
	}
	return true
}

var sessionIPvFuture = regexp.MustCompile(`(?i)^https://\[v[0-9a-f]+\.`)
var sessionIPvZone = regexp.MustCompile(`^https://\[[^\]]*%`)
var sessionMember = regexp.MustCompile(`^/(file_system_roots|command_patterns|network_destinations)(/(0|[1-9][0-9]*))?$`)

func sessionDestination(value string, b Bounds) bool {
	normalized, err := UriNormalize(value, &b)
	return sessionText(value, b.URIBYtes, true) && err == nil && normalized == value && !strings.Contains(value, "*") && !sessionIPvFuture.MatchString(value) && !sessionIPvZone.MatchString(value)
}
func sessionArgument(value Value, b Bounds) string {
	s := sessionString(value)
	sessionRequire(sessionText(s, b.StringBytes, false) && !strings.ContainsRune(s, 0))
	return s
}
func sessionRoots(values []Value, b Bounds) []Value {
	sessionRequire(len(values) <= 64 && len(values) <= b.ArrayItems)
	seen := map[string]bool{}
	result := append([]Value{}, values...)
	for _, v := range result {
		r := sessionObject(v, "path", "mode")
		path, mode := sessionString(r["path"]), sessionString(r["mode"])
		sessionRequire(sessionPath(path, b) && (mode == "read" || mode == "write") && !seen[path])
		seen[path] = true
	}
	sort.Slice(result, func(i, j int) bool { return sessionRootPath(result[i]) < sessionRootPath(result[j]) })
	return result
}
func sessionRootPath(value Value) string {
	return sessionString(sessionObject(value, "path", "mode")["path"])
}
func sessionRest(value Value) bool {
	v, ok := value.(Obj)
	return ok && len(v) == 1 && v[0].Key == "rest" && v[0].Val == Bool(true)
}
func canonicalSessionPolicy(policy SandboxBounds, b Bounds) Obj {
	roots := sessionRoots(policy.FileSystemRoots, b)
	sessionRequire(len(policy.CommandPatterns) <= 64 && len(policy.CommandPatterns) <= b.ArrayItems)
	commands := append([]Value{}, policy.CommandPatterns...)
	commandBytes := map[string]bool{}
	for _, command := range commands {
		c := sessionObject(command, "executable", "arguments")
		sessionRequire(sessionPath(sessionString(c["executable"]), b))
		args := sessionArray(c["arguments"], b)
		for i, arg := range args {
			if i != len(args)-1 || !sessionRest(arg) {
				sessionArgument(arg, b)
			}
		}
		canonical := string(sessionEncode(command, b))
		sessionRequire(!commandBytes[canonical])
		commandBytes[canonical] = true
	}
	sort.Slice(commands, func(i, j int) bool {
		return bytes.Compare(sessionEncode(commands[i], b), sessionEncode(commands[j], b)) < 0
	})
	destinations := append([]string{}, policy.NetworkDestinations...)
	sessionRequire(len(destinations) <= 64 && len(destinations) <= b.ArrayItems)
	seen := map[string]bool{}
	for _, d := range destinations {
		sessionRequire(sessionDestination(d, b) && !seen[d])
		seen[d] = true
	}
	sort.Strings(destinations)
	network := Arr{}
	for _, d := range destinations {
		network = append(network, Str(d))
	}
	out := Obj{{"file_system_roots", Arr(roots)}, {"command_patterns", Arr(commands)}, {"network_destinations", network}}
	coverage := 4 + len(roots) + len(commands) + len(destinations)
	if policy.Publication != nil {
		pub := sessionObject(policy.Publication, "broker")
		sessionRequire(sessionDestination(sessionString(pub["broker"]), b))
		out = append(out, Member{"publication", policy.Publication})
		coverage++
	}
	sessionRequire(coverage <= b.ArrayItems)
	sessionEncode(out, b)
	return out
}
func sessionPolicyFromWire(value Value, b Bounds) SandboxBounds {
	obj, ok := value.(Obj)
	sessionRequire(ok)
	keys := []string{"file_system_roots", "command_patterns", "network_destinations"}
	if len(obj) == 4 {
		keys = append(keys, "publication")
	}
	m := sessionObject(obj, keys...)
	p := SandboxBounds{FileSystemRoots: sessionArray(m["file_system_roots"], b), CommandPatterns: sessionArray(m["command_patterns"], b)}
	for _, v := range sessionArray(m["network_destinations"], b) {
		p.NetworkDestinations = append(p.NetworkDestinations, sessionString(v))
	}
	if len(obj) == 4 {
		p.Publication = m["publication"]
		sessionRequire(p.Publication != nil)
	}
	canonical := canonicalSessionPolicy(p, b)
	sessionRequire(bytes.Equal(sessionEncode(canonical, b), sessionEncode(value, b)))
	return p
}
func sessionPolicyHash(value Value, b Bounds) [32]byte {
	data := sessionEncode(value, b)
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(data)))
	h := sha256.New()
	h.Write([]byte("BAP-SESSION-BOUNDS\x00BOUNDS\x00"))
	h.Write(size[:])
	h.Write(data)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

// CanonicalSessionBounds returns the bounded canonical policy bytes.
func CanonicalSessionBounds(policy SandboxBounds, bounds *Bounds) (out []byte, err error) {
	defer closedResult(&err)
	b := sessionLimits(bounds)
	return sessionEncode(canonicalSessionPolicy(policy, b), b), nil
}

// SessionBoundsDigest hashes the canonical policy with its own length-framed domain.
func SessionBoundsDigest(policy SandboxBounds, bounds *Bounds) (out [32]byte, err error) {
	defer closedResult(&err)
	b := sessionLimits(bounds)
	return sessionPolicyHash(canonicalSessionPolicy(policy, b), b), nil
}
func sessionCovered(path, mode string, roots []Value) bool {
	for _, v := range roots {
		r := sessionObject(v, "path", "mode")
		parent := sessionString(r["path"])
		if (mode == "read" || sessionString(r["mode"]) == "write") && (parent == "/" || path == parent || strings.HasPrefix(path, parent+"/")) {
			return true
		}
	}
	return false
}
func sessionContextValue(directory string, roots, servers []Value, b Bounds) Obj {
	sessionRequire(sessionPath(directory, b))
	roots = sessionRoots(roots, b)
	sessionRequire(sessionCovered(directory, "read", roots) && len(servers) <= 64 && len(servers) <= b.ArrayItems)
	result := append([]Value{}, servers...)
	seen := map[string]bool{}
	for _, v := range result {
		object, ok := v.(Obj)
		sessionRequire(ok)
		remote := false
		for _, entry := range object {
			if entry.Key == "type" {
				remote = true
			}
		}
		var server map[string]Value
		if remote {
			server = sessionObject(v, "type", "name", "url", "headers")
			kind := sessionString(server["type"])
			sessionRequire((kind == "http" || kind == "sse") && sessionDestination(sessionString(server["url"]), b))
			sessionRequire(len(sessionArray(server["headers"], b)) == 0)
		} else {
			server = sessionObject(v, "name", "command", "args", "env")
			sessionRequire(sessionPath(sessionString(server["command"]), b) && len(sessionArray(server["env"], b)) == 0)
			for _, arg := range sessionArray(server["args"], b) {
				sessionArgument(arg, b)
			}
		}
		name := sessionString(server["name"])
		sessionRequire(opaquePermissionIdentifier(name, b) && !seen[name])
		seen[name] = true
	}
	sort.Slice(result, func(i, j int) bool { return sessionServerName(result[i]) < sessionServerName(result[j]) })
	value := Obj{{"working_directory", Str(directory)}, {"roots", Arr(roots)}, {"tool_servers", Arr(result)}}
	sessionEncode(value, b)
	return value
}
func sessionServerName(value Value) string {
	for _, member := range value.(Obj) {
		if member.Key == "name" {
			return sessionString(member.Val)
		}
	}
	panic(ErrInvalid)
}
func sessionCommandMatches(command, server map[string]Value, b Bounds) bool {
	if sessionString(command["executable"]) != sessionString(server["command"]) {
		return false
	}
	pattern, args := sessionArray(command["arguments"], b), sessionArray(server["args"], b)
	for i, p := range pattern {
		if sessionRest(p) {
			return true
		}
		if i >= len(args) || sessionString(p) != sessionString(args[i]) {
			return false
		}
	}
	return len(pattern) == len(args)
}
func sessionContains(policy Obj, ctx Obj, b Bounds) bool {
	p := sessionPolicyMap(policy)
	c := sessionObject(ctx, "working_directory", "roots", "tool_servers")
	roots := sessionArray(p["file_system_roots"], b)
	if !sessionCovered(sessionString(c["working_directory"]), "read", roots) {
		return false
	}
	for _, v := range sessionArray(c["roots"], b) {
		r := sessionObject(v, "path", "mode")
		if !sessionCovered(sessionString(r["path"]), sessionString(r["mode"]), roots) {
			return false
		}
	}
	destinations := sessionArray(p["network_destinations"], b)
	commands := sessionArray(p["command_patterns"], b)
	for _, v := range sessionArray(c["tool_servers"], b) {
		remote := false
		for _, member := range v.(Obj) {
			if member.Key == "type" {
				remote = true
			}
		}
		if remote {
			s := sessionObject(v, "type", "name", "url", "headers")
			found := false
			for _, d := range destinations {
				if sessionString(d) == sessionString(s["url"]) {
					found = true
				}
			}
			if !found {
				return false
			}
		} else {
			s := sessionObject(v, "name", "command", "args", "env")
			if !sessionCovered(sessionString(s["command"]), "read", roots) {
				return false
			}
			found := false
			for _, p := range commands {
				if sessionCommandMatches(sessionObject(p, "executable", "arguments"), s, b) {
					found = true
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}
func sessionPolicyMap(p Obj) map[string]Value {
	keys := []string{"file_system_roots", "command_patterns", "network_destinations"}
	if len(p) == 4 {
		keys = append(keys, "publication")
	}
	return sessionObject(p, keys...)
}

// WithinBounds checks lexical containment, returning false for malformed or uncovered inputs.
func WithinBounds(policy SandboxBounds, ctx SessionBoundsContext) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	b := sessionLimits(ctx.Bounds)
	return sessionContains(canonicalSessionPolicy(policy, b), sessionContextValue(ctx.WorkingDirectory, ctx.Roots, ctx.ToolServers, b), b)
}

// SessionArguments constructs exactly the five required canonical session arguments.
func SessionArguments(intent SessionIntent, bounds *Bounds) (out Value, err error) {
	defer closedResult(&err)
	b := sessionLimits(bounds)
	sessionRequire(intent.BoundsDigest != [32]byte{} && intent.StatementDigest != [32]byte{})
	args := sessionContextValue(intent.WorkingDirectory, intent.Roots, intent.ToolServers, b)
	args = append(args, Member{"bounds_digest", Str(Base64urlEncode(intent.BoundsDigest[:]))}, Member{"statement_digest", Str(Base64urlEncode(intent.StatementDigest[:]))})
	sessionEncode(args, b)
	return args, nil
}

func sessionType(kind Kind) string {
	if kind == KindSessionBounds {
		return "ba+session-bounds"
	}
	sessionRequire(kind == KindEnforcementAcknowledgment)
	return "ba+enforcement-acknowledgment"
}
func sessionDigestValue(value Value) [32]byte {
	digest, ok := canonicalDigestString(sessionString(value))
	sessionRequire(ok && digest != [32]byte{})
	return digest
}
func sessionMechanisms(value []Value, b Bounds, ordered bool) []Value {
	sessionRequire(len(value) <= b.ArrayItems)
	result := append([]Value{}, value...)
	seen := map[string]bool{}
	for _, v := range result {
		m := sessionObject(v, "member", "mechanism")
		member, mechanism := sessionString(m["member"]), sessionString(m["mechanism"])
		sessionRequire(sessionText(member, b.StringBytes, true) && !seen[member])
		seen[member] = true
		sessionRequire(member == "/publication" || member == "/publication/broker" || sessionMember.MatchString(member))
		sessionRequire(mechanism == "filesystem-mediation" || mechanism == "process-mediation" || mechanism == "network-mediation" || mechanism == "publication-broker" || mechanism == "deny-all")
	}
	sort.Slice(result, func(i, j int) bool {
		return sessionString(sessionObject(result[i], "member", "mechanism")["member"]) < sessionString(sessionObject(result[j], "member", "mechanism")["member"])
	})
	if ordered {
		sessionRequire(bytes.Equal(sessionEncode(Arr(result), b), sessionEncode(Arr(value), b)))
	}
	sessionEncode(Arr(result), b)
	return result
}
func sessionCoverage(entries []Value, p Obj, b Bounds) bool {
	policy := sessionPolicyMap(p)
	categories := []struct{ name, mechanism string }{{"file_system_roots", "filesystem-mediation"}, {"command_patterns", "process-mediation"}, {"network_destinations", "network-mediation"}}
	required := map[string][]string{}
	for _, c := range categories {
		values := sessionArray(policy[c.name], b)
		allowed := []string{c.mechanism}
		if len(values) == 0 {
			allowed = append(allowed, "deny-all")
		}
		required["/"+c.name] = allowed
		for i := range values {
			required["/"+c.name+"/"+strconv.Itoa(i)] = []string{c.mechanism}
		}
	}
	if _, present := policy["publication"]; present {
		required["/publication"] = []string{"publication-broker"}
		required["/publication/broker"] = []string{"publication-broker"}
	} else {
		required["/publication"] = []string{"deny-all"}
	}
	if len(entries) != len(required) {
		return false
	}
	for _, e := range entries {
		m := sessionObject(e, "member", "mechanism")
		allowed := required[sessionString(m["member"])]
		found := false
		for _, mechanism := range allowed {
			if mechanism == sessionString(m["mechanism"]) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func sessionStatementFields(kid string, value Value, b Bounds) DecodedBoundsStatement {
	c := sessionObject(value, "v", "iss", "aud", "build_identity", "nonce", "iat", "nbf", "exp", "decision_id", "bounds", "bounds_digest")
	sessionRequire(sessionInteger(c["v"], b) == 1 && validKid(kid, b.KidBytes))
	issuer, audience, decision := sessionString(c["iss"]), sessionString(c["aud"]), sessionString(c["decision_id"])
	sessionRequire(validRoleAttestationStringOrURI(issuer, b.IdentifierBytes) && validRoleAttestationStringOrURI(audience, b.IdentifierBytes) && validRoleAttestationStringOrURI(decision, b.IdentifierBytes))
	build, nonce := sessionString(c["build_identity"]), sessionString(c["nonce"])
	sessionRequire(sessionText(build, b.IdentifierBytes, true) && sessionText(nonce, b.NonceBytes, true))
	iat, nbf, exp := sessionInteger(c["iat"], b), sessionInteger(c["nbf"], b), sessionInteger(c["exp"], b)
	sessionRequire(iat < exp && nbf < exp)
	return DecodedBoundsStatement{Version: 1, IssuerKeyID: kid, Issuer: issuer, Audience: audience, BuildIdentity: build, Nonce: nonce,
		IssuedAt: iat, NotBefore: nbf, ExpiresAt: exp, DecisionID: decision, SandboxBounds: sessionPolicyFromWire(c["bounds"], b),
		BoundsDigest: sessionDigestValue(c["bounds_digest"]), Verification: DecodeVerificationNotEvaluated}
}
func sessionAckFields(kid string, value Value, b Bounds) DecodedEnforcementAcknowledgment {
	c := sessionObject(value, "v", "bounds_digest", "statement_digest", "ba_inv", "session_id", "iat", "mechanisms")
	sessionRequire(sessionInteger(c["v"], b) == 1 && validKid(kid, b.KidBytes))
	invocation, session := sessionString(c["ba_inv"]), sessionString(c["session_id"])
	sessionRequire(validUUID(invocation) && opaquePermissionIdentifier(session, b))
	return DecodedEnforcementAcknowledgment{Version: 1, HostKeyID: kid, BoundsDigest: sessionDigestValue(c["bounds_digest"]),
		StatementDigest: sessionDigestValue(c["statement_digest"]), InvocationID: invocation, SessionID: session,
		IssuedAt: sessionInteger(c["iat"], b), Mechanisms: sessionMechanisms(sessionArray(c["mechanisms"], b), b, true), Verification: DecodeVerificationNotEvaluated}
}

type sessionParsed struct {
	parts          compactParts
	statement      DecodedBoundsStatement
	acknowledgment DecodedEnforcementAcknowledgment
}

func sessionParse(kind Kind, compact string, b Bounds) sessionParsed {
	sessionRequire(len(compact) <= b.AnchorBytes && b.DecodedSegmentBytes >= b.SignatureBytes)
	parts := sessionMust(splitCompact(compact, b))
	kid := sessionMust(decodeSiblingHeader(parts, b, sessionType(kind)))
	payload := sessionMust(JsonDecode(parts.Payload, &b))
	sessionRequire(bytes.Equal(sessionEncode(payload, b), parts.Payload))
	result := sessionParsed{parts: parts}
	if kind == KindSessionBounds {
		result.statement = sessionStatementFields(kid, payload, b)
	} else {
		result.acknowledgment = sessionAckFields(kid, payload, b)
	}
	return result
}
func sessionInput(kind Kind, kid string, payload Value, b Bounds) SigningInput {
	protected := sessionEncode(Obj{{"alg", Str("EdDSA")}, {"kid", Str(kid)}, {"typ", Str(sessionType(kind))}}, b)
	body := sessionEncode(payload, b)
	sessionRequire(len(protected) <= b.DecodedSegmentBytes && len(body) <= b.DecodedSegmentBytes && b.DecodedSegmentBytes >= 64)
	h, p := Base64urlEncode(protected), Base64urlEncode(body)
	sessionRequire(len(h) <= b.EncodedSegmentBytes && len(p) <= b.EncodedSegmentBytes && b.EncodedSegmentBytes >= 86)
	size := len(h) + len(p) + 88
	sessionRequire(size <= b.CompactBytes && size <= b.AnchorBytes)
	return SigningInput{Kind: kind, Protected: protected, Payload: body}
}

// BoundsStatementSigningInput produces issuer signing bytes and computes the policy digest.
func BoundsStatementSigningInput(value BoundsStatement, bounds *Bounds) (out SigningInput, err error) {
	defer closedResult(&err)
	b := sessionLimits(bounds)
	policy := canonicalSessionPolicy(value.SandboxBounds, b)
	digest := sessionPolicyHash(policy, b)
	claims := Obj{{"v", Int(1)}, {"iss", Str(value.Issuer)}, {"aud", Str(value.Audience)}, {"build_identity", Str(value.BuildIdentity)},
		{"nonce", Str(value.Nonce)}, {"iat", Int(value.IssuedAt)}, {"nbf", Int(value.NotBefore)}, {"exp", Int(value.ExpiresAt)},
		{"decision_id", Str(value.DecisionID)}, {"bounds", policy}, {"bounds_digest", Str(Base64urlEncode(digest[:]))}}
	sessionStatementFields(value.IssuerKeyID, claims, b)
	return sessionInput(KindSessionBounds, value.IssuerKeyID, claims, b), nil
}

// EnforcementAcknowledgmentSigningInput produces canonical host signing bytes.
func EnforcementAcknowledgmentSigningInput(value EnforcementAcknowledgment, bounds *Bounds) (out SigningInput, err error) {
	defer closedResult(&err)
	b := sessionLimits(bounds)
	sessionRequire(value.BoundsDigest != [32]byte{} && value.StatementDigest != [32]byte{})
	mechanisms := sessionMechanisms(value.Mechanisms, b, false)
	claims := Obj{{"v", Int(1)}, {"bounds_digest", Str(Base64urlEncode(value.BoundsDigest[:]))}, {"statement_digest", Str(Base64urlEncode(value.StatementDigest[:]))},
		{"ba_inv", Str(value.InvocationID)}, {"session_id", Str(value.SessionID)}, {"iat", Int(value.IssuedAt)}, {"mechanisms", Arr(mechanisms)}}
	sessionAckFields(value.HostKeyID, claims, b)
	return sessionInput(KindEnforcementAcknowledgment, value.HostKeyID, claims, b), nil
}
func sessionAssemble(kind Kind, input SigningInput, signature []byte, b Bounds) string {
	sessionRequire(input.Kind == kind && len(signature) == 64)
	// R serves both point positions in this encoding-only gate; no key is selected.
	sessionRequire(strictGate(signature, signature[:32]))
	compact := string(signingInputMessage(input)) + "." + Base64urlEncode(signature)
	sessionParse(kind, compact, b)
	return compact
}

// AssembleBoundsStatement checks canonical encoding and closure without claiming signature validity.
func AssembleBoundsStatement(input SigningInput, signature []byte, bounds *Bounds) (out string, err error) {
	defer closedResult(&err)
	return sessionAssemble(KindSessionBounds, input, signature, sessionLimits(bounds)), nil
}

// AssembleEnforcementAcknowledgment assembles the closed host acknowledgment.
func AssembleEnforcementAcknowledgment(input SigningInput, signature []byte, bounds *Bounds) (out string, err error) {
	defer closedResult(&err)
	return sessionAssemble(KindEnforcementAcknowledgment, input, signature, sessionLimits(bounds)), nil
}

// DecodeBoundsStatement returns untrusted structural fields, without binding or signature checks.
func DecodeBoundsStatement(compact string, bounds *Bounds) (out DecodedBoundsStatement, err error) {
	defer closedResult(&err)
	return sessionParse(KindSessionBounds, compact, sessionLimits(bounds)).statement, nil
}

// DecodeEnforcementAcknowledgment returns untrusted host-claim fields.
func DecodeEnforcementAcknowledgment(compact string, bounds *Bounds) (out DecodedEnforcementAcknowledgment, err error) {
	defer closedResult(&err)
	return sessionParse(KindEnforcementAcknowledgment, compact, sessionLimits(bounds)).acknowledgment, nil
}
func sessionHistorical(key HistoricalPublicKey, b Bounds) [32]byte {
	sessionRequire(validKid(key.KeyID, b.KidBytes))
	sessionInteger(Int(key.ValidFrom), b)
	if !key.ValidBeforeUnbounded {
		sessionInteger(Int(key.ValidBefore), b)
		sessionRequire(key.ValidBefore > key.ValidFrom)
	}
	return sessionMust(PublicKeyThumbprintRaw(key.PublicKey, &b))
}
func sessionVerifyStatement(compact string, e ExpectedBoundsStatement, b Bounds) BoundsStatementFacts {
	fingerprint := sessionHistorical(e.TrustedIssuer, b)
	sessionRequire(validRoleAttestationStringOrURI(e.Issuer, b.IdentifierBytes) && validRoleAttestationStringOrURI(e.Audience, b.IdentifierBytes) && validRoleAttestationStringOrURI(e.DecisionID, b.IdentifierBytes))
	sessionRequire(sessionText(e.BuildIdentity, b.IdentifierBytes, true) && sessionText(e.Nonce, b.NonceBytes, true))
	sessionInteger(Int(e.EvaluationTime), b)
	sessionRequire(e.ClockSkew >= 0 && e.ClockSkew <= int64(b.ClockSkew) && len(e.SeenNonces) <= b.ArrayItems)
	seen := map[string]bool{}
	for _, n := range e.SeenNonces {
		sessionRequire(sessionText(n, b.NonceBytes, true) && !seen[n] && n != e.Nonce)
		seen[n] = true
	}
	parsed := sessionParse(KindSessionBounds, compact, b)
	f := parsed.statement
	sessionRequire(f.IssuerKeyID == e.TrustedIssuer.KeyID && f.Issuer == e.Issuer && f.Audience == e.Audience && f.BuildIdentity == e.BuildIdentity && f.Nonce == e.Nonce && f.DecisionID == e.DecisionID)
	sessionRequire(f.IssuedAt <= e.EvaluationTime+e.ClockSkew && f.NotBefore <= e.EvaluationTime+e.ClockSkew && f.ExpiresAt > e.EvaluationTime-e.ClockSkew && keyCovers(e.TrustedIssuer, f.IssuedAt))
	sessionRequire(f.BoundsDigest == sessionPolicyHash(canonicalSessionPolicy(f.SandboxBounds, b), b))
	sessionRequire(verifyEd25519(e.TrustedIssuer.PublicKey, []byte(parsed.parts.ProtectedSeg+"."+parsed.parts.PayloadSeg), parsed.parts.Signature) == nil)
	return BoundsStatementFacts{Version: 1, IssuerKeyID: f.IssuerKeyID, IssuerKeyFingerprint: fingerprint, Issuer: f.Issuer, Audience: f.Audience,
		BuildIdentity: f.BuildIdentity, Nonce: f.Nonce, IssuedAt: f.IssuedAt, NotBefore: f.NotBefore, ExpiresAt: f.ExpiresAt, DecisionID: f.DecisionID,
		SandboxBounds: f.SandboxBounds, BoundsDigest: f.BoundsDigest, StatementDigest: sha256.Sum256([]byte(compact)), Verification: SessionBoundsSignatureAndBinding, Trust: TrustNotEvaluated}
}

// CheckBoundsStatement verifies exact issuer ctx, challenge snapshot, time, digest, and signature.
func CheckBoundsStatement(compact string, expected ExpectedBoundsStatement) (out BoundsStatementFacts, err error) {
	defer closedResult(&err)
	return sessionVerifyStatement(compact, expected, sessionLimits(expected.Bounds)), nil
}

// CheckEnforcementAcknowledgment rechecks the raw statement, lexical containment, and host claim.
func CheckEnforcementAcknowledgment(compact string, e ExpectedAcknowledgment) (out EnforcementAcknowledgmentFacts, err error) {
	defer closedResult(&err)
	b := sessionLimits(e.StatementContext.Bounds)
	statement := sessionVerifyStatement(e.BoundsStatement, e.StatementContext, b)
	sessionLimits(e.SessionContext.Bounds)
	policy := canonicalSessionPolicy(statement.SandboxBounds, b)
	ctx := sessionContextValue(e.SessionContext.WorkingDirectory, e.SessionContext.Roots, e.SessionContext.ToolServers, b)
	sessionRequire(sessionContains(policy, ctx, b))
	fingerprint := sessionHistorical(e.TrustedHost, b)
	sessionRequire(validUUID(e.InvocationID) && opaquePermissionIdentifier(e.SessionID, b))
	parsed := sessionParse(KindEnforcementAcknowledgment, compact, b)
	f := parsed.acknowledgment
	sessionRequire(f.HostKeyID == e.TrustedHost.KeyID && keyCovers(e.TrustedHost, f.IssuedAt))
	sessionRequire(f.BoundsDigest == statement.BoundsDigest && f.StatementDigest == statement.StatementDigest && f.InvocationID == e.InvocationID && f.SessionID == e.SessionID)
	sessionRequire(sessionCoverage(f.Mechanisms, policy, b))
	sessionRequire(verifyEd25519(e.TrustedHost.PublicKey, []byte(parsed.parts.ProtectedSeg+"."+parsed.parts.PayloadSeg), parsed.parts.Signature) == nil)
	return EnforcementAcknowledgmentFacts{Version: 1, HostKeyID: f.HostKeyID, HostKeyFingerprint: fingerprint, BoundsDigest: f.BoundsDigest,
		StatementDigest: f.StatementDigest, InvocationID: f.InvocationID, SessionID: f.SessionID, IssuedAt: f.IssuedAt,
		Mechanisms: f.Mechanisms, Verification: SessionBoundsSignatureAndBinding, Trust: TrustNotEvaluated}, nil
}

// SessionProofSigningInput uses the ordinary challenged major-2 holder-proof producer.
func SessionProofSigningInput(value SessionProof, bounds *Bounds) (out SigningInput, err error) {
	defer closedResult(&err)
	b := sessionLimits(bounds)
	sessionRequire(sessionText(value.Nonce, b.NonceBytes, true))
	sessionMust(successor.DecodeGrant(value.GrantCompact, &b))
	args := sessionMust(SessionArguments(value.Intent, &b))
	return successor.ProofSigningInput(Proof{HolderPublicKey: value.HolderPublicKey, GrantCompact: value.GrantCompact, ProofID: value.ProofID,
		InvocationID: value.InvocationID, IssuedAt: value.IssuedAt, HasNonce: true, Nonce: value.Nonce, Method: "POST", TargetURI: value.TargetURI,
		Operation: sessionCreationOperation, CastArguments: args}, &b)
}

// CheckSessionProof reconstructs all required arguments and rechecks the raw statement before the major-2 verifier.
func CheckSessionProof(credentials Credentials, e ExpectedSession) (out EnvelopeFacts, err error) {
	defer closedResult(&err)
	b := sessionLimits(e.StatementContext.Bounds)
	statement := sessionVerifyStatement(e.BoundsStatement, e.StatementContext, b)
	args := sessionMust(SessionArguments(e.Intent, &b))
	sessionRequire(e.Intent.BoundsDigest == statement.BoundsDigest && e.Intent.StatementDigest == statement.StatementDigest)
	ctx := sessionContextValue(e.Intent.WorkingDirectory, e.Intent.Roots, e.Intent.ToolServers, b)
	sessionRequire(sessionContains(canonicalSessionPolicy(statement.SandboxBounds, b), ctx, b))
	return successor.CheckEnvelope(credentials, ExpectedRequest{TrustedIssuer: e.TrustedIssuer, Issuer: e.Issuer, Audience: e.Audience,
		EvaluationTime: e.StatementContext.EvaluationTime, ClockSkew: e.StatementContext.ClockSkew, Method: "POST", TargetURI: e.TargetURI,
		InvocationID: e.InvocationID, Operation: sessionCreationOperation, CastArguments: args, ProofMaxAge: e.ProofMaxAge,
		Nonce: NonceRequired(statement.Nonce), Bounds: &b})
}
