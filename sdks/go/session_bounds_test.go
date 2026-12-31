package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

func sessionPolicy() SandboxBounds {
	return SandboxBounds{
		FileSystemRoots:     []Value{Obj{{"path", Str("/work")}, {"mode", Str("write")}}, Obj{{"path", Str("/opt")}, {"mode", Str("read")}}},
		CommandPatterns:     []Value{Obj{{"executable", Str("/opt/bin/tool")}, {"arguments", Arr{Str("--serve"), Obj{{"rest", Bool(true)}}}}}},
		NetworkDestinations: []string{"https://api.example.test/mcp", "https://api.example.test/events"},
		Publication:         Obj{{"broker", Str("https://broker.example.test/publish")}},
	}
}

func sessionContext() SessionBoundsContext {
	return SessionBoundsContext{
		WorkingDirectory: "/work/project",
		Roots:            []Value{Obj{{"path", Str("/work/project")}, {"mode", Str("write")}}, Obj{{"path", Str("/opt")}, {"mode", Str("read")}}},
		ToolServers: []Value{
			Obj{{"type", Str("http")}, {"name", Str("api")}, {"url", Str("https://api.example.test/mcp")}, {"headers", Arr{}}},
			Obj{{"name", Str("helper")}, {"command", Str("/opt/bin/tool")}, {"args", Arr{Str("--serve"), Str("extra")}}, {"env", Arr{}}},
		},
	}
}

func TestSessionBoundsIndependentCanonicalBytes(t *testing.T) {
	p := sessionPolicy()
	expected := []byte(`{"command_patterns":[{"arguments":["--serve",{"rest":true}],"executable":"/opt/bin/tool"}],"file_system_roots":[{"mode":"read","path":"/opt"},{"mode":"write","path":"/work"}],"network_destinations":["https://api.example.test/events","https://api.example.test/mcp"],"publication":{"broker":"https://broker.example.test/publish"}}`)
	got, err := CanonicalSessionBounds(p, nil)
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatal("canonical policy differs")
	}
	h := sha256.New()
	h.Write([]byte("BAP-SESSION-BOUNDS\x00BOUNDS\x00"))
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(expected)))
	h.Write(size[:])
	h.Write(expected)
	digest, err := SessionBoundsDigest(p, nil)
	if err != nil || !bytes.Equal(digest[:], h.Sum(nil)) {
		t.Fatal("digest framing differs")
	}
	p.FileSystemRoots[0], p.FileSystemRoots[1] = p.FileSystemRoots[1], p.FileSystemRoots[0]
	p.NetworkDestinations[0], p.NetworkDestinations[1] = p.NetworkDestinations[1], p.NetworkDestinations[0]
	got, err = CanonicalSessionBounds(p, nil)
	if err != nil || !bytes.Equal(got, expected) {
		t.Fatal("producer ordering changed bytes")
	}
	b := BoundsMaximum()
	b.JCSBytes = len(expected)
	if _, err = CanonicalSessionBounds(p, &b); err != nil {
		t.Fatal("exact byte boundary refused")
	}
	b.JCSBytes--
	if _, err = CanonicalSessionBounds(p, &b); err != ErrInvalid {
		t.Fatal("byte boundary exceeded")
	}
	b = BoundsMaximum()
	b.ArrayItems = 5
	if _, err = CanonicalSessionBounds(p, &b); err != ErrInvalid {
		t.Fatal("incomplete coverage limit accepted")
	}
}

func TestSessionBoundsContainmentPositiveControlsAndRefusals(t *testing.T) {
	p, c := sessionPolicy(), sessionContext()
	if !WithinBounds(p, c) {
		t.Fatal("valid session refused")
	}
	for _, path := range []string{"", "relative", "/work/", "/work//x", "/work/.", "/work/../x", "/work\\x", "/work\x00x", "/work\nx", "/work\x7fx", "/workspace", "C:/work"} {
		changed := c
		changed.WorkingDirectory = path
		if WithinBounds(p, changed) {
			t.Fatal("invalid or uncovered path accepted")
		}
	}
	changed := c
	changed.Roots = nil
	if WithinBounds(p, changed) {
		t.Fatal("empty requested roots cover a directory")
	}
	changed = c
	changed.ToolServers = nil
	if !WithinBounds(p, changed) {
		t.Fatal("empty server list refused")
	}
	changed = c
	changed.Roots = []Value{Obj{{"path", Str("/opt")}, {"mode", Str("write")}}}
	if WithinBounds(p, changed) {
		t.Fatal("read root escalated to write")
	}
	for _, args := range []Arr{{Str("--serve")}, {Str("--serve"), Str("")}, {Str("--serve"), Str("one"), Str("two")}} {
		changed = c
		changed.ToolServers = []Value{Obj{{"name", Str("helper")}, {"command", Str("/opt/bin/tool")}, {"args", args}, {"env", Arr{}}}}
		if !WithinBounds(p, changed) {
			t.Fatal("terminal rest control refused")
		}
	}
	changed = c
	changed.ToolServers = []Value{Obj{{"name", Str("helper")}, {"command", Str("/opt/bin/tool")}, {"args", Arr{Str("other")}}, {"env", Arr{}}}}
	if WithinBounds(p, changed) {
		t.Fatal("unmatched command accepted")
	}
}

func TestSessionBoundsDestinationGrammar(t *testing.T) {
	for _, endpoint := range []string{"http://api.example.test/mcp", "https://API.example.test/mcp", "https://api.example.test:443/mcp", "https://api.example.test:0444/mcp", "https://api.example.test/mcp?q=1", "https://api.example.test/mcp#x", "https://u@api.example.test/mcp", "https://*.example.test/mcp", "https://[v1.ab]/mcp", "https://[fe80::1%25eth0]/mcp"} {
		p := sessionPolicy()
		p.NetworkDestinations = []string{endpoint}
		if _, err := CanonicalSessionBounds(p, nil); err != ErrInvalid {
			t.Fatal("invalid endpoint accepted")
		}
		p = sessionPolicy()
		p.Publication = Obj{{"broker", Str(endpoint)}}
		if _, err := CanonicalSessionBounds(p, nil); err != ErrInvalid {
			t.Fatal("invalid broker accepted")
		}
	}
}

func TestSessionBoundsCompleteIndependentCorpus(t *testing.T) {
	runSessionBoundsCorpus(t)
}
