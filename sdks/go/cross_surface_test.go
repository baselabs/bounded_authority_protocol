package verifier

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func TestCrossSurfaceCorpus(t *testing.T) {
	folder := "conformance/priv/conformance/application-profiles/cross-surface/"
	raw, e := os.ReadFile(folder + "index.json")
	if e != nil {
		t.Fatal(e)
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "baa6781e998df339b4cdec5dee302e1719a7d6c5f2560254ccaced3e12783a57" {
		t.Fatal("index pin")
	}
	var index struct {
		Files []struct{ Path, SHA256 string }
	}
	if json.Unmarshal(raw, &index) != nil {
		t.Fatal("index")
	}
	for _, f := range index.Files {
		raw, e := os.ReadFile(folder + f.Path)
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != f.SHA256 {
			t.Fatal("file pin")
		}
	}
	raw, e = os.ReadFile(folder + "cases.json")
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		ID, Operation string
		Digest        string `json:"request_digest"`
		Route         struct {
			Body string `json:"body_json"`
		}
		Tool       struct{ Raw string } `json:"tool_call"`
		Registered struct {
			Identity, Argument string
			Query              struct {
				Resource, Field string
				Arguments       [][]json.RawMessage
				Filter          json.RawMessage
				Selections      [][]string
			}
		} `json:"registered_document"`
	}
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("cases")
	}
	for _, c := range cases {
		body, e := JsonDecode([]byte(c.Route.Body), nil)
		if e != nil {
			t.Fatal(e)
		}
		o := body.(Obj)
		route := append(Obj{}, delegationField(o, "input").(Obj)...)
		route = append(route, Member{"document", delegationField(o, "document")}, Member{"selections", delegationField(o, "fields")})
		prepared, e := PrepareToolCall([]byte(c.Tool.Raw), ToolCallContext{ArtifactFormat: toolCallArtifactFormat, Operation: c.Operation}, nil)
		if e != nil {
			t.Fatal(c.ID, e)
		}
		args := Obj{}
		for _, pair := range c.Registered.Query.Arguments {
			var name string
			var descriptor struct {
				Kind  string
				Value json.RawMessage
			}
			if json.Unmarshal(pair[0], &name) != nil || json.Unmarshal(pair[1], &descriptor) != nil {
				t.Fatal("descriptor")
			}
			var value Value
			switch descriptor.Kind {
			case "integer":
				var n int64
				json.Unmarshal(descriptor.Value, &n)
				value = Int(n)
			case "float":
				var n float64
				json.Unmarshal(descriptor.Value, &n)
				value = Float(n)
			case "string", "enumeration":
				var s string
				json.Unmarshal(descriptor.Value, &s)
				value = Str(s)
			default:
				t.Fatal("kind")
			}
			args = append(args, Member{name, Arr{Str(descriptor.Kind), value}})
		}
		selections := Arr{}
		for _, path := range c.Registered.Query.Selections {
			a := Arr{}
			for _, s := range path {
				a = append(a, Str(s))
			}
			selections = append(selections, a)
		}
		projected, e := ProjectQuery(Obj{{"resource", Str(c.Registered.Query.Resource)}, {"field", Str(c.Registered.Query.Field)}, {"arguments", args}, {"filter", crossFilter(t, c.Registered.Query.Filter)}, {"selections", selections}, {"sort", Arr{}}, {"page", Obj{}}}, nil)
		if e != nil {
			t.Fatal(c.ID, e)
		}
		p := projected.(Obj)
		arguments := delegationField(p, "arguments").(Obj)
		registered := Obj{{c.Registered.Argument, delegationField(arguments, c.Registered.Argument)}, {"document", Str(c.Registered.Identity)}, {"selections", delegationField(p, "selections")}}
		for _, value := range []Value{route, prepared.CastArguments, registered} {
			digest, e := successor.RequestDigest(c.Operation, value, nil)
			if e != nil || digest != c.Digest {
				t.Fatal(c.ID, e)
			}
		}
	}
	if cases[1].Registered.Identity != cases[len(cases)-1].Registered.Identity || cases[1].Digest == cases[len(cases)-1].Digest {
		t.Fatal("unequal variable relation")
	}
}

func crossFilter(t *testing.T, raw json.RawMessage) Value {
	var node []json.RawMessage
	if json.Unmarshal(raw, &node) != nil {
		t.Fatal("filter")
	}
	var op string
	json.Unmarshal(node[0], &op)
	if len(node) == 1 {
		return Arr{Str(op)}
	}
	if op == "and" || op == "or" {
		var nodes []json.RawMessage
		json.Unmarshal(node[1], &nodes)
		children := Arr{}
		for _, n := range nodes {
			children = append(children, crossFilter(t, n))
		}
		return Arr{Str(op), children}
	}
	var path []string
	json.Unmarshal(node[1], &path)
	p := Arr{}
	for _, s := range path {
		p = append(p, Str(s))
	}
	var descriptor struct {
		Kind  string
		Value json.RawMessage
	}
	json.Unmarshal(node[2], &descriptor)
	var value Value
	switch descriptor.Kind {
	case "integer":
		var n int64
		json.Unmarshal(descriptor.Value, &n)
		value = Int(n)
	case "float":
		var n float64
		json.Unmarshal(descriptor.Value, &n)
		value = Float(n)
	case "enumeration", "string":
		var s string
		json.Unmarshal(descriptor.Value, &s)
		value = Str(s)
	default:
		t.Fatal("kind")
	}
	return Arr{Str(op), p, Arr{Str(descriptor.Kind), value}}
}
