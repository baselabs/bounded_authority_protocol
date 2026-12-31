package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Compiler controls exercise the actual external package boundary. Only the
// aggregate is logged; receipt, overlay, and source files belong to the test scope.
func compilerBoundary(t *testing.T, family string) func(string, string, string) {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	virtual := filepath.Join(cwd, family+"_compiler_external_test.go")
	if _, err = os.Stat(virtual); !os.IsNotExist(err) {
		t.Fatal("compiler overlay must not replace a product file")
	}
	goPath, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	environment := []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GOFLAGS=") && !strings.HasPrefix(entry, "GOTOOLCHAIN=") {
			environment = append(environment, entry)
		}
	}
	environment = append(environment, "GOTOOLCHAIN=local", "GOFLAGS=")
	identity := map[string]string{}
	entries, err := os.ReadDir(cwd)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".go") || entry.Name() == "go.mod" {
			data, e := os.ReadFile(filepath.Join(cwd, entry.Name()))
			if e != nil {
				t.Fatal(e)
			}
			identity[entry.Name()] = fmt.Sprintf("%x", sha256.Sum256(data))
		}
	}
	controls := []map[string]any{}
	receiptPath := filepath.Join(folder, "compiler-receipt.json")
	if relative, e := filepath.Rel(folder, receiptPath); e != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		t.Fatal("compiler evidence must remain in t.TempDir")
	}
	t.Cleanup(func() {
		receipt, e := json.MarshalIndent(map[string]any{"family": family, "source_identity": identity, "executable": goPath, "controlled_environment": map[string]string{"GOTOOLCHAIN": "local", "GOFLAGS": ""}, "controls": controls, "temporary_files": "removed by testing.T.TempDir cleanup"}, "", "  ")
		if e != nil {
			t.Error(e)
			return
		}
		if e = os.MkdirAll(filepath.Dir(receiptPath), 0700); e != nil {
			t.Error(e)
			return
		}
		if e = os.WriteFile(receiptPath, append(receipt, '\n'), 0600); e != nil {
			t.Error(e)
			return
		}
		t.Logf("compiler aggregate receipt: %s", receipt)
	})
	return func(label, body, diagnostic string) {
		t.Helper()
		source := "package verifier_test\nimport v \"github.com/baselabs/bounded_authority_protocol_go\"\n" + body + "\n"
		sourcePath := filepath.Join(folder, "client.go.txt")
		overlay := filepath.Join(folder, "overlay.json")
		if e := os.WriteFile(sourcePath, []byte(source), 0600); e != nil {
			t.Fatal(e)
		}
		manifest, e := json.Marshal(map[string]any{"Replace": map[string]string{virtual: sourcePath}})
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(overlay, manifest, 0600); e != nil {
			t.Fatal(e)
		}
		args := []string{"test", "-mod=readonly", "-count=1", "-run", "^$", "-overlay=" + overlay, "."}
		command := exec.Command(goPath, args...)
		command.Env = environment
		output, runErr := command.CombinedOutput()
		exit := 0
		if runErr != nil {
			exit = -1
			if e, ok := runErr.(*exec.ExitError); ok {
				exit = e.ExitCode()
			}
		}
		controls = append(controls, map[string]any{"id": label, "source": source, "source_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(source))), "command": append([]string{goPath}, args...), "virtual_owner": virtual, "expected_diagnostic": diagnostic, "exit": exit, "output": string(output)})
		if diagnostic == "" {
			if runErr != nil {
				t.Fatalf("positive compiler control: %v\n%s", runErr, output)
			}
		} else if exit != 1 || !bytes.Contains(output, []byte(diagnostic)) {
			t.Fatalf("wrong compiler outcome %s expected %q: %v\n%s", label, diagnostic, runErr, output)
		}
	}
}
