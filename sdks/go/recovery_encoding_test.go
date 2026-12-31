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

// Source-owner instrumentation counts entries to the real JcsEncode body.
// The production source remains untouched; a two-call calibration is mandatory.
func TestRecoveryCanonicalPEncodedOnce(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	receiptPath := filepath.Join(folder, "encoding-receipt.json")
	if relative, e := filepath.Rel(folder, receiptPath); e != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		t.Fatal("encoding evidence must remain in t.TempDir")
	}
	manifest := struct{ Replace map[string]string }{Replace: map[string]string{}}
	if parent := os.Getenv("BAP_GO_SOURCE_OVERLAY"); parent != "" {
		raw, err := os.ReadFile(parent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
	}
	owner := filepath.Join(cwd, "jcs.go")
	sourcePath := owner
	if override := manifest.Replace[owner]; override != "" {
		sourcePath = override
	}
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	entry := "func JcsEncode(v Value, bounds *Bounds) ([]byte, error) {"
	if strings.Count(string(source), entry) != 1 {
		t.Fatal("JCS entry must match exactly once")
	}
	instrumented := strings.Replace(string(source), entry, entry+"\n recoveryJCSObservationCalls++", 1) + "\nvar recoveryJCSObservationCalls uint64\n"
	instrumentPath := filepath.Join(folder, "jcs.go")
	if err := os.WriteFile(instrumentPath, []byte(instrumented), 0600); err != nil {
		t.Fatal(err)
	}
	manifest.Replace[owner] = instrumentPath
	virtual := filepath.Join(cwd, "recovery_p_observer_test.go")
	if _, err := os.Stat(virtual); !os.IsNotExist(err) {
		t.Fatal("observer virtual source must not replace a real test")
	}
	observerPath := filepath.Join(folder, "observer.go.txt")
	if err := os.WriteFile(observerPath, []byte(recoveryPObserverSource), 0600); err != nil {
		t.Fatal(err)
	}
	manifest.Replace[virtual] = observerPath
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(folder, "overlay.json")
	if err := os.WriteFile(overlay, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"test", "-mod=readonly", "-count=1", "-overlay=" + overlay, "-run", "^TestRecoveryPSourceObserver$", "-v", "."}
	command := exec.Command("go", args...)
	command.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOFLAGS=", "BAP_RECOVERY_P_COUNTS_FILE="+filepath.Join(folder, "counts.json"))
	output, runErr := command.CombinedOutput()
	if err := os.WriteFile(filepath.Join(folder, "output.log"), output, 0600); err != nil {
		t.Fatal(err)
	}
	counts, _ := os.ReadFile(filepath.Join(folder, "counts.json"))
	receipt, _ := json.MarshalIndent(map[string]any{"command": append([]string{"go"}, args...), "source_text": string(source), "instrumented_source_text": instrumented, "observer_source_text": recoveryPObserverSource, "output": string(output), "counts_json": string(counts), "temporary_files": "removed by testing.T.TempDir cleanup", "owner": owner, "original_source": sourcePath, "original_sha256": fmt.Sprintf("%x", sha256.Sum256(source)), "instrumented_source": instrumentPath, "instrumented_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(instrumented))), "parent_source_owner_overlay": os.Getenv("BAP_GO_SOURCE_OVERLAY"), "exit_error": fmt.Sprint(runErr)}, "", "  ")
	if err := os.WriteFile(receiptPath, receipt, 0600); err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		t.Fatalf("real JCS entry observer failed: %v\n%s", runErr, output)
	}
	if !bytes.Contains(output, []byte("RECOVERY_P_OBSERVATION double=2 members=1 facts=1")) {
		t.Fatalf("missing actual counter receipt: %s", output)
	}
	t.Logf("%s original_sha256=%x instrumented_sha256=%x observer_sha256=%x; scoped evidence=%s", output, sha256.Sum256(source), sha256.Sum256([]byte(instrumented)), sha256.Sum256([]byte(recoveryPObserverSource)), receiptPath)
}

const recoveryPObserverSource = `package verifier
import (
 "encoding/json"
 "os"
 "testing"
)
func TestRecoveryPSourceObserver(t *testing.T) {
 arrival:=recoveryArrivalFor(t,Obj{{Key:"amount",Val:Int(3)}})
 context:=recoveryContextFor(arrival)
 baseline,facts:=recoveryBoth(t,arrival,context,nil)
 counts:=map[string]uint64{}
 recoveryJCSObservationCalls=0
 for i:=0;i<2;i++{if _,err:=JcsEncode(arrival.expected.CastArguments,nil);err!=nil{t.Fatal(err)}}
 counts["double"]=recoveryJCSObservationCalls
 recoveryJCSObservationCalls=0
 service,err:=RecoveryFingerprint(arrival.members(context),nil)
 if err!=nil||service!=baseline{t.Fatal("real members positive control",err)}
 counts["members"]=recoveryJCSObservationCalls
 recoveryJCSObservationCalls=0
 host,err:=RecoveryFingerprintForFacts(facts,context,nil)
 if err!=nil||host!=baseline{t.Fatal("real facts positive control",err)}
 counts["facts"]=recoveryJCSObservationCalls
 encoded,_:=json.Marshal(counts);if err:=os.WriteFile(os.Getenv("BAP_RECOVERY_P_COUNTS_FILE"),encoded,0600);err!=nil{t.Fatal(err)}
 if counts["double"]!=2{t.Fatalf("double-call calibration: %v",counts)}
 if counts["members"]!=1{t.Fatalf("members canonical P encodings=%d, want1; %v",counts["members"],counts)}
 if counts["facts"]!=1{t.Fatalf("facts canonical P encodings=%d, want1; %v",counts["facts"],counts)}
 t.Logf("RECOVERY_P_OBSERVATION double=2 members=1 facts=1 counts=%v",counts)
}
`
