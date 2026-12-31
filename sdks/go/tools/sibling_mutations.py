#!/usr/bin/env python3
"""Red-capable mutation gate for the Go signed-response and budget-window surfaces.

Each mutation is applied to a copy of the module in a temporary directory (the working tree is
never modified); the copy carries its SDK-local corpora. A mutation
counts as killed only when the profile tests fail on the copy; the unmodified copy must pass.
Run from sdks/go: python3 tools/sibling_mutations.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1]
RUN = "SignedResponse|BudgetWindow"

MUTATIONS = [
    ("sr-signature", "signed_response.go", "if verifyEd25519(expected.Responder.PublicKey, signingInputMessage(si), parts.Compact.Signature) != nil {", "if false {"),
    ("sr-identities", "signed_response.go", "if c.Iss != expected.Issuer || c.Aud != expected.Audience || c.Status != expected.Status ||", "if false ||"),
    ("sr-request", "signed_response.go", "subtle.ConstantTimeCompare(c.RequestDigest[:], expected.RequestDigest[:]) != 1 ||", "false ||"),
    ("sr-context", "signed_response.go", "subtle.ConstantTimeCompare(c.ContextDigest[:], expected.ContextDigest[:]) != 1 {", "false {"),
    ("sr-body", "signed_response.go", "if subtle.ConstantTimeCompare(c.BodyDigest[:], received[:]) != 1 {", "if false {"),
    ("sr-body-domain", "signed_response.go", 'var signedResponseBodyPrefix = []byte("BAP1-RESPONSE-BODY\\x00")', 'var signedResponseBodyPrefix = []byte("BAP1-RESPONSE-BODY")'),
    ("sr-zero-digests", "signed_response.go", "c.RequestDigest != [32]byte{} && c.ContextDigest != [32]byte{} &&", "true &&"),
    ("sr-containment", "signed_response.go", "if c.Iat < expected.Responder.ValidFrom || (!expected.Responder.ValidBeforeUnbounded && c.Iat >= expected.Responder.ValidBefore) {", "if false {"),
    ("sr-status-range", "signed_response.go", "func validSignedResponseStatus(status int64) bool { return status >= 200 && status <= 599 }", "func validSignedResponseStatus(status int64) bool { return true }"),
    ("sr-provenance-unique", "signed_response.go", "		if _, dup := seen[token]; dup {\n			return false\n		}", "		_ = seen"),
    ("sr-canonical", "signed_response.go", "	if err != nil || string(canonical) != string(p.Payload) {\n		return out, ErrInvalid\n	}\n	return out, nil\n}\n\nfunc validateProducedSignedResponse", "	_ = canonical\n	return out, err\n}\n\nfunc validateProducedSignedResponse"),
    ("sr-content-bound", "signed_response.go", "	if err != nil || len(content) > b.ResponseBodyBytes {\n		return [32]byte{}, ErrInvalid", "	if err != nil {\n		return [32]byte{}, ErrInvalid"),
    ("sr-body-before-checks", "signed_response.go", "	c := parts.Claims\n	if c.Iss != expected.Issuer", "	c := parts.Claims\n	_ = bodyHash(expected.Content)\n	if c.Iss != expected.Issuer"),
    ("bw-signature", "budget_window.go", "if verifyEd25519(key.PublicKey, signingInputMessage(si), parts.Compact.Signature) != nil {", "if false {"),
    ("bw-identities", "budget_window.go", "if c.Iss != expected.Issuer || c.Aud != expected.Audience || c.Budget != expected.Budget || c.Unit != expected.Unit ||", "if false ||"),
    ("bw-grant", "budget_window.go", "subtle.ConstantTimeCompare(c.GrantDigest[:], expected.GrantDigest[:]) != 1 {", "false {"),
    ("bw-key-window", "budget_window.go", "if c.Iat < key.ValidFrom || c.Nbf < key.ValidFrom || (!key.ValidBeforeUnbounded && c.Exp > key.ValidBefore) {", "if false {"),
    ("bw-now", "budget_window.go", "if expected.Now < c.Nbf || expected.Now >= c.Exp || expected.Now-c.Iat > expected.MaxAge || c.Seq < expected.MinSeq {", "if expected.Now-c.Iat > expected.MaxAge || c.Seq < expected.MinSeq {"),
    ("bw-max-age", "budget_window.go", "|| expected.Now-c.Iat > expected.MaxAge ||", "||"),
    ("bw-floor", "budget_window.go", "|| c.Seq < expected.MinSeq {", "{"),
    ("bw-non-negative", "budget_window.go", "func budgetMagnitude(v, magnitude int64) bool { return v >= 0 && v <= magnitude }", "func budgetMagnitude(v, magnitude int64) bool { return v <= magnitude }"),
    ("bw-structure", "budget_window.go", "c.Seq >= 1 && c.WindowStart <= c.Nbf && c.Nbf < c.Exp && c.Exp <= c.WindowEnd && c.Iat <= c.Nbf", "c.Nbf < c.Exp"),
    ("bw-headroom", "budget_window.go", "draw < 0 || draw > facts.Allot {", "draw < 0 || draw > facts.Allot+1 {"),
    ("bw-negative-draw", "budget_window.go", "draw < 0 || draw > facts.Allot {", "draw > facts.Allot {"),
    ("bw-facts-shape", "budget_window.go", "if validateBudgetWindowFacts(facts, BoundsMaximum()) != nil || draw < 0", "if draw < 0"),
    ("bw-successor-seq", "budget_window.go", "if next.Seq <= previous.Seq ||", "if next.Seq < previous.Seq ||"),
    ("bw-successor-window", "budget_window.go", "|| (!sameWindow && next.WindowStart < previous.WindowEnd) {", "{"),
    ("bw-successor-lineage", "budget_window.go", "if previous.Iss != next.Iss || previous.Budget != next.Budget || previous.Unit != next.Unit {", "if false {"),
    ("bw-equivocation-seq", "budget_window.go", "a.Budget == b.Budget && a.Seq == b.Seq && a.Digest != b.Digest", "a.Budget == b.Budget && a.Digest != b.Digest"),
    ("bw-grant-digest-domain", "budget_window.go", "	if err != nil || scanCompact(compact, b) != nil {\n		return [32]byte{}, ErrInvalid\n	}\n	return sha256.Sum256([]byte(compact)), nil", "	if err != nil || scanCompact(compact, b) != nil {\n		return [32]byte{}, ErrInvalid\n	}\n	return sha256.Sum256(append([]byte(\"BAP1-GRANT\\x00\"), compact...)), nil"),
]


def run(copy: Path) -> bool:
    result = subprocess.run(["go", "test", "-count=1", "-run", RUN, "."], cwd=copy, capture_output=True, text=True)
    return result.returncode == 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="bap-go-mutations-") as tmp:
        base = Path(tmp)
        copy = base / "sdks" / "go"
        shutil.copytree(MODULE, copy)
        if not run(copy):
            print("control: FAILED (the unmodified copy must pass)")
            return 1
        print("control: passed")
        survivors = []
        for name, file, needle, replacement in MUTATIONS:
            path = copy / file
            original = path.read_text()
            if original.count(needle) != 1:
                print(f"{name}: target does not occur exactly once")
                return 1
            path.write_text(original.replace(needle, replacement, 1))
            killed = not run(copy)
            path.write_text(original)
            print(f"{name}: {'killed' if killed else 'SURVIVED'}")
            if not killed:
                survivors.append(name)
        if survivors:
            print(f"sibling mutation gate: {len(survivors)} survivor(s)")
            return 1
        print(f"sibling mutation gate: {len(MUTATIONS)} mutants killed")
        return 0


if __name__ == "__main__":
    sys.exit(main())
