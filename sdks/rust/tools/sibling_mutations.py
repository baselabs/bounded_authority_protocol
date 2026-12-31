#!/usr/bin/env python3
"""Red-capable mutation gate for the Rust signed-response and budget-window surfaces.

Each mutation is applied to a copy of the crate in a temporary directory (the working tree is
never modified); the copy carries its SDK-local corpora and shares
one target directory so dependencies build once. A mutation counts as killed only when the
profile tests fail on the copy; the unmodified copy must pass.
Run from sdks/rust: python3 tools/sibling_mutations.py
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE = Path(__file__).resolve().parents[1]
# No test-name filter: a trailing name would filter every target, not only the library.
TARGETS = ["--test", "signed_response", "--test", "budget_window", "--lib"]

MUTATIONS = [
    ("sr-signature", "src/signed_response.rs", "    ed25519::verify(&expected.responder.public_key, &message, &decoded.signature)?;\n", "    let _ = &message;\n"),
    ("sr-identities", "src/signed_response.rs", "        || c.iss != expected.issuer\n        || c.aud != expected.audience\n", ""),
    ("sr-status", "src/signed_response.rs", "        || c.status != expected.status\n", ""),
    ("sr-request", "src/signed_response.rs", "        || !digest_eq(&c.request_digest, &expected.request_digest)\n", ""),
    ("sr-context", "src/signed_response.rs", "        || !digest_eq(&c.context_digest, &expected.context_digest)\n", ""),
    ("sr-body", "src/signed_response.rs", "    if !digest_eq(&c.body_digest, &received) {", "    if false && !digest_eq(&c.body_digest, &received) {"),
    ("sr-body-domain", "src/signed_response.rs", 'const BODY_PREFIX: &[u8] = b"BAP1-RESPONSE-BODY\\0";', 'const BODY_PREFIX: &[u8] = b"BAP1-RESPONSE-BODY";'),
    ("sr-zero-digest", "src/signed_response.rs", "    if *digest == [0u8; 32] {\n        Err(Invalid)", "    if false {\n        Err(Invalid)"),
    ("sr-containment-lower", "src/signed_response.rs", "    if c.issued_at < expected.responder.valid_from {", "    if false {"),
    ("sr-containment-upper", "src/signed_response.rs", "        if c.issued_at >= valid_before {", "        if c.issued_at > valid_before {"),
    ("sr-status-range", "src/signed_response.rs", "    if (200..=599).contains(&status) {", "    if status > 0 {"),
    ("sr-provenance-unique", "src/signed_response.rs", "            || tokens[..index].contains(token)\n", ""),
    ("sr-provenance-count", "src/signed_response.rs", "    if tokens.len() > PROVENANCE_TOKENS {", "    if tokens.len() > PROVENANCE_TOKENS + 1 {"),
    ("sr-content-bound", "src/signed_response.rs", "pub fn body_digest(content: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {\n    if content.len() as u64 > bounds.response_body_bytes() {", "pub fn body_digest(content: &[u8], bounds: &Bounds) -> Result<[u8; 32]> {\n    if content.len() as u64 > bounds.response_body_bytes() + 1 {"),
    ("sr-body-before-checks", "src/signed_response.rs", "    let c = decoded.claims;\n    if decoded.key_id != expected.responder.key_id", "    let c = decoded.claims;\n    let _ = body_hash(&expected.content);\n    if decoded.key_id != expected.responder.key_id"),
    ("bw-signature", "src/budget_window.rs", "    ed25519::verify(&key.public_key, &message, &decoded.signature)?;\n", "    let _ = &message;\n"),
    ("bw-identities", "src/budget_window.rs", "        || c.budget != expected.budget\n        || c.unit != expected.unit\n", ""),
    ("bw-grant", "src/budget_window.rs", "        || !digest_eq(&c.grant_digest, &expected.grant_digest)\n", ""),
    ("bw-key-window", "src/budget_window.rs", "    if issued < key.valid_from || not_before < key.valid_from {", "    if false {"),
    ("bw-now", "src/budget_window.rs", "    if expected.now < c.not_before || expected.now >= c.expires_at {", "    if false {"),
    ("bw-max-age", "src/budget_window.rs", "    if age > expected.max_age || c.seq < expected.min_seq {", "    if c.seq < expected.min_seq {"),
    ("bw-floor", "src/budget_window.rs", "    if age > expected.max_age || c.seq < expected.min_seq {", "    if age > expected.max_age {"),
    ("bw-structure", "src/budget_window.rs", "        || c.expires_at > c.window_end\n", ""),
    ("bw-iat", "src/budget_window.rs", "        || c.issued_at > c.not_before\n", ""),
    ("bw-seq-one", "src/budget_window.rs", "        || c.seq < 1\n", ""),
    ("bw-headroom", "src/budget_window.rs", "    facts.claims.allot.checked_sub(draw).ok_or(Exceeded)", "    facts.claims.allot.saturating_add(1).checked_sub(draw).ok_or(Exceeded)"),
    ("bw-facts-shape", "src/budget_window.rs", "    if !valid_facts(facts, &Bounds::maximum()) {\n        return Err(Exceeded);", "    if false {\n        return Err(Exceeded);"),
    ("bw-successor-seq", "src/budget_window.rs", "        || n.seq <= p.seq\n", "        || n.seq < p.seq\n"),
    ("bw-successor-window", "src/budget_window.rs", "        || (!same_window && n.window_start < p.window_end)\n", ""),
    ("bw-successor-lineage", "src/budget_window.rs", "    if p.iss != n.iss\n        || p.budget != n.budget\n        || p.unit != n.unit\n        || n.seq", "    if n.seq"),
    ("bw-equivocation-seq", "src/budget_window.rs", "        && a.claims.seq == b.claims.seq\n", ""),
    ("bw-grant-domain", "src/budget_window.rs", "    scan_compact(compact, bounds)?;\n    Ok(Sha256::digest(compact).into())", "    scan_compact(compact, bounds)?;\n    Ok(Sha256::new().chain_update(b\"BAP1-GRANT\\0\").chain_update(compact).finalize().into())"),
]


def run(copy: Path, target: Path) -> bool:
    env = dict(os.environ, CARGO_TARGET_DIR=str(target))
    result = subprocess.run(["cargo", "test", "--offline", *TARGETS], cwd=copy, env=env, capture_output=True, text=True)
    return result.returncode == 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="bap-rust-mutations-") as tmp:
        base = Path(tmp)
        copy = base / "sdks" / "rust"
        shutil.copytree(CRATE, copy, ignore=shutil.ignore_patterns("target"))
        target = base / "target"
        if not run(copy, target):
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
            killed = not run(copy, target)
            path.write_text(original)
            print(f"{name}: {'killed' if killed else 'SURVIVED'}", flush=True)
            if not killed:
                survivors.append(name)
        if survivors:
            print(f"sibling mutation gate: {len(survivors)} survivor(s)")
            return 1
        print(f"sibling mutation gate: {len(MUTATIONS)} mutants killed")
        return 0


if __name__ == "__main__":
    sys.exit(main())
