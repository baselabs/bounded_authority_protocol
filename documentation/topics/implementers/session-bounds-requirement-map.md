# Session-bounds requirement map

This map connects each requirement in [the specification](../../../spec/bap-session-bounds.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Executable checks |
|---|---|
| `REQ-SB-IDENTITY`, `REQ-SB-API` | Closed records and exports; mutual type refusal; inactive ES256 controls; real producer/assembly/decode/verify paths |
| `REQ-SB-PATHS`, `REQ-SB-COMMANDS` | POSIX lexical edges, root mode and segment boundaries, exact argv and terminal-rest controls |
| `REQ-SB-DESTINATIONS`, `REQ-SB-PUBLICATION`, `REQ-SB-TOOLS` | Inherited HTTPS fixed points and three additional refusals; complete remote/local configuration; absent publication |
| `REQ-SB-CANONICAL`, `REQ-SB-LIMITS` | Independent exact bytes, native order permutation, framed hash, tightened JSON/tree/segment/aggregate coverage ceilings |
| `REQ-SB-STATEMENT` | Signed closed claims, pinned key/issuer/audience/build/nonce/decision, historical key windows, exact time edges, seen-set positive and negative controls |
| `REQ-SB-CONTAINMENT` | Working-directory coverage in both root sets, root union and mode inclusion, remote endpoint equality, readable executable and command match |
| `REQ-SB-SESSION` | Real major-2 grant and holder signatures, raw statement re-verification, both digests, required nonce, selectors and generic-verifier positive control |
| `REQ-SB-COVERAGE`, `REQ-SB-ACKNOWLEDGMENT` | Every category and leaf, bytewise indices beyond ten, mechanism applicability, both digests, actual session/invocation, host key window and strict signatures |
| `REQ-SB-FACTS`, `REQ-SB-ERRORS` | Full decoder/facts field sets, fixed redacted rendering, non-authorizing markers and value-free refusals |
| `REQ-SB-CARRIAGE` | Documented host sequencing and raw-credential boundary; adopting hosts own transport, projection, installation and atomic reservation tests |
| `REQ-SB-CONFORMANCE` | Exact indexed inventory, file hashes, case/family/key census, complete execution and exact producer bytes in all four SDKs |

Native tests live in `test/bounded_authority_protocol/session_bounds_test.exs`,
`sdks/python/tests/test_session_bounds.py`, `sdks/go/session_bounds_test.go`, and
`sdks/rust/tests/session_bounds.rs`. The Elixir corpus loader is exercised by
`test/conformance/session_bounds_corpus_test.exs`. `mix session_bounds.verify` and
`mix session_bounds.mutations` join `mix quality`; the unpacked consumer executes the
same published corpus through the package's public runner.

The 287-case corpus has index SHA-256
`5edc479f0c7a59d121228857b416409b2aad9a18de9050616250e7e0f8617382`.
The mutation battery removes individual context, digest, coverage, containment and
cryptographic guards while retaining passing controls. No live ACP transport or installed
sandbox interoperability is claimed by these pure-library tests.
