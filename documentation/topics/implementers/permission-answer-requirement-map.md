# Permission-answer requirement map

This map connects each requirement in [the specification](../../../spec/bap-permission-answer.md) to the checks that
cover it. Implementers use it to find the cases for one requirement.

| Requirement | Executable checks |
|---|---|
| `REQ-PA-API` | Native tests for exact fields, malformed values, redacted rendering, producer/assembly/decoder, exact exports and unpacked consumer |
| `REQ-PA-DIGEST` | Independent `digest-cases.json`, typed ordering/numeric-tag/zero properties, domain and framing mutants, native tighten-only limits |
| `REQ-PA-SELECTORS` | Signed operation, argument, session, digest, option and numeric-range selector cases; shared major-2 algebra |
| `REQ-PA-WIRE` | Signed missing/extra/duplicate/canonicality and reserved ES256 cases, kind/type separation, strict Ed25519 controls |
| `REQ-PA-VERIFY` | Holder/grant/request/invocation/option bindings, exact time edges and nonce modes; one-guard mutations |
| `REQ-PA-ERRORS`, `REQ-PA-FACTS` | Value-free refusals, full facts/decode field sets and non-authorizing markers |
| `REQ-PA-CARRIAGE` | Documented host correlation, duplicate-member and selected-outcome obligations; pure APIs accept the raw envelope and retained context |
| `REQ-PA-CONFORMANCE` | Indexed independent corpus, file inventory/hash/ID/census refusal tests, Elixir Runner/report/CLI, Python, Go and Rust consumers |

Native tests are `test/bounded_authority_protocol/application_profile/permission_answer_test.exs`,
`sdks/python/tests/test_permission_answer.py`, `sdks/go/permission_answer_test.go`, and
`sdks/rust/tests/permission_answer.rs`.
`test/conformance/permission_answer_corpus_test.exs` covers loader refusal and full execution.
`mix permission_answer.verify` and `mix permission_answer.mutations` join `mix quality`.

Host-owned behavior requires adopting-host tests: frozen complete argument and option
projection, response correlation, transport authentication, trusted-key selection, live
revocation, policy and atomic invocation reservation. Pure verification does not prove any
of these. Live ACP interoperability is not claimed.
