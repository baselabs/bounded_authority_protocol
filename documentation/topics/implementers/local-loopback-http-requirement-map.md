# Local-loopback HTTP profile requirement map

This map traces every normative `REQ-LLH1-*` requirement in
[`spec/bap-local-loopback-http-v1.md`](../../../spec/bap-local-loopback-http-v1.md) to executable
evidence or an explicit adoption or release obligation. The certified profile corpus is revision 1 at
`priv/conformance/application-profiles/local-loopback-http/v1`.

Current releases follow the package 1.x policy in [API stability](../reference/api-stability.md)
and the [release-candidate contract](https://github.com/baselabs/bounded_authority_protocol/blob/main/documentation/how-to/release-candidate-contract.md). A new sibling profile
requires a minor release; this released profile keeps its bytes and verdicts except for a
soundness repair meeting the published governance conditions. Adoption obligations apply to
every authority host, independently of any private work tracking.

Strict Ed25519 verification ([erratum 2](../project/errata.md)): the profile's signature and key checks follow the strict rule of
[`spec/bap-v1.md` § 14.1](../../../spec/bap-v1.md#strict-ed25519). Its requirements keep their contract-major ids
(`REQ1-SIGNING-ed25519-canonical-point`, `REQ1-SIGNING-ed25519-small-order-reject`, `REQ1-SIGNING-ed25519-scalar-range`,
`REQ1-SIGNING-ed25519-cofactorless`, `REQ1-KEY-ed25519-acceptable`) and are traced in the [requirement map](requirement-map.md). Their cases
for this profile are the 31 cases of the `loopback` family in the additive strict-Ed25519 corpus (`priv/conformance/strict-ed25519`, index
SHA-256 `732117dfe1881b553998126a9524a95bfb1171257e388d5430a0a099f2287cb9` ). This profile's own corpus, index, and verdicts are unchanged.

Producer canonicality (erratum 3): this profile's assembler refuses a signature that fails the
keyless part of rule S1 (`R` canonical and not of small order, `S < L`) and emits accepted bytes
unchanged, through the one Ed25519 assembly call site every assembler shares. Its cases are the
4 `assemble-loopback-*` cases of the `ed25519-assemble` family in the additive
producer-canonicality corpus (`priv/conformance/producer-canonicality`, index SHA-256
`99ee6fbbf32758b03d4630647f721d8d4e349f0628d860493d667fe6e762c601`): `S = L`, identity `R`, and `R` with `y = p` refused, `S = L - 1` emitted byte for byte.

RED PROOF: mutation `ed25519-assembly-gate-removed` reddens the family test. This profile's own
corpus, index, and verdicts are unchanged.

| Requirements | Evidence | Status |
|---|---|---|
| `CORE-compose-v1`, `CORE-profile-identity`, `HEADER-closed-set`, `HEADER-signed-identity` | `proof-cases.json`; five SDK corpus consumers; exact producer/assembly bytes | populated |
| `CORE-cross-profile-reject`, `CORE-no-inference-fallback` | local, standard, and unknown `typ` cases; separate public namespaces; architecture export/import locks | populated |
| `CLAIM-closed-required`, `CLAIM-grant-major`, `CLAIM-nonce-required`, `CLAIM-v1-bindings` | missing/wrong nonce, valid signed envelope, and complete legacy BAP1 corpus | populated |
| `URI-canonical`, `URI-http`, `URI-exact-hosts`, `URI-host-reject-list`, `URI-port`, `URI-path`, `URI-reject-list`, `URI-pre-normalized` | 36 language-neutral URI cases run by all five implementations | populated |
| `URI-no-network-proxy` | pure-library architecture gate plus URI implementations with no I/O imports | populated |
| `API-complete`, `API-return-shape`, `API-no-signer`, `API-assembly-revalidate`, `API-symmetry`, `API-facts` | five separately named public surfaces per implementation; corpus producer/assembly/decode/envelope checks; existing redacted fact-shape gates | populated |
| `CONFORMANCE-complete`, `CONFORMANCE-sdks`, `CONFORMANCE-no-drift` | certified profile index plus Elixir/TypeScript/Python/Rust/Go consumers; unchanged complete 283-case BAP1 suite is a release blocker | populated |
| `CONFORMANCE-real-network`, `HOST-direct-target`, `HOST-one-profile` | `mix local_loopback_http.verify`: real `127.0.0.1` and `::1` HTTP listeners, fresh in-memory keys, direct listener/request target derivation, secret-free receipt | populated |
| `SECURITY-honest-scope` | normative security section, README, and threat model state that loopback HTTP is neither TLS nor process isolation | populated |
| `IANA-template` | exact active registry entry plus machine-readable and rendered RFC 6838 templates; submission to IANA for registration remains externally gated | populated |
| `HOST-replay-trust` | The public verifier checks the required nonce but owns no state. Every adopting authority runtime must select trusted keys and reserve the nonce and invocation before any effect, and enforce its own revocation and authorization policy. | adopting host obligation |
| `RELEASE-immutable` | The release-candidate contract requires qualification of the exact source commit, package checksum, corpus, and provenance. Adopters consume the published package identity. Only the maintainers' release operator publishes from `main`; design approval does not authorize publication. | package 1.x release qualification |

“Populated” means the repository contains executable evidence for the public-library obligation. It
does not claim live replay reservation, revocation, trust selection, or a business effect; those
remain downstream authority-host responsibilities.
