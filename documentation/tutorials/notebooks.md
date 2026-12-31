# Livebook walkthroughs

Use these notebooks to practice BAP verification in Livebook. Each has a setup cell, one
explained step per code cell, and recorded outputs you can compare with your own run.
Download a notebook, import it into Livebook, and choose **Run all**. Its launch link opens
the corresponding file from the published release.

| Notebook | Focus | Outputs |
|---|---|---|
| [Core envelope verification](notebooks/bap-walkthrough.livemd) | Grant, holder proof, request binding, tampering and freshness | 10 |
| [Contract-major 2 ranges](notebooks/range-selectors.livemd) | Term conversion, inclusive endpoints, integer/float tags and invalid selectors | 8 |
| [Contract-major 3 ES256](notebooks/es256-signing.livemd) | P-256 signing, DER conversion, low S and cross-profile refusals | 9 |
| [Service integration](notebooks/service-integration.livemd) | Trusted-key rotation and grant-lifetime execution replay retention | 16 |
| [Local loopback](notebooks/local-loopback.livemd) | Explicit HTTP profile, literal addresses and exact server nonce | 7 |
| [Role attestations](notebooks/role-attestations.livemd) | Subject binding, self-attestation refusal and attestor windows | 8 |
| [Content lineage](notebooks/content-lineage.livemd) | Exact content digests, verified generations and successor consistency | 10 |
| [Chains and archives](notebooks/chains-and-archives.livemd) | Expected boundaries, historical-key transitions and immutable object identity | 16 |
| [Ranges and artifact workflows](notebooks/artifact-workflows.livemd) | Exact files, tool calls, queries and recovery fingerprints | 6 |
| [Offline grants, delegation and budgets](notebooks/delegation-and-budgets.livemd) | Offline limits, a narrower grant for another device, counted uses and a signed budget | 6 |
| [Evidence archives](notebooks/evidence-archives.livemd) | Signed inventories, successor generations and completeness | 10 |
| [Advanced strict crypto](notebooks/strict-crypto.livemd) | Certified Ed25519 forgery controls and enrollment subgroup checks | 10 |

Extend the content lineage tutorial with the
[ES256 content assertion recipe](../how-to/recipes.md#verify-an-es256-content-assertion).
Extend the role-attestation tutorial with the
[holder custody recipe](../how-to/recipes.md#verify-a-holder-custody-attestation). The
[offline SQLite approval example](../how-to/verify-action-approval.md) exercises
claims and restart recovery using the same released verifier.
