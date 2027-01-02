# Upgrading

Use this guide to update an application that already uses the Elixir verifier. Find the version you
have now, apply the changes from there to the top, and then run the checks at the end. See [Compatibility](../topics/reference/compatibility.md) for the
supported release line and the [changelog](../../CHANGELOG.md) for release history.

## Move the requirement

```elixir
defp deps do
  [{:bounded_authority_protocol, "~> 2.3"}]
end
```

`~> 2.3` admits every later 2.x release. Then run `mix deps.update bounded_authority_protocol` and
the packaged corpora ([Recipes](recipes.md#run-every-packaged-corpus)).

## From 2.2 to 2.3

Your code needs no change. Existing profiles keep their bytes, functions and verdicts.

To attest P-256 keys with a P-256 attestor, call
`BoundedAuthorityProtocol.RoleAttestation.ES256.V1`. Update every verifier of these attestations
before you issue the first one. An earlier release refuses them, and
`BoundedAuthorityProtocol.RoleAttestation.V1` accepts only Ed25519 attestations.

If you keep your own list of packaged corpora, add `selector-nesting` and
`attestation-profiles/role-attestation-es256/v1`.

## From 2.1 to 2.2

Your code needs no change. Approval document revision 1 keeps its bytes, functions and verdicts.

Revision 2 adds the digest of terms that your service enforces outside the grant. To use it:

1. Call the functions in `BoundedAuthorityProtocol.ApprovalDocument.V2` for new cases, and record the
   revision in each case. See
   [Approve a grant with host terms](approve-a-grant-with-host-terms.md).
2. Keep calling `BoundedAuthorityProtocol.ApprovalDocument` for cases that hold revision 1 documents.
   Each revision's functions refuse the other's documents.
3. Update every verifier of these documents before you issue the first one. An earlier release
   refuses revision 2.

## From 2.0 to 2.1

Your code needs no change. Contract-majors 1, 2 and 3 and the existing profiles keep their bytes,
functions and verdicts. The new profiles have their own modules, and nothing accepts them until your
code calls those modules. [Choosing a profile](../topics/profiles/choosing-a-profile.md) lists them.

The package now has seventeen corpora that the conformance command can run. Add these three to your
own list: `application-profiles/detached-artifact`, `application-profiles/permission-answer` and
`attestation-profiles/session-bounds`.

## From 1.x to 2.0

Replace each facts-taking content-assertion succession call with the two compact assertions and
their independent expected contexts. Use the predecessor's historical acceptance time and key.
On success, read the verified facts from `Succession.predecessor` and `Succession.successor`.
See the [migration table](../../CHANGELOG.md#migrate-from-facts-taking-operations).

Add the `authenticated-operations` corpus to the list that you run.

## From 1.0 or 1.1 to 1.5

Existing contract-major selection and pinned corpus index hashes carry forward. If your fixtures
use a bracketed host in a StringOrURI, use a valid IPv6 literal. The `string-or-uri` corpus covers
this rule ([erratum 7](../topics/project/errata.md)).

Select the new profiles explicitly where needed. Use the
[profile guide](../topics/profiles/choosing-a-profile.md) to choose an ES256 content assertion, holder custody
attestation, or action approval. Keep host policy and live state at the same verification
boundary described in [Facts and authorization](../topics/concepts/facts-and-authorization.md).

## What changes in 1.0

No wire byte changes, and every certified corpus keeps its cases and verdicts. These changes
can affect your code:

1. **Float zero in selectors (erratum 6).** On every contract-major, grant decode and
   verification reject a grant whose `equals` value or `one_of` member holds a float-tagged
   zero (`0.0`, `-0.0`, or an underflowing literal), and the grant producers refuse a
   float-tagged whole-number selector value such as `{:float, 2.0}`. Conforming verifiers
   disagreed about these values, and no conforming producer emits them.

   **Action:** tag whole numbers `{:integer, n}` in selectors. If you stored grants you did not
   produce with this package, decode them once; one that no longer decodes held such a value and
   must be re-issued. See the [errata registry](../topics/project/errata.md).
2. **Conformance internals are hidden.** `BoundedAuthorityProtocol.Conformance.Corpus`,
   `Runner`, and `Report` are no longer documented or covered by the stability contract.
   **Action:** call `BoundedAuthorityProtocol.Conformance.Cli.run/1`, which returns the exit
   status (`0`, `1`, or `2`), or run the `bounded_authority_conformance` command. Do not call
   `Conformance.Cli.Main.main/1`; it halts the VM.
3. **The conformance CLI is stricter.** It reads only the files a corpus index names, refuses
   symbolic links and over-size files, checks that it ran every case the certified index lists
   exactly once, verifies the three sibling-profile corpora (local-loopback, role attestation,
   content assertion), exits `0` on `--help`, writes one line to standard error on a failure, and
   ends its report with a newline. Its flags, exit statuses, and report fields are now part of
   the stability contract.
4. **`Bounds` fields default to the maxima.** `%Bounds{}` equals `Bounds.maximum()`, and
   `%Bounds{depth: 8}` is a one-field tightening. Code that built the struct with every field
   still works; `new/1`, `maximum/0`, and `coerce/1` are unchanged.
5. **`inspect/2` redacts credentials.** Inspecting `Credentials`, `ExpectedRequest`, proofs,
   decoded proofs, or a `SigningInput` shows `:redacted` in place of the compact credentials,
   the cast arguments, the nonce, and the signing bytes. If your tests matched on inspected
   output, match on the fields instead. Redaction protects against accidental logging only;
   reading a field still returns its value. The diagnostic rendering contract binds the
   `Inspect` protocol. `inspect(value, structs: false)` bypasses it and prints raw fields;
   never use it to log decoded proofs, facts, or other redacted values.
6. **The thumbprint helpers are documented.** `V1.Jwk.public_key_thumbprint_raw/2`,
   `V1.Jwk.thumbprint_raw/2`, `V3.EcJwk.public_key_thumbprint_raw/2`, and
   `V3.EcJwk.thumbprint_raw/2` are now part of the stable surface. Code that already used them
   needs no change.
7. **The request-digest projection is bounded while it walks.** `request_digest/3`,
   `proof_signing_input/2`, and `check_envelope/2` stop at the depth, node, container, and
   string budgets as they project the arguments, instead of after. The accepted set and every
   digest byte are unchanged; an oversized argument tree is rejected without being walked.

Every public function now has a typespec and every public struct documents its fields, which
helps Dialyzer and your editor but changes no behavior.

## From older releases

Apply every row from your starting release down to 1.0.

| You are on | Also do this |
|---|---|
| 0.8.x | ES256 compact assembly refuses a high-S or out-of-range signature. If you sign through a KMS or an HSM and assemble yourself, convert with `Es256.der_to_raw/1`, then `Es256.normalize_low_s/1`, before `assemble_compact/2` ([Recipes](recipes.md#es256-from-a-kms-or-hsm)). |
| 0.7.x or earlier | Every Ed25519 verification applies the strict rule: canonical encodings, no small-order key or `R`, `S` below the group order. Before upgrading, run `Ed25519.acceptable_public_key?/1` and `Ed25519.torsion_free?/1` over every stored trusted key, enrolled holder key, attestation key, and archived key chain, and treat a failure as a compromise. From then on, call `torsion_free?/1` at enrollment, at trust install, and before revocation comparisons. Producers refuse a placeholder key such as 32 zero bytes. These releases are retired on Hex. |

## Checking that you are unaffected

1. Move the requirement and keep `mix.lock` committed, so the exact release is recorded.
2. Run every packaged corpus from your project
   ([Recipes](recipes.md#run-every-packaged-corpus)). Exit `0` for each means the installed
   release agrees with every certified corpus.
3. If your own tests pin a corpus index digest, it does not change in 1.0.
4. Run your integration tests, including the rejection paths, and fix any test that matched on
   `inspect/2` output.

## After 1.0

Read the changelog's entry for each minor release you adopt. A minor release may add a
contract-major, a sibling profile, functions, optional arguments, defaulted struct fields, or a
soundness repair recorded in the errata registry, and may raise the Elixir or Erlang/OTP floor;
none requires a code change.
