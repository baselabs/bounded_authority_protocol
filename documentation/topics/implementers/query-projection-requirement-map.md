# Query-projection requirements

This map connects each rule in [query re-projection](query-reprojection.md) to the checks that cover
it. Implementers use it to find the cases for one requirement.

| Requirement | Contract | Required evidence |
|---|---|---|
| REQ-QP-CLOSED | Exactly seven query fields and closed descriptors/output grammar | Unknown/missing/extra/duplicate input refusals; restored control |
| REQ-QP-SCALARS | Integer/Float identity, exact enum name, omission/null/default distinction | Actual Absinthe coercion/default/enum receipt plus independent typed bytes |
| REQ-QP-ORDER | Typed UTF-8 order for selections/Boolean children/in; distinct collection duplicate policies | Permutation property; U+E000/U+1F600 counterexample; duplicate/grouping controls |
| REQ-QP-SORT | Sort precedence retained; repeated paths refused | Pair-swap inequality and repeated-path denial |
| REQ-QP-FILTER | Exact operators/arities; no eq/ne null; no algebraic rewrites | Each operator/path/literal change affects bytes; malformed-tree refusals |
| REQ-QP-NAMES | Resource and field names are nonempty exact strings | Empty-resource and empty-field native and inverse refusals with valid controls |
| REQ-QP-IN-NULL | Every in-list member is non-null | Singleton-null and mixed-value/null lists refused by projection, encoding, and decoding |
| REQ-QP-PAGE | Optional limit/offset are nonnegative integers, including zero | Each page member changes bytes/digest; Float/Boolean/negative/unknown refusals |
| REQ-QP-BOUNDS | Source/output/transformed/JCS/readback bounds; symmetric magnitudes | Exact/+1 cases, both signs; measured maximum nesting; mutation-red controls |
| REQ-QP-INVERSE | Exact canonical artifact bytes and closed inverse typed tags/output | Every valid vector; float-tag integer payload allowed, integer-tag Float payload refused; noncanonical and malformed refusals |
| REQ-QP-REQUEST | Existing major-2 P/typed owner; necessary one-byte preflight only | Owner byte identity; real configured operation success/refusal; no alternative hash |
| REQ-QP-ENGINE | Coerced/defaulted client projection precedes server policy | Pinned real engine execution, independent expected bytes, alias/fragment/directive and missing/null/default controls |
| REQ-QP-POLICY | Server restrictions only narrow after equality; widening requires new verification | Actual narrowed execution with unchanged projection; widened execution refused |
| REQ-QP-SELECTORS | Object-only reachable paths; arrays constrained as complete values | Resource/field/root-argument/nested-object/page selector vectors |
| REQ-QP-PARITY | All four implementations match exact independent corpus | Index pins, actual API/compiler/constructor partitions, mutation-red/restored receipts |
| REQ-QP-PURE | No framework, transport, state, keys, hashing replacement, or authority in projection runtime | Strict compiler/type/purity gates and actual full package gate |
