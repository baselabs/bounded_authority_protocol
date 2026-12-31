<!-- SPDX-License-Identifier: Apache-2.0 -->

# Host action projection

Profile identifier `io.bounded-authority/host-projection`
Declaration revision `1`
Requirement prefix `REQ-HP-`

This profile defines the argument value a host binds to a BAP request for a typed action. The
host owns action resolution and casting. It supplies the same projected arguments to the selected
major's request digest and selector matcher.

## Declaration and context

**REQ-HP-DECLARATION.** A declaration names one `resource_type`, `action`, and host API
`version`. The grant and proof operation is `resource_type.action`. Each identity component
matches `[a-z][a-z0-9_-]*` and the combined operation fits the major's operation bound. The host
selects the version and uses the declaration for that version. A version is a nonempty UTF-8
string and is compared as exact bytes.

The declaration contains exactly those three members and `members`. Its member schema has
exactly six required members. Versioning the host API declaration gives a different
`version` in the projection. Host policy determines the declared members before the request.

| Member | Type | Source |
|---|---|---|
| `environment` | Nonempty string | Host-selected environment |
| `path` | Closed object | Every path identity |
| `relationships` | Closed object | Every relationship identity |
| `attributes` | Closed object | Every effect-bearing attribute |
| `arguments` | Closed object | Every effect-bearing action argument |
| `derived` | Closed object | All named, host-recomputed values that grant policy constrains |

Each object declaration maps member names to descriptors with exactly `type` and `optional`.
The `optional` field is boolean. The `type` field is one of the simple names in the table or a
single-member object. An empty object schema declares no members.

| Type declaration | Meaning |
|---|---|
| `"string"`, `"boolean"`, `"integer"`, `"float"` | Inherited tagged scalar |
| `"decimal"`, `"ciphertext_digest"` | Canonical string encoding defined below |
| `{"timestamp": 3}` | UTC timestamp at the given precision |
| `{"enum": ["draft", "ready"]}` | One exact string from the given list |
| `{"array": "string"}` | Array with one declared element type |
| `{"object": {}}` | Closed object with the given member descriptors |

A required member MUST be present and non-null. Omission and explicit null both produce a
null value for an optional member. A projected action MUST NOT distinguish those inputs or
apply effect-bearing defaults. Extra members, duplicate members and undeclared types MUST
be refused. Array elements are required and non-null.

**REQ-HP-CONTEXT.** Projection emits the complete six-member context and the three declaration
identity members. All identities, effect-bearing members and derived values are bound by the
same request digest. Changing either of two distinct relationship identities, or changing
environment or version, changes the projection. The host MUST derive its own context and MUST
check each derived value against the value on which its policy or effect depends.

## Canonical member encodings

**REQ-HP-VALUES.** String, integer, float, boolean, object and array members use the inherited
tagged value types. A decimal uses a UTF-8 string of ASCII digits with an optional leading minus
and decimal point. The integer part is `0` or starts with a digit from `1` through `9`. A fractional part, when
present, ends in a nonzero digit. Leading plus, exponent notation and negative zero are refused.

A timestamp is a calendar-valid RFC 3339 UTC string in the form `YYYY-MM-DDTHH:MM:SS[.f]Z`.
A declaration fixes precision from 0 through 6 decimal places. At precision 0 the dot is
absent. Other precisions use exactly the declared number of digits. Leap seconds are refused.
An enumeration is the exact string from the declaration's closed set. Enumeration declarations
must be nonempty and unique.

**REQ-HP-CIPHERTEXT.** The host computes this member from the exact nonempty ciphertext bytes
for that field. The digest uses this preimage.

```text
ASCII("BAP-HOST-PROJECTION") || 0x00 || ASCII("CIPHERTEXT") || 0x00 || ciphertext
```

The digest is SHA-256. Its wire member is the canonical unpadded base64url encoding of exactly
32 bytes with at least one nonzero byte. Input beyond `artifact_bytes` MUST be refused before
hashing. The host verifies its own complete projection before any effect and checks the
protected header and authenticated plaintext under the field's own encryption contract.

## Bounds and request binding

**REQ-HP-BOUNDS.** Declaration and value limits inherit the protocol's tightening-only
bounds. Bounds apply to canonical output after the optional null and fixed context members
are materialized.

| Dimension | Inherited bound |
|---|---|
| Operation and individual text | `operation_bytes`, `string_bytes` |
| Member names and members per object | `key_bytes`, `object_members` |
| Array elements and enum literals | `array_items` |
| Declaration and value traversal | `depth`, `total_nodes` |
| Numeric values | `integer_magnitude`, `float_magnitude` |
| Canonical tagged projection | `jcs_bytes` |
| Raw ciphertext per member | `artifact_bytes` |

**REQ-HP-REQUEST.** Feed the tagged projection and the operation into the selected major's
existing request digest. Selectors evaluate the same tagged object. The canonical projection
encoding for conformance uses the existing major-2 typed codec. This profile defines no
additional request commitment or trust decision.
