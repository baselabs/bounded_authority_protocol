# Embed the sandboxed verifier

The package ships its verifier as one WebAssembly module. Use it when your host has no native
SDK, or when you want to run verification with fixed memory, a time limit and no access to the
network, files or clock. This guide is for people who write the host side of that module.

The Hex package contains the module at `priv/wasm-verifier/bounded_authority_verifier.wasm`, with
its build record, software bill of materials and license notices. The Rust source and a reference
host built on Wasmtime are in
[`sdks/rust/wasm`](https://github.com/baselabs/bounded_authority_protocol/tree/main/sdks/rust/wasm).

The module checks credentials against inputs that you already trust. Your host still chooses the
route, supplies trusted keys and the expected request, reserves replay, checks live revocation and
applies policy.

## Load the module

1. Get the module's SHA-256 from a package version that you verified, and keep it in your host's
   configuration. A digest that arrives beside the module proves nothing.
2. Hash the module bytes and compare them with that digest before you compile the module.
3. Refuse a module that has any import, a start section, or an export outside the table below.
4. Set a memory limit of at most 64 MiB, a work limit and a deadline.

`Sandbox::from_bytes` in the reference host does these checks.

## Choose a route

Select the route from your host's configuration. Never pick it from the credential, and never try
a second route after a refusal.

| Route | Export | Trusted issuer public key |
|---|---|---|
| Grant, major 1, 2 or 3 | `bap_verify_grant(major, len)` | Major 1 or 2: 32-byte Ed25519. Major 3: 65-byte uncompressed P-256. |
| HTTP request, major 1, 2 or 3 | `bap_check_http_envelope(major, len)` | Same as the grant route. |
| Local loopback request | `bap_check_loopback_envelope(len)` | 32-byte Ed25519. Major 1, and a nonce is required. |
| Detached artifact | `bap_check_artifact_envelope(len)` | 32-byte Ed25519. Major 2. |
| Archive | `bap_verify_offline_anchored_export(archive_len, request_len)` | 32-byte Ed25519 anchor keys, in the request. Major 1. |

Every argument and result is a 32-bit unsigned integer. An unknown major is refused. The other
exports are `memory`, `bap_request_ptr()`, `bap_archive_ptr()`, `bap_response_ptr()` and
`bap_response_len()`.

## Make one call

1. Create a new instance with no imports.
2. Check that the request is between 1 and 262,144 bytes.
3. Read the request and response pointers. Check that both ranges fit in memory and do not
   overlap. The response range is 16,384 bytes. For the archive route, make the same check for the
   archive range of 12,582,912 bytes.
4. Copy the request, and the archive if the route takes one. Then call the route's export.
5. Read the status, as described below, and copy out the response.
6. Dispose of the instance, whatever the result. Raw credentials can remain in its memory.

| Status | Meaning | What to check |
|---|---|---|
| `0` | Verification refused the credentials. | The response length is 0 and the response range is all zeros. |
| `1` | Verification succeeded. | The length is from 1 to 16,384 and the response parses with no bytes left over. |
| Anything else, or a trap | The engine failed. | Return no facts. |

Keep an engine failure separate from a refusal. A timeout, a trap or a malformed response is not a
verdict. Do not reuse an earlier result in its place.

## Encode the request

`L(x)` is the byte length of `x` as a 32-bit big-endian integer, followed by `x`. `i64` and `u32`
are big-endian integers. Send each compact credential unchanged.

| Request | Fields in order |
|---|---|
| Grant | `L(grant)`, `L(key_id)`, `L(public_key)`, `L(issuer)`, `L(audience)`, `i64(time)`, `u32(skew)`, bounds |
| HTTP or loopback | `L(grant)`, `L(proof)`, `L(key_id)`, `L(public_key)`, `L(issuer)`, `L(audience)`, `L(method)`, `L(uri)`, `L(invocation_id)`, `L(operation)`, `L(arguments)`, `i64(time)`, `u32(skew)`, `u32(proof_age)`, nonce, bounds |
| Artifact | The same fields, with `L(artifact_digest)`, `L(artifact_format)` in place of `L(method)`, `L(uri)` |

- **Nonce:** byte `0` when none is expected, or byte `1` followed by `L(nonce)`.
- **Artifact digest:** 32 bytes, not all zero. Compute it in the host from the exact bytes that you
  received. The module never sees the artifact.
- **Bounds:** `u32(count)`, then pairs of `L(name)` and a 64-bit value, sorted by name with no
  duplicates. Send a count of zero to use the maximum limits. You can only tighten a limit, and
  `artifact_bytes` is refused because the module cannot apply it.

The [archive request](#verify-an-archive) has its own fields.

Arguments use one tag byte for each value:

| Tag | Value |
|---|---|
| `0`, `1`, `2` | null, false, true |
| `3` | `i64` integer |
| `4` | 64-bit IEEE 754 float |
| `5` | `L(UTF-8 string)` |
| `6` | `u32(count)`, then the array's values |
| `7` | `u32(count)`, then pairs of `L(name)` and a value |

Keep integers and floats distinct: `3` and `3.0` are different arguments. Duplicate names, invalid
UTF-8, unknown tags, numbers out of range and leftover bytes are all refused.

## Read the response

Every credential response starts with the grant fields: `i64(major)`, `L(issuer)`, `L(grant_id)`, the 32-byte
issuer key fingerprint, the 32-byte holder thumbprint, `L(matched_audience)`, `i64(iat)`,
`i64(nbf)`, `i64(exp)` and a zero byte. The zero byte means that authorization was not evaluated.

| Response | Fields after the grant fields |
|---|---|
| Grant | None |
| HTTP or loopback | `L(proof_id)`, `L(invocation_id)`, `L(operation)`, `L(normalized_uri)`, 32-byte grant hash, 32-byte request hash, `i64(proof_iat)`, a zero byte |
| Artifact | `L(proof_id)`, `L(invocation_id)`, `L(operation)`, 32-byte grant hash, 32-byte request hash, `i64(proof_iat)`, 32-byte artifact digest, `L(artifact_format)` |

The response never contains a credential, key, signature, nonce or argument.

## Verify an archive

This route verifies a major-1 [archive](../topics/concepts/evidence.md) and counts its
[offline rows](offline-chain.md). Copy the exact archive bytes to the archive range, and send your
trusted keys and expected values in the request:

| Part | Fields in order |
|---|---|
| Request | `L(observed_object_version)`, `u32(key_count)`, keys, `L(chain_id)`, `i64(first_sequence)`, `i64(last_sequence)`, `i64(row_count)`, 32-byte previous hash, 32-byte last hash, start anchor, `u32(transition_count)`, transitions, end anchor, 32-byte archive digest, `L(expected_object_version)`, bounds |
| Key | `L(key_id)`, 32-byte public key, `i64(valid_from)`, then byte `0` for no end, or byte `1` and `i64(valid_before)` |
| Anchor | `L(anchor_id)`, `i64(anchored_at)`, 32-byte chain hash, `L(chain_id)`, 32-byte key fingerprint, `L(key_id)`, `i64(sequence)` |
| Transition | `L(transition_id)`, `L(chain_id)`, `i64(effective_at)`, `L(current_key_id)`, 32-byte current key fingerprint, `L(next_key_id)`, 32-byte next key fingerprint |

The response does not have the grant fields. It contains, in order: `L(chain_id)`,
`i64(first_sequence)`, `i64(last_sequence)`, `i64(row_count)`, the 32-byte previous hash, last hash
and archive digest, `L(anchor_id)`, `i64(anchored_at)` and the 32-byte key fingerprint for the start
anchor and then for the end anchor, `u32(transition_count)`, `i64(offline_count)` and a zero byte.
An archive with no offline rows has a count of zero.

An archive needs more work than a credential. In the reference host, set its limit with
`Sandbox::with_archive_budget` and call `Sandbox::verify_offline_anchored_export`.

## Set limits

Use a work limit and deadline that suit your own workload. The build record states the fuel budget
used in the module's tests and the most that any tested request consumed. The reference host's
default deadline is 10 seconds. These are test measurements, not a speed guarantee.

The reference host also allows one instance, one memory and one table for each call, a 1 MiB
WebAssembly stack and no shared memory.

## Browser and .NET hosts

In a browser, run each call in a Worker so that you can end it at the deadline. Browser engines
have no fuel limit. In .NET or another runtime, write the same byte encoding and the same split
between a refusal and an engine failure. Test each host with its real engine: the reference host's
results say nothing about another one.
