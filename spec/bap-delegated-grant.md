# Delegated grant

A delegated grant lets a holder sign part of its grant over to another holder. This specification
defines the grant's bytes, the chain checks and the withdrawal evidence.

REQ-DELEGATED-GRANT-wire: The exact canonical header is alg EdDSA, jwk (parent holder public OKP), typ ba+cap-delegated. The payload has the nine major-2 grant members, ba_dlg (base64url SHA-256 of the exact parent compact), ba_depth (0..16), and optional ba_offline. Unknown, missing, duplicate, noncanonical, invalid-key and inactive ES256 forms refuse.

REQ-DELEGATED-GRANT-roots: Trust comes only from one of 1..16 explicitly supplied public historical root keys. Root iat lies inside its key window. Root signature, issuer and time verify under ordinary major-2 or offline mechanics. A holder JWK never serves as a root.

REQ-DELEGATED-GRANT-attenuation: A nonempty chain has 1..max_depth links, max_depth 1..16. Each link binds the exact parent digest, uses the parent holder key, verifies its strict signature, and has no new operation, dropped distinct parent selector JCS tuple, wider audience, earlier nbf, later exp or greater remaining depth. First depth is at most max_depth-1; later depth is at most parent depth-1. Reordered or duplicate selectors preserve conjunctions. Optional offline ceilings require parent ceilings and cannot increase cnt, max, win or fresh or change cur. The leaf contains the expected audience and passes ordinary time rules.

REQ-DELEGATED-GRANT-withdrawal: Content format io.bounded-authority/withdrawal-list is raw root digest followed by strictly ascending unique 32-byte withdrawn digests. The total respects content_bytes. A root-signed content assertion binds format, its SHA-256 profile digest, root subject, content digest and exact audience. Its age does not exceed the smallest explicit maximum or freshness in the chain, without skew. No root, middle or leaf digest is withdrawn. Missing evidence refuses.

REQ-DELEGATED-GRANT-envelope: check_envelope verifies the complete chain then a standard DPoP proof over the exact leaf bytes and independent request context. ChainFacts and wrapped EnvelopeFacts leave authorization unevaluated. Hosts own replay, live state and execution.

REQ-DELEGATED-GRANT-budget: verify_link is called after chain verification. Root-signed parent and child assertions each bind their own grant and expected audience, issuer, sequence floor and current window. Child ba_dlg names the parent. The child window is contained, cap does not increase, `child.cap - child.spent <= parent.cap - parent.spent`, cur is equal, and the child floor is at least the parent floor. No accounting assertion changes offline eligibility. This inequality bounds
one link, not the aggregate of siblings: two children can each verify with 40 of
a parent's remaining 40. Hosts reserve budget spent against every ancestor's
`(grant digest, matched audience)` and reject the second spend once it exhausts
the shared parent. A successful link check never allocates budget.

REQ-DELEGATED-GRANT-offline-path: An offline leaf's `ChainFacts.offline_path`
is ordered root first, leaf last. Each entry contains the exact link compact's
SHA-256 `digest`, signed `count` (`cnt`) and signed `value` (`max`). It is nil
for an online-only leaf, including under an offline root. Hosts reserve a
count at every level and refuse if any count is exhausted or the invocation
value exceeds any entry's maximum. A middle or narrowed leaf is not another
allowance beyond its ancestors. Direct offline envelope facts expose the same
one-entry root path, so direct and delegated uses share the root counter.

REQ-DELEGATED-GRANT-root-counting: Count per `(link digest, matched audience)`.
The issuer root's `cnt` bounds its complete delegation tree for that audience;
every sibling and descendant shares its root digest. Endpoints matching the same
audience share that audience's counter. Different audiences have separate counts,
as required by `max * cnt * length(aud)`. Reserve every path entry atomically before
execution. Direct and delegated root use share the same key. Verification never
reserves counts or authorizes effects.

REQ-DELEGATED-GRANT-issuer-control: There is no root opt-out member. The issuer
controls continued delegation acceptance by declining to sign fresh withdrawal
lists. Already signed evidence remains usable only within its bounded
freshness interval; this control does not promise instantaneous withdrawal.
