#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate evidence archive examples independently of the protocol implementation.

Refresh ephemeral keys with --refresh-signatures. The retained inputs are public keys and
signatures indexed by message digest. A normal build reconstructs every message and verifies
its signature before deriving corpus bytes.
"""

import argparse
import base64
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "scripts/build_evidence_archive_corpus.py"
SIGNATURES = "conformance/generators/evidence-archive-signatures.json"
OUT = ROOT / "priv/conformance/application-profiles/evidence-archive"
PROFILE = "io.bounded-authority/evidence-archive"
START = 1_800_000_000
US = 1_000_000
ZERO = bytes(32)
SUBJECT, SCHEDULE = "subject-1", "schedule-1"
ISSUER, AUDIENCE = "https://issuer.example", "https://recipient.example"


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def unb64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def digest(value):
    return sha256(value).digest()


def canonical(value):
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return b"{" + b",".join(canonical(key) + b":" + canonical(value[key]) for key in keys) + b"}"
    if isinstance(value, list):
        return b"[" + b",".join(map(canonical, value)) + b"]"
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def commitment(label):
    return b64(digest(label.encode()))


class Keys:
    """Replay public signing inputs or refresh them with in-memory fixture keys."""

    def __init__(self, refresh):
        self.refresh, self.private, self.used = refresh, {}, {}
        self.records = {} if refresh else json.loads((ROOT / SIGNATURES).read_bytes())

    def public(self, name):
        if self.refresh and name not in self.records:
            self.private[name] = Ed25519PrivateKey.generate()
            self.records[name] = dict(public=b64(self.private[name].public_key().public_bytes_raw()), signatures={})
        return unb64(self.records[name]["public"])

    def sign(self, name, message):
        public, identity = self.public(name), digest(message).hex()
        signatures = self.records[name]["signatures"]
        if self.refresh:
            signatures[identity] = b64(self.private[name].sign(message))
        self.used[name, identity] = True
        signature = unb64(signatures[identity])
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return signature

    def fingerprint(self, name):
        return b64(digest(canonical(dict(crv="Ed25519", kty="OKP", x=b64(self.public(name))))))

    def compact(self, name, typ, payload):
        message = b".".join(b64(canonical(part)).encode() for part in (dict(alg="EdDSA", kid=name, typ=typ), payload))
        return (message + b"." + b64(self.sign(name, message)).encode()).decode()

    def historical(self, name, start=0, end=None):
        return dict(key_id=name, public_key=b64(self.public(name)), valid_from=start, valid_before=end)

    def finish(self):
        if self.refresh:
            (ROOT / SIGNATURES).write_bytes(canonical(self.records) + b"\n")
        elif sorted(self.used) != sorted((name, item) for name, record in self.records.items() for item in record["signatures"]):
            raise ValueError("Unused signatures in the evidence archive fixture inputs")


def frame(value):
    return len(value).to_bytes(4, "big") + value


def lineage(subject, schedule):
    framed = b"".join(len(item.encode()).to_bytes(8, "big") + item.encode() for item in (subject, schedule))
    return b64(digest(b"BAP-EVIDENCE-ARCHIVE\0LINEAGE\0" + framed))


def transition(keys, chain, identity, when, current, following):
    names = dict(chain_id=chain, effective_at=when, transition_id=identity)
    compact = keys.compact(current, "ba+key-transition", dict(
        names, v=1, from_key_fingerprint=keys.fingerprint(current),
        to_key_fingerprint=keys.fingerprint(following), to_key_id=following))
    return compact, dict(names, current_key_id=current, current_key_fingerprint=keys.fingerprint(current),
                         next_key_id=following, next_key_fingerprint=keys.fingerprint(following))


def segment(keys, chain_id, count, signers, when):
    """One anchored export and its context; two signers means a transition inside the export."""
    previous, rows = ZERO, []
    for sequence in range(1, count + 1):
        raw = canonical(dict(chain_id=chain_id, commitment=commitment(f"{chain_id}/{sequence}"),
                             previous=b64(previous), sequence=sequence, v=1))
        rows.append(raw)
        previous = digest(b"BAP1-CHAIN\0" + raw)
    chain = dict(chain_id=chain_id, first_sequence=1, last_sequence=count, row_count=count,
                 previous_hash=b64(ZERO), last_hash=b64(previous))

    def anchor(signer, label, at, sequence, head):
        fields = dict(anchor_id=f"{chain_id}/{label}", anchored_at=at, chain_hash=b64(head), chain_id=chain_id,
                      key_fingerprint=keys.fingerprint(signer), sequence=sequence)
        return keys.compact(signer, "ba+chain-anchor", dict(fields, v=1)), dict(fields, key_id=signer)

    start, start_context = anchor(signers[0], "start", when, 0, ZERO)
    end, end_context = anchor(signers[-1], "end", when + 20 * US, count, previous)
    moves = [transition(keys, chain_id, f"{chain_id}/move", when + 10 * US, one, two)
             for one, two in zip(signers, signers[1:])]
    header = canonical(dict(chain, v=1, transition_count=len(moves)))
    chunks = [b"BAP1-ARCHIVE\0EXPORT\0", frame(header), frame(start.encode()),
              *[frame(move[0].encode()) for move in moves], *map(frame, rows), frame(end.encode())]
    return chunks, start, dict(major=1, unit="microseconds", object_version="source-1", chain=chain,
                               start_anchor=start_context, end_anchor=end_context,
                               transitions=[move[1] for move in moves],
                               keys=[keys.historical(signer) for signer in signers])


def page(kind, records, **changes):
    return canonical({**dict(v=1, profile=PROFILE, kind=kind, records=records), **changes})


def entry(ref, kind, data, records=1, **changes):
    return {**dict(ref=ref, kind=kind, digest=b64(digest(data)), length=len(data), records=records), **changes}


class World:
    def __init__(self, keys):
        self.keys, self.generations, self.cases = keys, {}, []

    def inventory(self, run, parts=(), **changes):
        return {**dict(v=1, profile=PROFILE, subject=SUBJECT, schedule=SCHEDULE, run=run,
                       captured_at_us=START * US, more=False, amends=None,
                       parts=sorted(parts, key=lambda part: part["ref"].encode())), **changes}

    def generation(self, name, inventory, gen=1, previous=None, signer="signer-1", at=START, valid=True, raw=None, **claims):
        data = raw or canonical(inventory)
        payload = {**dict(v=1, jti=f"generation/{name}", iss=ISSUER, aud=AUDIENCE, sub=lineage(SUBJECT, SCHEDULE),
                          profile=PROFILE, profile_digest=b64(digest(PROFILE.encode())),
                          content_digest=b64(digest(b"BAP1-CONTENT\0" + data)), gen=gen,
                          prev=self.generations[previous]["digest"] if previous else b64(ZERO),
                          iat=at, nbf=at, exp=at + 300), **claims}
        compact = self.keys.compact(signer, "ba+content-assertion", payload)
        self.generations[name] = dict(
            inventory=b64(data), assertion=compact, digest=b64(digest(compact.encode())),
            expected=dict(signer=self.keys.historical(signer, START - 1000, START + 100_000), issuer=ISSUER,
                          audience=AUDIENCE, subject=SUBJECT, schedule=SCHEDULE, time=at))
        self.case("generation", name, valid, generation=name)

    def case(self, operation, name, valid, **fields):
        self.cases.append(dict(id=f"{operation}/{name}", operation=operation, **fields,
                               expected="valid" if valid else "invalid"))


def record_examples(keys, segments):
    first = digest(b"".join(segments["seg-a"][0]))
    witnessed = (START + 60) * US
    message = b"BA-WITNESS\0" + first.hex().encode() + witnessed.to_bytes(8, "big", signed=True)
    receipt = dict(ref="w-1", part="seg-a", digest=b64(first), witnessed_at_us=witnessed,
                   signature=b64(keys.sign("witness-1", message)), key_fingerprint=keys.fingerprint("witness-1"),
                   **{"class": "independent"})
    decision = dict(at_us=START * US - 5, execution="claimed", verification="local", grant="g-1", invocation="i-1",
                    request=commitment("request"), binding=commitment("binding"), binding_kind="http",
                    proof=commitment("proof"), artifact_format=None,
                    verifier=dict(package="p", profile="q", corpus="c", build="b", at_us=START * US - 6))
    denied = {**decision, "grant": None, "invocation": None, "request": None, "binding": None, "binding_kind": None,
              "proof": None, "verifier": None, "artifact_format": "example/tool-call"}
    moves = []
    for index, (current, following) in enumerate((("chain-a", "chain-b"), ("chain-b", "chain-c")), 1):
        compact, _ = transition(keys, "keys-1", f"rotation-{index}", (START - 500 + index * 100) * US, current, following)
        moves.append(dict(ref=f"t-{index}", major=1, unit="microseconds", compact=compact, next_key=keys.historical(following)))
    contexts = [dict(ref=f"c-{ref}", segment=ref, **context) for ref, (_, _, context) in segments.items()]
    _, start, context = segments["seg-a"]
    chain = context["chain"]
    return dict(
        decision=[dict(ref="d-1", verdict="allow", reason=None, **decision),
                  dict(ref="d-2", verdict="deny", reason="outside_permission", **denied)],
        outcome=[dict(ref="o-1", decision="d-1", state="completed", effect="confirmed", at_us=1),
                 dict(ref="o-2", decision="d-0", state="indeterminate", effect="unknown", at_us=2),
                 dict(ref="o-3", decision="d-9", state="failed", effect="not_executed", at_us=-3)],
        revocation=[dict(ref="r-1", target_kind="grant", target="g-1", at_us=5, effective_at_us=9, key_fingerprint=None),
                    dict(ref="r-2", target_kind="issuer_key", target="k-1", at_us=5, effective_at_us=None,
                         key_fingerprint=commitment("key"))],
        consumption=[dict(ref="u-1", decision="d-1", chain="chain-1", sequence=1, segment="seg-a",
                          commitment=commitment("chain-1/1")),
                     dict(ref="u-2", decision="d-9", chain="chain-9", sequence=7, segment=None, commitment=None)],
        segment_context=contexts,
        anchor=[dict(ref="a-1", major=1, unit="microseconds", compact=start)],
        key_transition=moves,
        key_epoch=[dict(ref="e-1", chain="audit-1", effective_at_us=3, previous_key="h-1", next_key="h-2")],
        removal=[dict(ref="x-1", segment="seg-a", chain=chain["chain_id"], first_sequence=1,
                      last_sequence=chain["last_sequence"], row_count=chain["row_count"],
                      previous_hash=chain["previous_hash"], last_hash=chain["last_hash"],
                      digest=b64(first), at_us=START * US)],
        witness=[receipt],
        witness_obligation=[dict(ref="b-1", part="seg-c", digest=b64(digest(b"".join(segments["seg-c"][0]))),
                                 state="pending", at_us=1),
                            dict(ref="b-2", part="seg-x", digest=commitment("elsewhere"), state="failed", at_us=1)])


def malformed_pages(records):
    """Every page here is named by a signed inventory, so only its own content can refuse."""
    def change(kind, index=0, drop=None, **fields):
        items = deepcopy(records[kind])
        items[index].update(fields)
        if drop:
            del items[index][drop]
        return kind, page(kind, items), len(items)

    outcomes, context = records["outcome"], records["segment_context"][0]
    for kind, items in records.items():
        for member in items[0]:
            yield f"missing-{kind}-{member}", *change(kind, drop=member)
    yield "unknown-member", *change("outcome", extra=1)
    yield "wrong-version", "outcome", page("outcome", outcomes, v=2), 3
    yield "wrong-profile", "outcome", page("outcome", outcomes, profile="other"), 3
    yield "unknown-kind", "outcome", page("other", outcomes), 3
    yield "kind-mismatch", "decision", page("outcome", outcomes), 3
    yield "count-mismatch", "outcome", page("outcome", outcomes), 2
    yield "page-extra-member", "outcome", page("outcome", outcomes, more=False), 3
    yield "records-not-array", "outcome", page("outcome", {}), 3
    yield "records-empty", "outcome", page("outcome", []), 1
    yield "record-not-object", "outcome", page("outcome", [1]), 1
    yield "reordered", "outcome", page("outcome", outcomes[::-1]), 3
    yield "repeated", "outcome", page("outcome", [outcomes[0]] * 2), 2
    yield "noncanonical", "outcome", b" " + page("outcome", outcomes), 3
    yield "duplicate-member", "outcome", page("outcome", outcomes).replace(b'"v":1}', b'"v":1,"v":1}'), 3
    yield "allow-with-reason", *change("decision", reason="limit")
    yield "deny-without-reason", *change("decision", 1, reason=None)
    yield "unknown-verdict", *change("decision", verdict="maybe")
    for label, reason in (("empty", ""), ("upper", "Limit"), ("digit", "1limit"), ("dash", "no-limit"), ("long", "a" * 65)):
        yield f"code-{label}", *change("decision", 1, reason=reason)
    yield "binding-without-kind", *change("decision", binding_kind=None)
    yield "kind-without-binding", *change("decision", binding=None)
    yield "verifier-open", *change("decision", verifier=dict(package="p"))
    yield "time-float", "outcome", page("outcome", outcomes).replace(b'"at_us":1,', b'"at_us":1.5,'), 3
    yield "time-text", *change("outcome", at_us="1")
    yield "reference-empty", *change("outcome", decision="")
    yield "reference-control", *change("outcome", decision="a\nb")
    yield "reference-long", *change("outcome", decision="a" * 513)
    yield "grant-with-fingerprint", *change("revocation", key_fingerprint=commitment("key"))
    yield "sequence-zero", *change("consumption", sequence=0)
    yield "digest-zero", *change("consumption", commitment=b64(ZERO))
    yield "digest-short", *change("consumption", commitment=b64(bytes(31)))
    yield "digest-padded", *change("consumption", commitment=commitment("x") + "=")
    yield "context-major", *change("segment_context", major=4)
    yield "context-unit", *change("segment_context", unit="milliseconds")
    yield "context-key-count", *change("segment_context", keys=context["keys"] * 2)
    yield "context-no-key", *change("segment_context", keys=[])
    yield "context-key-width", *change("segment_context", major=3)
    yield "context-unbounded-text", *change("segment_context", keys=[dict(context["keys"][0], valid_before="unbounded")])
    yield "context-names-page", *change("segment_context", segment="p-outcome")
    yield "transition-key-width", *change("key_transition", next_key=dict(records["key_transition"][0]["next_key"],
                                                                          public_key=b64(bytes(33))))
    yield "removal-count", *change("removal", row_count=9)
    yield "removal-digest", *change("removal", digest=commitment("other"))
    yield "removal-names-page", *change("removal", segment="p-outcome")
    yield "witness-digest", *change("witness", digest=commitment("other"))
    yield "witness-signature", *change("witness", signature=b64(bytes(63)))
    yield "witness-class", *change("witness", **{"class": "public"})
    yield "obligation-digest", *change("witness_obligation", digest=commitment("other"))
    yield "obligation-state", *change("witness_obligation", state="done")


def build(keys):
    world = World(keys)
    at = START * US
    segments = {"seg-a": segment(keys, "chain-1", 3, ["chain-a"], at - 480 * US),
                "seg-b": segment(keys, "chain-2", 2, ["chain-a", "chain-b"], at - 480 * US),
                "seg-c": segment(keys, "chain-3", 1, ["chain-c"], at - 100 * US)}
    records = record_examples(keys, segments)
    pages = {f"p-{kind}": page(kind, items) for kind, items in records.items()}
    statement = canonical(dict(contract="example/report", covered=2))
    parts = [entry(f"p-{kind}", kind, pages[f"p-{kind}"], len(items)) for kind, items in records.items()]
    parts += [entry(ref, "segment", b"".join(chunks), context["chain"]["row_count"])
              for ref, (chunks, _, context) in segments.items()]
    parts.append(entry("s-report", "statement", statement))
    full = world.inventory("run-1", parts, more=True)

    # The lineage: a full page, the empty end of its run, a lone revocation under a new signer,
    # a late witness receipt, and an empty run.
    world.generation("full", full)
    world.generation("run-end", world.inventory("run-1"), 2, "full")
    alone = page("revocation", records["revocation"][:1])
    world.generation("revocation-alone", world.inventory("run-2", [entry("p-1", "revocation", alone)], captured_at_us=at + 1),
                     3, "run-end", signer="signer-2", at=START + 10)
    late = page("witness", records["witness"])
    amended = dict(amends=world.generations["full"]["digest"])
    witness_part = entry("w-page", "witness", late)
    world.generation("amendment", world.inventory("run-1", [witness_part], **amended),
                     4, "revocation-alone", signer="signer-2", at=START + 20)
    world.generation("empty", world.inventory("run-3", captured_at_us=at + 2), 5, "amendment", signer="signer-2", at=START + 30)

    # Lineage refusals, each correctly signed.
    world.generation("fork", world.inventory("run-1", captured_at_us=at + 1), 2, "full")
    world.generation("other-run", world.inventory("run-9"), 2, "full")
    world.generation("same-run", world.inventory("run-1", captured_at_us=at + 3), 3, "run-end")
    world.generation("earlier-capture", world.inventory("run-2", captured_at_us=at - 1), 3, "run-end")
    world.generation("open-amendment", world.inventory("run-1", [witness_part], **amended), 2, "full")
    world.generation("after-open-amendment", world.inventory("run-9", captured_at_us=at + 3), 3, "open-amendment")
    for name, previous, following, valid in (
            ("run-continues", "full", "run-end", True), ("new-run", "run-end", "revocation-alone", True),
            ("amendment", "revocation-alone", "amendment", True), ("after-amendment", "amendment", "empty", True),
            ("open-amendment", "full", "open-amendment", True),
            ("skipped", "full", "revocation-alone", False), ("replayed", "run-end", "run-end", False),
            ("reversed", "run-end", "full", False), ("fork", "fork", "revocation-alone", False),
            ("run-changed", "full", "other-run", False), ("run-reopened", "run-end", "same-run", False),
            ("capture-earlier", "run-end", "earlier-capture", False)):
        world.case("next", name, valid, generations=[previous, following])
    for name, names, valid in (
            ("whole", ["full", "run-end", "revocation-alone", "amendment", "empty"], True),
            ("late-start", ["revocation-alone", "amendment", "empty"], True),
            ("late-start-amendment", ["amendment", "empty"], True),
            ("run-changed-across-amendment", ["full", "open-amendment", "after-open-amendment"], False)):
        world.case("next", name, valid, generations=names)

    # Expected-context refusals reuse the valid bytes.
    signer = world.generations["full"]["expected"]["signer"]
    for name, change in {
            "subject": dict(subject="subject-2"), "schedule": dict(schedule="schedule-2"),
            "issuer": dict(issuer="https://other.example"), "audience": dict(audience="https://other.example"),
            "key": dict(signer=dict(signer, public_key=b64(keys.public("signer-2")))),
            "key-id": dict(signer=dict(signer, key_id="other")),
            "time-early": dict(time=START - 1), "time-late": dict(time=START + 300),
            "key-closed": dict(signer=dict(signer, valid_before=START + 299), time="asserted"),
            "key-opened": dict(signer=dict(signer, valid_from=START + 1), time="asserted")}.items():
        world.case("generation", f"other-{name}", False, generation="full", expected_changes=change)
    world.case("generation", "asserted-time", True, generation="full", expected_changes=dict(time="asserted"))
    world.case("generation", "tampered", False, generation="full", inventory=b64(canonical(dict(full, more=False))))

    # Signed inventories whose content refuses.
    good = parts[0]
    segment_part = next(part for part in parts if part["kind"] == "segment")
    shapes = {
        "unknown-member": dict(extra=1), "wrong-version": dict(v=2), "wrong-profile": dict(profile="other"),
        "empty-run": dict(run=""), "more-integer": dict(more=1), "captured-float": dict(captured_at_us=1.5),
        "captured-large": dict(captured_at_us=2**53), "parts-object": dict(parts={}),
        "parts-reordered": dict(parts=full["parts"][::-1]), "parts-repeated": dict(parts=[good, good]),
        "part-unknown-member": dict(parts=[dict(good, extra=1)]), "part-unknown-kind": dict(parts=[dict(good, kind="other")]),
        "part-zero-length": dict(parts=[dict(good, length=0)]), "part-zero-records": dict(parts=[dict(good, records=0)]),
        "part-many-records": dict(parts=[dict(good, records=257)]), "part-large-page": dict(parts=[dict(good, length=65_537)]),
        "statement-records": dict(parts=[entry("s", "statement", statement, 2)]),
        "statement-large": dict(parts=[entry("s", "statement", statement, length=65_537)]),
        "segment-rows": dict(parts=[dict(segment_part, records=65_537)]),
        "segment-large": dict(parts=[dict(segment_part, length=270_820_385)]),
        "parts-257": dict(parts=[entry(f"{index:03}", "statement", b"x") for index in range(257)]),
        "amendment-empty": amended, "amendment-more": dict(amended, more=True, parts=[witness_part]),
        "amendment-other-kind": dict(amended, parts=[good]), "amendment-zero": dict(amends=b64(ZERO), parts=[witness_part])}
    for name, change in shapes.items():
        world.generation(f"shape-{name}", {**world.inventory("run-1"), **change}, valid=False)
    plain = canonical(world.inventory("run-1"))
    for name, raw in (("noncanonical", b" " + plain), ("duplicate", plain.replace(b'"v":1}', b'"v":1,"v":1}'))):
        world.generation(f"shape-{name}", None, raw=raw, valid=False)
    for name, claims in (("lineage", dict(sub=lineage(SCHEDULE, SUBJECT))), ("profile", dict(profile="other")),
                         ("profile-digest", dict(profile_digest=commitment("other")))):
        world.generation(f"claim-{name}", world.inventory("run-1"), valid=False, **claims)

    # Parts.
    held = [dict(ref=part["ref"], digest=part["digest"], length=part["length"]) for part in full["parts"]]
    swapped = deepcopy(held)
    swapped[0]["digest"], swapped[1]["digest"] = swapped[1]["digest"], swapped[0]["digest"]
    for name, items, valid in (
            ("exact", held, True), ("any-order", held[::-1], True), ("missing", held[1:], False), ("none", [], False),
            ("extra", held + [dict(held[0], ref="z")], False), ("repeated", held + held[:1], False),
            ("swapped", swapped, False),
            ("other-length", [dict(held[0], length=held[0]["length"] + 1), *held[1:]], False),
            ("other-ref", [dict(held[0], ref="z"), *held[1:]], False)):
        world.case("parts", name, valid, generation="full", held=items)
    world.case("parts", "empty", True, generation="empty", held=[])

    # Record pages. Malformed pages share one signed inventory.
    for ref, data in pages.items():
        world.case("records", ref, True, generation="full", ref=ref, page=b64(data), records=json.loads(data)["records"])
    world.case("records", "revocation-alone", True, generation="revocation-alone", ref="p-1", page=b64(alone),
               records=records["revocation"][:1])
    world.case("records", "substituted", False, generation="full", ref="p-outcome", page=b64(pages["p-decision"]))
    world.case("records", "unknown-ref", False, generation="full", ref="p-none", page=b64(pages["p-decision"]))
    world.case("records", "statement", False, generation="full", ref="s-report", page=b64(statement))
    bad = list(malformed_pages(records))
    linked = [part for part in parts if part["kind"] == "segment" or part["ref"] == "p-outcome"]
    world.generation("malformed", world.inventory("run-1", linked + [
        entry(f"m-{label}", kind, data, count) for label, kind, data, count in bad]))
    for label, _, data, _ in bad:
        world.case("records", label, False, generation="malformed", ref=f"m-{label}", page=b64(data))

    # Segments and key succession.
    pin = dict(key=keys.historical("chain-a"), major=1, unit="microseconds", chain="keys-1")
    moves, contexts = records["key_transition"], {item["segment"]: item for item in records["segment_context"]}
    foreign, _ = transition(keys, "keys-2", "foreign", (START - 400) * US, "chain-a", "chain-b")
    direct, _ = transition(keys, "keys-1", "late", (START - 50) * US, "chain-a", "chain-c")
    backward, _ = transition(keys, "keys-1", "backward", (START - 450) * US, "chain-b", "chain-c")

    def check(name, ref, start_key=None, pins=(pin,), transitions=(), chunks=None, generation="full", **changes):
        world.case("segment", name, start_key is not None, generation=generation,
                   chunks=list(map(b64, chunks or segments[ref][0])), context={**contexts[ref], **changes},
                   pins=list(pins), transitions=list(transitions), start_key=start_key)

    context = contexts["seg-a"]
    check("pinned", "seg-a", "pinned")
    check("pinned-inner-transition", "seg-b", "pinned")
    check("vouched", "seg-c", "vouched")
    check("vouched-no-pin", "seg-a", "vouched", pins=())
    check("vouched-other-major", "seg-a", "vouched", pins=(dict(pin, major=2),))
    check("vouched-same-id", "seg-a", "vouched", pins=(dict(pin, key=dict(pin["key"], public_key=b64(keys.public("chain-c")))),))
    check("succeeded", "seg-c", "succeeded", transitions=moves)
    check("succeeded-second-pin", "seg-c", "succeeded", pins=(dict(pin, chain="keys-2"), pin), transitions=moves)
    check("pin-other-unit", "seg-a", pins=(dict(pin, unit="seconds"),))
    # A pin limits a named key to the caller's window, whatever window the archive declares.
    opened, closed = context["start_anchor"]["anchored_at"], context["end_anchor"]["anchored_at"]
    limited = lambda name, start, end: dict(pin, key=keys.historical(name, start, end))
    check("pinned-exact-window", "seg-a", "pinned", pins=(limited("chain-a", opened, closed + 1),))
    check("pinned-window-closed", "seg-a", pins=(limited("chain-a", 0, opened),))
    check("pinned-window-closed-before-end", "seg-a", pins=(limited("chain-a", 0, closed),))
    check("pinned-window-not-open", "seg-a", pins=(limited("chain-a", opened + 1, None),))
    check("pinned-one-window-closed", "seg-a", pins=(pin, limited("chain-a", 0, closed)))
    check("both-windows", "seg-a", "pinned", pins=(limited("chain-a", 0, closed + 1),),
          keys=[keys.historical("chain-a", opened, closed + 2)])
    check("declared-window-closed", "seg-a", keys=[keys.historical("chain-a", 0, closed)])
    check("inner-key-window-closed", "seg-b",
          pins=(pin, limited("chain-b", 0, contexts["seg-b"]["end_anchor"]["anchored_at"])))
    check("succeeded-key-window-closed", "seg-c",
          pins=(pin, limited("chain-c", 0, contexts["seg-c"]["start_anchor"]["anchored_at"])), transitions=moves)
    # The two moves take effect in order; a pinned key may sign only inside its pin's window.
    second = json.loads(unb64(moves[1]["compact"].split(".")[1]))["effective_at"]
    check("succession-inner-pin", "seg-c", "succeeded", pins=(pin, limited("chain-b", 0, second + 1)), transitions=moves)
    check("succession-inner-pin-closed", "seg-c", pins=(pin, limited("chain-b", 0, second)), transitions=moves)
    check("succession-inner-pin-other-unit", "seg-c",
          pins=(pin, dict(pin, key=keys.historical("chain-b"), unit="seconds")), transitions=moves)
    check("succession-one-start-pin-closed", "seg-c", pins=(pin, limited("chain-a", 0, 1)), transitions=moves)
    check("succession-skipped", "seg-c", transitions=moves[1:])
    check("succession-short", "seg-c", transitions=moves[:1])
    check("succession-reordered", "seg-c", transitions=moves[::-1])
    check("succession-foreign-chain", "seg-c", transitions=[dict(moves[0], compact=foreign), moves[1]])
    check("succession-backward", "seg-c", transitions=[moves[0], dict(moves[1], compact=backward)])
    check("succession-after-start", "seg-c", transitions=[dict(moves[1], compact=direct)])
    check("succession-other-unit", "seg-c", transitions=[dict(moves[0], unit="seconds"), moves[1]])
    check("succession-other-major", "seg-c", transitions=[dict(moves[0], major=2), moves[1]])
    check("succession-other-next-key", "seg-c", transitions=[dict(moves[0], next_key=keys.historical("chain-c")), moves[1]])
    check("succession-bad-compact", "seg-c", transitions=[dict(moves[0], compact="a.b.c"), moves[1]])
    check("succession-pin-closed", "seg-c", pins=(dict(pin, key=keys.historical("chain-a", 0, 1)),), transitions=moves)
    check("succession-no-pin", "seg-c", pins=(), transitions=moves)
    check("substituted-bytes", "seg-a", chunks=segments["seg-c"][0])
    check("missing-chunk", "seg-a", chunks=segments["seg-a"][0][:-1])
    check("other-segment-context", "seg-a",
          **{key: contexts["seg-c"][key] for key in ("chain", "start_anchor", "end_anchor", "keys")})
    check("names-page", "seg-a", segment="p-outcome")
    check("unknown-segment", "seg-a", segment="seg-z")
    check("other-chain", "seg-a", chain=dict(context["chain"], chain_id="chain-9"))
    check("other-range", "seg-a", chain=dict(context["chain"], last_sequence=2, row_count=2))
    check("other-key", "seg-a", keys=[keys.historical("chain-c")])
    check("other-major", "seg-a", major=2)
    counted = entry("seg-a", "segment", b"".join(segments["seg-a"][0]), 2)
    world.generation("miscounted", world.inventory("run-1", [counted]))
    check("row-count", "seg-a", generation="miscounted")

    # Witness receipts and amendments.
    receipt, key = records["witness"][0], b64(keys.public("witness-1"))
    other = commitment("other")
    for name, change, expected_digest, public, valid in (
            ("valid", {}, receipt["digest"], key, True), ("other-digest", {}, other, key, False),
            ("other-key", {}, receipt["digest"], b64(keys.public("signer-1")), False),
            ("other-time", dict(witnessed_at_us=receipt["witnessed_at_us"] + 1), receipt["digest"], key, False),
            ("moved-digest", dict(digest=other), other, key, False),
            ("other-fingerprint", dict(key_fingerprint=other), receipt["digest"], key, False)):
        world.case("witness", name, valid, record={**receipt, **change}, digest=expected_digest, public_key=public)

    def amendment(name, held_pages, original="full", valid=False, signed=None, declared=None, **changes):
        if signed is None:
            signed = f"amendment-{name}"
            named = [entry(ref, "witness", data) for ref, data in declared or held_pages]
            world.generation(signed, {**world.inventory("run-1", named), **amended, **changes}, 2, "full")
        world.case("amendment", name, valid, generations=[original, signed],
                   pages=[dict(ref=ref, page=b64(data)) for ref, data in held_pages])

    one, second = [("w-page", late)], page("witness", [dict(receipt, ref="w-2")])
    two = [("w-1", late), ("w-2", second)]
    amendment("valid", one, valid=True, signed="amendment")
    amendment("two-pages", two, valid=True)
    amendment("page-missing", two[:1], declared=two)
    amendment("page-substituted", [("w-page", second)], declared=one)
    amendment("other-original", one, original="run-end", signed="amendment")
    amendment("of-amendment", one, original="amendment", signed="amendment")
    amendment("not-an-amendment", [], signed="empty")
    amendment("other-run", one, run="run-2")
    amendment("other-capture-time", one, captured_at_us=at + 1)
    amendment("unknown-part", [("w-page", page("witness", [dict(receipt, part="seg-z")]))])
    amendment("other-part-digest", [("w-page", page("witness", [dict(receipt, digest=other)]))])
    return world


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify exact bytes without rewriting")
    mode.add_argument("--refresh-signatures", action="store_true", help="mint new ephemeral signatures")
    args = parser.parse_args()
    keys = Keys(args.refresh_signatures)
    world = build(keys)
    keys.finish()
    if len({case["id"]: case for case in world.cases}) != len(world.cases):
        raise ValueError("Repeated case id")
    data = canonical(dict(generations=world.generations, cases=world.cases)) + b"\n"
    counts = {verdict: sum(case["expected"] == verdict for case in world.cases) for verdict in ("valid", "invalid")}
    index = dict(format="bap-evidence-archive/1", case_count=len(world.cases), counts=counts,
                 files=[dict(path="cases.json", sha256=digest(data).hex(), bytes=len(data))],
                 sources={source: digest((ROOT / source).read_bytes()).hex() for source in (SOURCE, SIGNATURES)})
    OUT.mkdir(parents=True, exist_ok=True)
    for name, value in (("cases.json", data), ("index.json", canonical(index) + b"\n")):
        if not args.check:
            (OUT / name).write_bytes(value)
        elif (OUT / name).read_bytes() != value:
            raise ValueError(f"Corpus differs from generated bytes: {name}")
    print(f"evidence-archive {len(world.cases)}", counts, len(data))


if __name__ == "__main__":
    main()
