#!/usr/bin/env python3
"""Generate permission-answer cases with independent encoding and real ephemeral keys.

No BAP implementation is imported. The generator verifies its own signed cases with
the cryptography library before saving public verification material. Private keys
remain in this process and are never serialized or logged.
"""
from __future__ import annotations

import base64
import collections
import copy
import hashlib
import json
import math
import re
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "priv/conformance/application-profiles/permission-answer"
OP = "ba.acp.permission.approve"
TYP = "ba+permission-answer-proof"
PROFILE = "bap-application-proof/permission-answer"
DOMAIN = b"BAP-PERMISSION-ANSWER\x00REQUEST\x00"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def un64(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("encoding")
    result = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if b64(result) != value:
        raise ValueError("canonical encoding")
    return result


def canonical(value):
    # The generated floats are finite integral values. Their JCS rendering is
    # integral, while typed() below preserves their original numeric tag.
    if value is None or isinstance(value, (bool, int, str)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return str(int(value)).encode()
    if isinstance(value, list):
        return b"[" + b",".join(canonical(v) for v in value) + b"]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return b"{" + b",".join(canonical(k) + b":" + canonical(value[k]) for k in keys) + b"}"
    raise ValueError("unsupported corpus canonical value")


def typed(value):
    if value is None:
        return ["null"]
    if isinstance(value, bool):
        return ["boolean", value]
    if isinstance(value, int):
        return ["integer", value]
    if isinstance(value, float):
        return ["float", value]
    if isinstance(value, str):
        return ["string", value]
    if isinstance(value, list):
        return ["array", [typed(v) for v in value]]
    if isinstance(value, dict):
        return ["object", {k: typed(v) for k, v in value.items()}]
    raise ValueError("typed value")


def opaque(value):
    if not isinstance(value, str) or not 0 < len(value.encode()) <= 512 or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in value):
        raise ValueError("opaque identifier")


def request_bytes(request):
    if set(request) != {"operation", "cast_arguments", "session_id"}:
        raise ValueError("closed request")
    opaque(request["session_id"])
    operation = request["operation"]
    if not isinstance(operation, str) or not 0 < len(operation) <= 128 or not all(32 <= ord(c) <= 126 for c in operation):
        raise ValueError("operation")
    p = canonical([operation, typed(request["cast_arguments"])])
    if len(p) > 65536:
        raise ValueError("request limit")
    pieces = [request["session_id"].encode(), p]
    return p, DOMAIN + b"".join(len(v).to_bytes(8, "big") + v for v in pieces)


def request_digest(request):
    return hashlib.sha256(request_bytes(request)[1]).digest()


def projection(request, option):
    opaque(option)
    return {"operation": request["operation"], "arguments": request["cast_arguments"],
            "session_id": request["session_id"], "request_digest": b64(request_digest(request)),
            "selected_option": option}


def request_hash(request, option):
    return hashlib.sha256(b"BAP2-REQUEST\x00" + canonical([OP, typed(projection(request, option))])).digest()


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def jwk(key):
    return {"crv": "Ed25519", "kty": "OKP", "x": b64(public(key))}


def thumb(key):
    return hashlib.sha256(canonical(jwk(key))).digest()


def sign_raw(header, payload, key):
    message = (b64(header) + "." + b64(payload)).encode()
    return message.decode() + "." + b64(key.sign(message))


def sign(header, payload, key):
    return sign_raw(canonical(header), canonical(payload), key)


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def parse(token, canonical_required=False):
    parts = token.split(".")
    if len(parts) != 3 or len(token) > 65536 or any(len(v) > 32768 for v in parts):
        raise ValueError("compact size")
    h, p, sig = map(un64, parts)
    if len(h) > 24576 or len(p) > 24576 or len(sig) != 64:
        raise ValueError("segment size")
    header = json.loads(h, object_pairs_hook=pairs)
    payload = json.loads(p, object_pairs_hook=pairs)
    if canonical_required and (canonical(header) != h or canonical(payload) != p):
        raise ValueError("canonical JSON")
    return header, payload, sig, ".".join(parts[:2]).encode()


def decode(token):
    h, p, signature, message = parse(token, True)
    if set(h) != {"alg", "jwk", "typ"} or h["alg"] != "EdDSA" or h["typ"] != TYP:
        raise ValueError("proof header")
    if set(h["jwk"]) != {"crv", "kty", "x"} or h["jwk"]["crv"] != "Ed25519" or h["jwk"]["kty"] != "OKP":
        raise ValueError("public JWK")
    key = un64(h["jwk"]["x"])
    if len(key) != 32 or key in (bytes(32), b"\x01" + bytes(31)):
        raise ValueError("key encoding")
    required = {"v", "jti", "iat", "ba_inv", "ba_op", "ath", "ba_req"}
    if set(p) not in (required, required | {"nonce"}) or type(p["v"]) is not int or p["v"] != 2 or p["ba_op"] != OP:
        raise ValueError("claims")
    if not isinstance(p["jti"], str) or not 0 < len(p["jti"].encode()) <= 512 or not UUID.fullmatch(p["ba_inv"]):
        raise ValueError("identifiers")
    if type(p["iat"]) is not int or abs(p["iat"]) > 9007199254740991:
        raise ValueError("time")
    for member in ("ath", "ba_req"):
        raw = un64(p[member])
        if len(raw) != 32 or raw == bytes(32):
            raise ValueError("digest")
    if "nonce" in p and (not isinstance(p["nonce"], str) or not 0 < len(p["nonce"].encode()) <= 512):
        raise ValueError("nonce")
    return h, p, signature, message


def verify(case, profile):
    expected = {**profile["expected"], **case.get("expected_overrides", {})}
    option = case.get("selected_option", "allow")
    options = expected["allowed_options"]
    if not options or len(options) > 256 or len(set(options)) != len(options) or option not in options:
        raise ValueError("allowed options")
    for value in options:
        opaque(value)
    args = projection(expected["request"], option)
    grant = case.get("grant_compact", profile["grant_compact"])
    gh, gp, gs, gm = parse(grant)
    if gh != {"alg": "EdDSA", "kid": profile["issuer"]["key_id"], "typ": "ba+cap"}:
        raise ValueError("grant header")
    if set(gp) != {"v", "iss", "aud", "jti", "iat", "nbf", "exp", "cnf", "operations"} or gp["v"] != 2:
        raise ValueError("grant claims")
    now, skew, age = expected["evaluation_time"], expected["clock_skew"], expected["proof_max_age"]
    if not 0 <= skew <= 60 or not 0 < age <= 300 or gp["iss"] != expected["issuer"] or expected["audience"] not in gp["aud"]:
        raise ValueError("grant context")
    if not (gp["iat"] < gp["exp"] and gp["nbf"] < gp["exp"] and gp["iat"] <= now + skew and gp["nbf"] <= now + skew and gp["exp"] > now - skew):
        raise ValueError("grant time")
    ed25519.Ed25519PublicKey.from_public_bytes(un64(profile["issuer"]["public_key"])).verify(gs, gm)
    h, p, signature, message = decode(case["compact"])
    if gp["cnf"] != {"jkt": b64(hashlib.sha256(canonical(h["jwk"])).digest())}:
        raise ValueError("holder binding")
    if p["ath"] != b64(hashlib.sha256(grant.encode()).digest()) or p["ba_inv"] != expected["invocation_id"] or p["ba_req"] != b64(request_hash(expected["request"], option)):
        raise ValueError("binding")
    if not now-age-skew <= p["iat"] <= now+skew or p.get("nonce") != expected["nonce"]:
        raise ValueError("proof time/nonce")
    operations = [op for op in gp["operations"] if op["name"] == OP]
    if len(operations) != 1 or not operations[0]["selectors"]:
        raise ValueError("approval operation")
    for selector in operations[0]["selectors"]:
        kind = selector["kind"]
        if kind == "all":
            continue
        actual = args
        for member in selector["path"]:
            actual = actual[member]
        expected_value = selector["value"]
        if kind == "equals" and actual == expected_value and type(actual) is type(expected_value):
            continue
        if kind in ("gte", "lte") and type(actual) is type(expected_value) and ((kind == "gte" and actual >= expected_value) or (kind == "lte" and actual <= expected_value)):
            continue
        raise ValueError("selector")
    ed25519.Ed25519PublicKey.from_public_bytes(un64(h["jwk"]["x"])).verify(signature, message)


def verdict(function):
    try:
        function()
        return "valid"
    except Exception:
        return "invalid"


def main():
    issuer, holder = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    request = {"operation": "read_record", "cast_arguments": {"path": "/safe/item", "count": 3}, "session_id": "session:one"}
    expected = {"issuer": "urn:example:issuer", "audience": "urn:example:audience", "invocation_id": "123e4567-e89b-42d3-a456-426614174000", "request": request, "allowed_options": ["allow", "once"], "evaluation_time": 1000, "clock_skew": 0, "proof_max_age": 300, "nonce": None}
    gh = {"alg": "EdDSA", "kid": "issuer-answer", "typ": "ba+cap"}
    gp = {"v": 2, "iss": expected["issuer"], "aud": [expected["audience"]], "jti": "urn:example:grant", "iat": 0, "nbf": 0, "exp": 2000, "cnf": {"jkt": b64(thumb(holder))}, "operations": [{"name": OP, "selectors": [{"kind": "all"}]}]}
    grant = sign(gh, gp, issuer)
    header = {"alg": "EdDSA", "typ": TYP, "jwk": jwk(holder)}
    payload = {"v": 2, "jti": "urn:example:proof", "iat": 1000, "ba_inv": expected["invocation_id"], "ba_op": OP, "ath": b64(hashlib.sha256(grant.encode()).digest()), "ba_req": b64(request_hash(request, "allow"))}
    token = sign(header, payload, holder)
    profile = {"profile": PROFILE, "issuer": {"key_id": gh["kid"], "public_key": b64(public(issuer))}, "holder_public_key": b64(public(holder)), "grant_compact": grant, "expected": expected}
    cases = []
    def add(identifier, family, compact=token, verify_expected="invalid", decode_expected="valid", **extra):
        case = {"id": identifier, "family": family, "compact": compact, "expected": {"decode": decode_expected, "verify": verify_expected}, **extra}
        assert verdict(lambda: decode(compact)) == decode_expected, identifier + " decode oracle"
        assert verdict(lambda: verify(case, profile)) == verify_expected, identifier + " verification oracle"
        cases.append(case)
    add("valid-base", "valid", verify_expected="valid", producer=True)
    for option in ("once", "é: opaque"):
        pp = {**payload, "ba_req": b64(request_hash(request, option))}
        add("valid-option-" + str(len(cases)), "valid", sign(header, pp, holder), "valid", selected_option=option, expected_overrides={"allowed_options": [option]}, producer=True)
    for field, value in (("operation", "read_recorD"), ("session_id", "session:two"), ("cast_arguments", {"path": "/safe/other", "count": 3})):
        add("changed-request-"+field,"binding",expected_overrides={"request": {**request, field:value}})
    add("changed-invocation", "binding", expected_overrides={"invocation_id": "123e4567-e89b-42d3-a456-426614174001"})
    add("changed-option", "binding", selected_option="once")
    for options in ([], ["other"], ["allow", "allow"]):
        add("options-"+str(len(cases)), "binding", expected_overrides={"allowed_options":options})
    for field in header:
        changed = {k:v for k,v in header.items() if k!=field}
        add("missing-header-"+field,"structure",sign(changed,payload,holder),decode_expected="invalid")
    for field in payload:
        changed = {k:v for k,v in payload.items() if k!=field}
        add("missing-claim-"+field,"structure",sign(header,changed,holder),decode_expected="invalid")
    for field in ("htm","htu","ba_art","ba_option","ba_request","created_at","unknown"):
        add("extra-claim-"+field,"structure",sign(header,{**payload,field:"extra"},holder),decode_expected="invalid")
    for field in ("kid","crit","unknown"):
        add("extra-header-"+field,"structure",sign({**header,field:"extra"},payload,holder),decode_expected="invalid")
    for typ in ("dpop+jwt","ba+artifact-proof","ba+permission-answer-proof-es256"):
        add("wrong-type-"+str(len(cases)),"structure",sign({**header,"typ":typ},payload,holder),decode_expected="invalid")
    for major in (1,3,"2"):
        add("wrong-major-"+str(major),"structure",sign(header,{**payload,"v":major},holder),decode_expected="invalid")
    for field in ("ath","ba_req"):
        for raw in (bytes(32),bytes(31),bytes(33)):
            add("digest-shape-"+field+"-"+str(len(raw)),"structure",sign(header,{**payload,field:b64(raw)},holder),decode_expected="invalid")
        add("digest-padding-"+field,"structure",sign(header,{**payload,field:payload[field]+"="},holder),decode_expected="invalid")
        add("digest-binding-"+field,"binding",sign(header,{**payload,field:b64(hashlib.sha256(b"other").digest())},holder))
    add("wrong-operation","structure",sign(header,{**payload,"ba_op":"other"},holder),decode_expected="invalid")
    for time, valid in ((699,False),(700,True),(1000,True),(1001,False)):
        add("proof-time-"+str(time),"time",sign(header,{**payload,"iat":time},holder),"valid" if valid else "invalid",producer=valid)
    add("nonce-unexpected","time",sign(header,{**payload,"nonce":"challenge"},holder))
    add("nonce-required","time",expected_overrides={"nonce":"challenge"})
    add("nonce-matches","valid",sign(header,{**payload,"nonce":"challenge"},holder),"valid",expected_overrides={"nonce":"challenge"},producer=True)
    for field, good, bad in (("iat",1000,1001),("nbf",1000,1001),("exp",1001,1000)):
        for time in (good,bad):
            g=sign(gh,{**gp,field:time},issuer)
            pp={**payload,"ath":b64(hashlib.sha256(g.encode()).digest())}
            add("grant-time-"+field+"-"+str(time),"time",sign(header,pp,holder),"valid" if time==good else "invalid",grant_compact=g,producer=time==good)
    for path, value in ((["operation"],"other"),(["arguments","path"],"/other"),(["session_id"],"other"),(["selected_option"],"other"),(["request_digest"],b64(hashlib.sha256(b"other").digest()))):
        g=sign(gh,{**gp,"operations":[{"name":OP,"selectors":[{"kind":"equals","path":path,"value":value}]}]},issuer)
        add("selector-"+"-".join(path),"selector",sign(header,{**payload,"ath":b64(hashlib.sha256(g.encode()).digest())},holder),grant_compact=g)
    for name in ("other","read_record"):
        g=sign(gh,{**gp,"operations":[{"name":name,"selectors":[{"kind":"all"}]}]},issuer)
        add("grant-operation-"+name,"selector",sign(header,{**payload,"ath":b64(hashlib.sha256(g.encode()).digest())},holder),grant_compact=g)
    for kind, value, valid in (("gte",3,True),("gte",4,False),("lte",3,True),("lte",2,False)):
        g=sign(gh,{**gp,"operations":[{"name":OP,"selectors":[{"kind":kind,"path":["arguments","count"],"value":value}]}]},issuer)
        add("selector-range-"+kind+str(value),"selector",sign(header,{**payload,"ath":b64(hashlib.sha256(g.encode()).digest())},holder),"valid" if valid else "invalid",grant_compact=g)
    for raw_h,raw_p,label in ((b" "+canonical(header),canonical(payload),"header-space"),(canonical(header),b" "+canonical(payload),"payload-space"),(canonical(header),canonical(payload).replace(b'"v":2',b'"v":2.0'),"float-major"),(canonical(header),canonical(payload)[:-1]+b',"v":2}',"duplicate-claim")):
        add(label,"structure",sign_raw(raw_h,raw_p,holder),decode_expected="invalid")
    signature=bytearray(un64(token.split(".")[2])); signature[0]^=1
    add("tampered-signature","crypto",".".join(token.split(".")[:2])+"."+b64(signature))
    other=ed25519.Ed25519PrivateKey.generate()
    add("wrong-signing-key","crypto",sign(header,payload,other))
    add("wrong-holder","crypto",sign({**header,"jwk":jwk(other)},payload,other))
    p256=ec.generate_private_key(ec.SECP256R1())
    numbers=p256.public_key().public_numbers()
    eh={"alg":"ES256","typ":"ba+permission-answer-proof-es256","jwk":{"kty":"EC","crv":"P-256","x":b64(numbers.x.to_bytes(32,"big")),"y":b64(numbers.y.to_bytes(32,"big"))}}
    message=(b64(canonical(eh))+"."+b64(canonical(payload))).encode()
    r,s=decode_dss_signature(p256.sign(message,ec.ECDSA(hashes.SHA256())))
    add("real-es256-reserved","crypto",message.decode()+"."+b64(r.to_bytes(32,"big")+s.to_bytes(32,"big")),decode_expected="invalid")
    # Authentic positive signatures against independently invalid host context.
    for n, value in enumerate(("", "a\x00b", "a\nb", "a\tb", "a\x7fb", "a\x80b", "a\x9fb", "x" * 513)):
        add("session-control-"+str(n),"binding",expected_overrides={"request":{**request,"session_id":value}})
        add("option-control-"+str(n),"binding",selected_option=value,expected_overrides={"allowed_options":[value]})
    digests=[]
    for value in (None,False,True,0,3,3.0,-0.0,0.0,"é",[],{},[1,"a"],{"b":2,"a":1},{"a":1,"b":2}):
        req={**request,"cast_arguments":value}
        p,preimage=request_bytes(req)
        digests.append({"id":"digest-"+str(len(digests)),"request":req,"canonical_request":b64(p),"preimage":b64(preimage),"digest":b64(hashlib.sha256(preimage).digest())})
    for session in ("session: opaque","é/Session","A","a", "x"*512):
        req={**request,"session_id":session};p,preimage=request_bytes(req)
        digests.append({"id":"digest-"+str(len(digests)),"request":req,"canonical_request":b64(p),"preimage":b64(preimage),"digest":b64(hashlib.sha256(preimage).digest())})
    digests[0]["projection_limit"] = len(un64(digests[0]["canonical_request"]))
    OUT.mkdir(parents=True,exist_ok=True)
    documents={"profile.json":profile,"digest-cases.json":digests}
    for offset in range(0,len(cases),12):
        documents[f"proof-cases-{offset//12+1}.json"]=cases[offset:offset+12]
    files=[]
    for name,value in documents.items():
        data=(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n").encode()
        assert len(data)<=65536,name
        (OUT/name).write_bytes(data)
        files.append({"path":name,"sha256":hashlib.sha256(data).hexdigest()})
    index={"profile":PROFILE,"revision":1,"private_material_tracked":False,"proof_cases":len(cases),"digest_cases":len(digests),"public_key_fingerprints":sorted([b64(thumb(issuer)),b64(thumb(holder)),b64(thumb(other)),b64(hashlib.sha256(canonical(eh["jwk"])).digest())]),"family_counts":dict(sorted(collections.Counter(c["family"] for c in cases).items())),"files":files}
    index_bytes=canonical(index)+b"\n"
    (OUT/"index.json").write_bytes(index_bytes)
    print(f"permission-answer corpus: proofs={len(cases)} digests={len(digests)} index_sha256={hashlib.sha256(index_bytes).hexdigest()}")


if __name__ == "__main__":
    main()
