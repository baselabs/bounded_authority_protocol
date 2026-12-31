"""Independent recovery byte-vector builder; never imports verifier code.

Python metadata serialization preserves float lexemes and object insertion order. Node owns
ECMAScript number rendering and recursive UTF-16 key ordering for normative JCS material.
Ephemeral private keys remain in memory; stdout contains counts and hashes only.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import subprocess

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "priv/conformance/application-profiles/detached-artifact-digests"
MISSING = object()
PREFIX = b"BAP-ARTIFACT-PROOF\x00RECOVERY\x00"
ARTIFACT = b"BAP-ARTIFACT-PROOF\x00ARTIFACT\x00"
REQUEST = b"BAP2-REQUEST\x00"
MAX_INT = 9007199254740991
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
MAXIMA = dict(compact_bytes=65536, encoded_segment_bytes=32768, decoded_segment_bytes=24576,
              json_bytes=65536, depth=32, object_members=64, array_items=256, total_nodes=4096,
              string_bytes=8192, key_bytes=128, number_lexeme_bytes=64, integer_magnitude=MAX_INT,
              float_magnitude=MAX_INT, kid_bytes=128, jcs_bytes=65536, uri_bytes=8192,
              identifier_bytes=512, nonce_bytes=512, method_bytes=32, operation_bytes=128,
              audiences=64, operations=64, selectors=64, path_segments=32, one_of_values=256,
              public_key_bytes=32, signature_bytes=64, digest_bytes=32, clock_skew=60,
              proof_max_age=300, chain_row_bytes=4096, chain_rows=65536, anchor_bytes=8192,
              archive_header_bytes=8192, archive_chunks=65796, archive_bytes=270820384,
              object_version_bytes=512, key_transitions=256, content_bytes=65536,
              response_body_bytes=16777216, artifact_bytes=1073741824)
MEMBER_FIELDS = {"authority_scope", "caller_identity", "invocation_id", "grant_hash",
                 "artifact_digest", "artifact_format", "operation", "cast_arguments"}
FACT_FIELDS = {"version", "issuer", "grant_id", "issuer_key_fingerprint", "holder_thumbprint",
               "matched_audience", "issued_at", "not_before", "expires_at", "authorization",
               "proof_id", "invocation_id", "operation", "grant_hash", "request_hash",
               "proof_issued_at", "artifact_digest", "artifact_format"}
CONTEXT_FIELDS = {"authority_scope", "caller_identity", "cast_arguments"}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def un64(text):
    require(type(text) is str and re.fullmatch(r"[A-Za-z0-9_-]+", text), "base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    require(b64(raw) == text, "canonical base64url")
    return raw


def raw_digest(text, nonzero=False):
    raw = un64(text)
    require(len(raw) == 32 and (not nonzero or any(raw)), "digest width/nonzero")
    return raw


def text_bytes(value):
    require(type(value) is str, "string type")
    try:
        return value.encode("utf-8")
    except UnicodeError:
        raise ValueError("invalid Unicode") from None


def identifier(value, limits):
    raw = text_bytes(value)
    require(0 < len(raw) <= limits["identifier_bytes"], "identifier byte bound")
    if ":" in value:
        scheme, rest = value.split(":", 1)
        require(re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", scheme), "URI scheme")
        require(re.fullmatch(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=])*", value), "URI bytes")
        if rest.startswith("//"):
            authority = re.split(r"[/?#]", rest[2:], 1)[0]
            require(authority and " " not in authority, "URI authority")
            hostport = authority.rsplit("@", 1)[-1]
            if not hostport.startswith("[") and ":" in hostport:
                require(hostport.count(":") == 1 and hostport.rsplit(":", 1)[1].isdigit(), "URI port")
    return raw


def operation(value, limits):
    raw = text_bytes(value)
    require(0 < len(raw) <= limits["operation_bytes"] and all(32 <= x <= 126 for x in raw), "operation grammar")
    return raw


def limits(overrides):
    require(type(overrides) is dict, "bounds shape")
    result = dict(MAXIMA)
    for key, value in overrides.items():
        require(key in result and type(value) is int and 0 < value <= result[key], "bounds override")
        if key in {"digest_bytes", "signature_bytes", "public_key_bytes"}:
            require(value == result[key], "fixed width bound")
        result[key] = value
    return result


def typed(value):
    if value is None: return ["null"]
    if type(value) is bool: return ["boolean", value]
    if type(value) is int: return ["integer", value]
    if type(value) is float: return ["float", value]
    if type(value) is str: return ["string", value]
    if type(value) is list: return ["array", [typed(v) for v in value]]
    if type(value) is dict: return ["object", {k: typed(v) for k, v in value.items()}]
    raise ValueError("argument runtime type")


class NodeJcs:
    def __init__(self):
        script = r'''
const readline = require('node:readline');
function enc(v) {
  if (Array.isArray(v)) return '[' + v.map(enc).join(',') + ']';
  if (v !== null && typeof v === 'object')
    return '{' + Object.keys(v).sort((a,b)=>a<b?-1:a>b?1:0)
      .map(k=>JSON.stringify(k)+':'+enc(v[k])).join(',') + '}';
  if (typeof v === 'number' && !Number.isFinite(v)) throw Error('nonfinite');
  return JSON.stringify(v);
}
readline.createInterface({input:process.stdin}).on('line', line => {
  try {process.stdout.write(Buffer.from(enc(JSON.parse(line)),'utf8').toString('hex')+'\n');}
  catch(e) {process.stdout.write('ERROR\n');}
});'''
        self.process = subprocess.Popen(["node", "-e", script], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def encode(self, value):
        self.process.stdin.write(json.dumps(value, ensure_ascii=True, allow_nan=False) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline().strip()
        require(line != "ERROR" and line, "Node canonicalization")
        return bytes.fromhex(line)

    def close(self):
        self.process.stdin.close()
        require(self.process.wait(timeout=10) == 0, "Node exit")


def validate_tree(value, bound):
    count = 0
    def visit(node, depth):
        nonlocal count
        count += 1
        require(count <= bound["total_nodes"], "node bound")
        container = type(node) in (dict, list)
        require(depth < bound["depth"] if container else depth <= bound["depth"], "depth bound")
        if node is None or type(node) is bool: return
        if type(node) is int:
            require(abs(node) <= bound["integer_magnitude"], "integer bound")
        elif type(node) is float:
            require(math.isfinite(node) and abs(node) <= bound["float_magnitude"], "float bound")
        elif type(node) is str:
            require(len(text_bytes(node)) <= bound["string_bytes"], "string bound")
        elif type(node) is list:
            require(len(node) <= bound["array_items"], "array bound")
            for item in node: visit(item, depth + 1)
        elif type(node) is dict:
            require(len(node) <= bound["object_members"], "object bound")
            for key, item in node.items():
                require(len(text_bytes(key)) <= bound["key_bytes"], "key bound")
                visit(item, depth + 1)
        else: raise ValueError("tree runtime type")
    visit(value, 0)


def request_material(node, operation_name, arguments, bound):
    operation(operation_name, bound)
    validate_tree(arguments, bound)
    projected = [operation_name, typed(arguments)]
    validate_tree(projected, bound)
    raw = node.encode(projected)
    require(len(raw) <= bound["jcs_bytes"], "JCS bound")
    return raw


def framed(parts):
    require(len(parts) == 7, "seven recovery frames")
    require(all(len(p) < 2**64 for p in parts), "frame overflow")
    return PREFIX + b"".join(len(p).to_bytes(8, "big") + p for p in parts)


def recover_members(node, members, overrides):
    bound = limits(overrides)
    require(type(members) is dict and set(members) == MEMBER_FIELDS, "members shape")
    require(UUID.fullmatch(members["invocation_id"]), "invocation grammar")
    p = request_material(node, members["operation"], members["cast_arguments"], bound)
    parts = [identifier(members["authority_scope"], bound), identifier(members["caller_identity"], bound),
             text_bytes(members["invocation_id"]), raw_digest(members["grant_hash"], True),
             raw_digest(members["artifact_digest"], True), operation(members["artifact_format"], bound), p]
    preimage = framed(parts)
    cursor = len(PREFIX)
    for part in parts:
        size = int.from_bytes(preimage[cursor:cursor+8], "big"); cursor += 8
        require(preimage[cursor:cursor+size] == part and size == len(part), "frame self-check")
        cursor += size
    require(cursor == len(preimage), "frame EOF")
    digest = hashlib.sha256(preimage).digest()
    return {"request_jcs_hex": p.hex(), "preimage_hex": preimage.hex(),
            "fingerprint_hex": digest.hex(), "fingerprint_base64url": b64(digest),
            "fingerprint_raw": list(digest)}


def recover_facts(node, facts, context, overrides):
    bound = limits(overrides)
    require(type(facts) is dict and set(facts) == FACT_FIELDS, "facts shape")
    require(type(context) is dict and set(context) == CONTEXT_FIELDS, "context shape")
    require(type(facts["version"]) is int and facts["version"] == 2 and facts["authorization"] == "not_evaluated", "facts major/marker")
    for name in ("issued_at", "not_before", "expires_at", "proof_issued_at"):
        require(type(facts[name]) is int, "facts integer type")
    require(facts["issued_at"] < facts["expires_at"] and facts["not_before"] < facts["expires_at"], "native coherent times")
    # RF-8 names native integral/coherent times. Recovery encodes none of these times.
    # Ingestion separately bounds every integer before its signed-64-bit encoding.
    for name in ("issuer", "grant_id", "matched_audience", "proof_id"):
        identifier(facts[name], bound)
    for name in ("issuer_key_fingerprint", "holder_thumbprint", "grant_hash", "request_hash", "artifact_digest"):
        raw_digest(facts[name], name in {"grant_hash", "artifact_digest"})
    identifier(context["authority_scope"], bound);identifier(context["caller_identity"], bound)
    members = {key: facts[key] for key in ("invocation_id", "grant_hash", "artifact_digest", "artifact_format", "operation")}
    members.update(context)
    expected = recover_members(node, members, overrides)
    require(hashlib.sha256(REQUEST + bytes.fromhex(expected["request_jcs_hex"])).digest() == raw_digest(facts["request_hash"]), "facts request binding")
    return expected


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def jwk(raw):
    return {"kty": "OKP", "crv": "Ed25519", "x": b64(raw)}


def thumb(node, raw):
    return hashlib.sha256(node.encode(jwk(raw))).digest()


def strict_signature(message, signature, raw_key):
    require(len(signature) == 64 and len(raw_key) == 32, "signature widths")
    prime = 2**255 - 19
    order = 2**252 + 27742317777372353535851937790883648493
    d = -121665 * pow(121666, -1, prime) % prime
    def point(encoded):
        number = int.from_bytes(encoded, "little"); y = number & ((1 << 255) - 1)
        require(y < prime and not (y in (1, prime-1) and number >> 255), "canonical point")
        squared = (y*y-1) * pow(d*y*y+1, -1, prime) % prime
        x = pow(squared, (prime+3)//8, prime)
        if x*x % prime != squared: x = x * pow(2, (prime-1)//4, prime) % prime
        require(x*x % prime == squared, "point membership")
        if x % 2 != number >> 255: x = -x % prime
        a,b = x,y
        for _ in range(3):
            cross = d*a*a*b*b % prime
            a,b = 2*a*b * pow(1+cross, -1, prime) % prime, (b*b+a*a)*pow(1-cross, -1, prime)%prime
        require((a,b) != (0,1), "small-order point")
    point(raw_key);point(signature[:32])
    require(int.from_bytes(signature[32:], "little") < order, "scalar range")
    Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, message)


def compact(node, header, payload, key):
    message = (b64(node.encode(header)) + "." + b64(node.encode(payload))).encode()
    return message.decode() + "." + b64(key.sign(message))


def parse_compact(text):
    require(type(text) is str and len(text.encode()) <= 65536, "compact bound")
    parts = text.split(".");require(len(parts) == 3 and all(0 < len(p) <= 32768 for p in parts), "compact segments")
    header, payload, signature = (un64(p) for p in parts)
    require(len(header) <= 24576 and len(payload) <= 24576, "decoded segments")
    return json.loads(header), json.loads(payload), signature, ".".join(parts[:2]).encode()


def verify_arrival(node, arrival):
    e = arrival["expected"];bound = limits({})
    gh,g,gs,gm = parse_compact(arrival["grant_compact"])
    ph,p,ps,pm = parse_compact(arrival["proof_compact"])
    require(gh == {"alg":"EdDSA", "typ":"ba+cap", "kid":e["trusted_issuer"]["key_id"]}, "grant header")
    require(set(g) == {"v","iss","jti","aud","iat","nbf","exp","cnf","operations"} and type(g["v"]) is int and g["v"] == 2, "grant claims")
    strict_signature(gm, gs, un64(e["trusted_issuer"]["public_key"]))
    require(g["iss"] == e["issuer"] and e["audience"] in g["aud"], "grant expected identities")
    for name in ("iss", "jti"):identifier(g[name],bound)
    for value in g["aud"]:identifier(value,bound)
    require(all(type(g[k]) is int and abs(g[k]) <= MAX_INT for k in ("iat","nbf","exp")), "grant times")
    now,skew,age = e["evaluation_time"],e["clock_skew"],e["proof_max_age"]
    require(type(now) is int and type(skew) is int and 0 <= skew <= 60 and type(age) is int and 1 <= age <= 300, "expected time")
    require(g["iat"] < g["exp"] and g["nbf"] < g["exp"] and g["iat"] <= now+skew and g["nbf"] <= now+skew and g["exp"] > now-skew, "grant window")
    require(set(ph) == {"alg","typ","jwk"} and ph["alg"] == "EdDSA" and ph["typ"] == "ba+artifact-proof", "proof header")
    require(set(ph["jwk"]) == {"kty","crv","x"} and ph["jwk"]["kty"] == "OKP" and ph["jwk"]["crv"] == "Ed25519", "holder JWK")
    holder = un64(ph["jwk"]["x"]);strict_signature(pm,ps,holder)
    require(set(p) == {"v","jti","iat","ba_inv","ba_op","ath","ba_req","ba_art","ba_art_f"} | ({"nonce"} if e["nonce"] is not None else set()), "proof claims")
    require(type(p["v"]) is int and p["v"] == 2 and type(p["iat"]) is int and abs(p["iat"]) <= MAX_INT, "proof major/time")
    require(now-age-skew <= p["iat"] <= now+skew, "proof window")
    require(p.get("nonce") == e["nonce"] and (e["nonce"] is None or 0 < len(text_bytes(e["nonce"])) <= 512), "nonce binding")
    identifier(p["jti"],bound);operation(p["ba_op"],bound);operation(p["ba_art_f"],bound)
    require(UUID.fullmatch(p["ba_inv"]), "invocation grammar")
    require(p["ba_inv"] == e["invocation_id"] and p["ba_op"] == e["operation"], "invocation/operation")
    require(raw_digest(p["ath"]) == hashlib.sha256(arrival["grant_compact"].encode()).digest(), "grant binding")
    request = hashlib.sha256(REQUEST + request_material(node,e["operation"],e["cast_arguments"],bound)).digest()
    require(raw_digest(p["ba_req"]) == request, "request binding")
    require(set(g["cnf"]) == {"jkt"} and raw_digest(g["cnf"]["jkt"]) == thumb(node,holder), "holder binding")
    names = [op["name"] for op in g["operations"]];require(len(names) == len(set(names)), "unique operations")
    matching = [op for op in g["operations"] if op["name"] == e["operation"]]
    require(len(matching) == 1 and matching[0]["selectors"] == [{"kind":"all"}], "generated all-selector contract")
    artifact_bytes = base64.urlsafe_b64decode(arrival["artifact_base64url"] + "="*(-len(arrival["artifact_base64url"])%4))
    require(0 < len(artifact_bytes) <= 1073741824, "artifact length")
    actual_artifact = hashlib.sha256(ARTIFACT + artifact_bytes).digest()
    require(raw_digest(p["ba_art"],True) == raw_digest(e["artifact_digest"],True) == actual_artifact and p["ba_art_f"] == e["artifact_format"], "artifact binding")
    facts = dict(version=2, issuer=g["iss"], grant_id=g["jti"],
                 issuer_key_fingerprint=b64(thumb(node,un64(e["trusted_issuer"]["public_key"]))),
                 holder_thumbprint=b64(thumb(node,holder)), matched_audience=e["audience"],
                 issued_at=g["iat"], not_before=g["nbf"], expires_at=g["exp"],
                 authorization="not_evaluated", proof_id=p["jti"], invocation_id=p["ba_inv"],
                 operation=p["ba_op"], grant_hash=p["ath"], request_hash=p["ba_req"],
                 proof_issued_at=p["iat"], artifact_digest=p["ba_art"], artifact_format=p["ba_art_f"])
    require(set(facts) == FACT_FIELDS and len(facts) == 18, "facts field count")
    return facts


def bounded_metadata(value):
    try:
        validate_tree(value, limits({}))
        return True
    except (ValueError, TypeError, UnicodeError):
        return False


def portable_case_metadata(case):
    result=copy.deepcopy(case)
    mutations=[]
    def recipe(path,kind,value):
        mutations.append(dict(path=path,kind=kind,value=value))
        return None if kind in {"integer_decimal","float_lexeme"} else "programmatic-value"
    def visit(value,path):
        if type(value) is int and abs(value)>MAX_INT:
            return recipe(path,"integer_decimal",str(value))
        if type(value) is float and (not math.isfinite(value) or abs(value)>MAX_INT):
            return recipe(path,"float_lexeme",repr(value))
        if type(value) is str:
            try:raw=value.encode("utf-8")
            except UnicodeError:
                return recipe(path,"string_code_points",[ord(c) for c in value])
            if len(raw)>MAXIMA["string_bytes"]:
                return recipe(path,"utf8_hex_chunks",[raw[i:i+2048].hex() for i in range(0,len(raw),2048)])
            return value
        if type(value) is list:
            return [visit(member,path+[index]) for index,member in enumerate(value)]
        if type(value) is dict:
            return {key:visit(member,path+[key]) for key,member in value.items()}
        return value
    for field in ("members","context","facts_overrides","bounds"):
        if field in result:result[field]=visit(result[field],[field])
    if mutations:result["programmatic_mutations"]=mutations
    require(bounded_metadata(result),"case metadata must pass the bounded JSON reader")
    return result


def main():
    require(not OUT.exists(), "digest corpus already exists; refuse regeneration")
    node = NodeJcs()
    require(node.encode({"2":1,"10":2}) == b'{"10":2,"2":1}', "numeric-key ordering control")
    require(node.encode(["float", -0.0]) == b'["float",0]', "ECMAScript signed-zero control")
    issuer,holder = Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    bound = limits({});grant_payload = dict(v=2,iss="urn:issuer",jti="grant-1",aud=["urn:receiver:a","urn:receiver:b"],iat=900,nbf=900,exp=2000,
        cnf={"jkt":b64(thumb(node,public(holder)))},operations=[{"name":n,"selectors":[{"kind":"all"}]} for n in ("process","reconcile")])
    grant_header={"alg":"EdDSA","typ":"ba+cap","kid":"issuer-key"}
    grant=compact(node,grant_header,grant_payload,issuer)
    base=dict(expected=dict(trusted_issuer={"key_id":"issuer-key","public_key":b64(public(issuer))},issuer="urn:issuer",audience="urn:receiver:a",
        invocation_id="ab73d6ad-c465-449a-a0ba-acd79bab6231",operation="process",cast_arguments={"amount":3},
        artifact_digest="",artifact_format="tool-call-json",evaluation_time=1000,clock_skew=0,proof_max_age=300,nonce=None),grant_compact=grant)
    arrivals={};cases=[];relations=[]
    def arrival(name, *, arguments=MISSING, operation_name="process", artifact_bytes=b"received work", format_name="tool-call-json", invocation=None, audience="urn:receiver:a", proof_id="proof-1", proof_iat=1000, nonce=None, grant_wire=None, evaluation_time=1000, clock_skew=0):
        value=copy.deepcopy(base);e=value["expected"]
        e.update(cast_arguments={"amount":3} if arguments is MISSING else arguments,operation=operation_name,audience=audience,artifact_format=format_name,
                 artifact_digest=b64(hashlib.sha256(ARTIFACT+artifact_bytes).digest()),nonce=nonce,evaluation_time=evaluation_time,clock_skew=clock_skew)
        if invocation:e["invocation_id"]=invocation
        if grant_wire:value["grant_compact"]=grant_wire
        payload=dict(v=2,jti=proof_id,iat=proof_iat,ba_inv=e["invocation_id"],ba_op=e["operation"],ath=b64(hashlib.sha256(value["grant_compact"].encode()).digest()),
                     ba_req=b64(hashlib.sha256(REQUEST+request_material(node,e["operation"],e["cast_arguments"],bound)).digest()),ba_art=e["artifact_digest"],ba_art_f=e["artifact_format"])
        if nonce is not None:payload["nonce"]=nonce
        value.update(proof_compact=compact(node,{"alg":"EdDSA","typ":"ba+artifact-proof","jwk":jwk(public(holder))},payload,holder),artifact_base64url=b64(artifact_bytes))
        value["facts"]=verify_arrival(node,value)
        arrivals[name]=value
        return name
    baseline=arrival("base")
    def valid(name, arrival_id=baseline, scope="urn:authority:shared", caller="urn:caller:stable", overrides=None):
        value=arrivals[arrival_id];e=value["expected"];facts=verify_arrival(node,value)
        members=dict(authority_scope=scope,caller_identity=caller,invocation_id=e["invocation_id"],grant_hash=b64(hashlib.sha256(value["grant_compact"].encode()).digest()),
                     artifact_digest=e["artifact_digest"],artifact_format=e["artifact_format"],operation=e["operation"],cast_arguments=copy.deepcopy(e["cast_arguments"]))
        context={k:members[k] for k in CONTEXT_FIELDS};expected=recover_members(node,members,overrides or {})
        require(expected == recover_facts(node,facts,context,overrides or {}), "service/facts equality")
        case=dict(id=name,arrival_id=arrival_id,surface="both",members=members,context=context,bounds=overrides or {},expected={"members":"valid","facts":"valid",**expected})
        cases.append(case);return case
    root=valid("base")
    valid("scope-change",scope="urn:authority:other");valid("caller-change",caller="urn:caller:other")
    for field,kwargs in [("invocation",{"invocation":"cb73d6ad-c465-449a-a0ba-acd79bab6231"}),
                         ("artifact",{"artifact_bytes":b"received Work"}), ("format",{"format_name":"tool-call-binary"}),
                         ("operation",{"operation_name":"reconcile"}), ("arguments",{"arguments":{"amount":4}})]:
        valid(field+"-change",arrival(field+"-arrival",**kwargs))
    reissued=copy.deepcopy(grant_payload);reissued["jti"]="grant-2"
    valid("grant-change",arrival("reissued-grant",grant_wire=compact(node,grant_header,reissued,issuer)))
    for case in cases[1:]:require(case["expected"]["fingerprint_hex"] != root["expected"]["fingerprint_hex"], "member sensitivity");relations.append({"left":"base","right":case["id"],"relation":"different"})
    for name,kwargs in [("proof-id",{"proof_id":"proof-resigned"}),("proof-time",{"proof_iat":999}),
                        ("proof-nonce",{"nonce":"fresh-challenge"}),("audience",{"audience":"urn:receiver:b"})]:
        case=valid(name,arrival(name+"-arrival",**kwargs));require(case["expected"] == root["expected"], "excluded field invariance")
        relations.append({"left":"base","right":name,"relation":"equal"})
    for name,args in [("null",None),("integer-zero",0),("float-zero",0.0),("integer",3),("integral-float",3.0),("negative-zero",-0.0),("positive-zero",0.0),
                      ("object-za",{"z":3.0,"a":-0.0}),("object-az",{"a":0.0,"z":3.0}),
                      ("utf16-order",{"\ue000":1,"\U00010000":2,"10":3.0,"2":-0.0}),
                      ("ecmascript-small",[1e-7,1e-6,0.00000123,1.23456789012345]),
                      ("empty-array",[]),("empty-object",{}),("boolean",True),("string","é\x00text")]:
        valid(name,arrival(name+"-arrival",arguments=args))
    negative_grant=copy.deepcopy(grant_payload);negative_grant.update(iat=-20,nbf=-30,exp=20)
    valid("negative-facts-times",arrival("negative-time-arrival",grant_wire=compact(node,grant_header,negative_grant,issuer),proof_iat=0,evaluation_time=0))
    by_id={case["id"]:case for case in cases}
    for left,right,relation in [("integer","integral-float","different"),("negative-zero","positive-zero","equal"),("object-za","object-az","equal")]:
        require((by_id[left]["expected"]["fingerprint_hex"] == by_id[right]["expected"]["fingerprint_hex"]) == (relation=="equal"), "numeric/order relation")
        relations.append(dict(left=left,right=right,relation=relation))
    for name,scope,caller in [("identifier-512","s"*512,"c"*512),("identifier-nul","opaque\x00scope","opaque\x00caller"),
                              ("concat-ab-c","ab","c"),("concat-a-bc","a","bc"),("nul-left","a\x00","b"),("nul-right","a","\x00b")]:
        valid(name,scope=scope,caller=caller)
    for left,right in [("concat-ab-c","concat-a-bc"),("nul-left","nul-right")]:
        lookup={case["id"]:case for case in cases};require(lookup[left]["expected"]["fingerprint_hex"] != lookup[right]["expected"]["fingerprint_hex"], "framing ambiguity")
        relations.append(dict(left=left,right=right,relation="different"))
    def refusal(name, *, member_changes=None, fact_changes=None, context_changes=None, overrides=None, remove_member=None, remove_fact=None, runtime_argument=None):
        m=copy.deepcopy(root["members"]);f=copy.deepcopy(arrivals[baseline]["facts"]);c=copy.deepcopy(root["context"])
        m.update(member_changes or {});f.update(fact_changes or {});c.update(context_changes or {})
        if remove_member:m.pop(remove_member)
        if remove_fact:f.pop(remove_fact)
        public_case=dict(id=name,arrival_id=baseline,surface="both",members=copy.deepcopy(m),facts_overrides=fact_changes or {},context=copy.deepcopy(c),bounds=overrides or {})
        if remove_member:public_case["remove_member"]=remove_member
        if remove_fact:public_case["remove_fact"]=remove_fact
        if runtime_argument:
            public_case["runtime_argument"]=runtime_argument
            argument=float(runtime_argument["float_lexeme"])
            m["cast_arguments"]=argument;c["cast_arguments"]=argument
        outcomes={}
        for surface,call in (("members",lambda:recover_members(node,m,overrides or {})),("facts",lambda:recover_facts(node,f,c,overrides or {}))):
            try:outcomes[surface]={"verdict":"valid","material":call()}
            except (ValueError,TypeError,UnicodeError):outcomes[surface]={"verdict":"invalid","evidence":"independent input predicate"}
        require(any(v["verdict"] != "valid" for v in outcomes.values()), "refusal case requires distinguishing predicate")
        public_case["expected"]=outcomes;cases.append(public_case)
    for field in ("authority_scope","caller_identity"):
        for suffix,value in (("empty",""),("513","x"*513),("uri","tenant:a b"),("surrogate","\ud800"),("type",7)):
            refusal(field+"-"+suffix,member_changes={field:value},context_changes={field:value})
    for field in ("grant_hash","artifact_digest"):
        for width in (0,31,32,33):refusal(field+"-width-"+str(width),member_changes={field:b64(bytes(width))})
    for field,value in (("operation",""),("operation","é"),("operation","o"*129),("artifact_format","f"*129),("artifact_format",""),("artifact_format","é"),("invocation_id","INVALID"),("invocation_id",base["expected"]["invocation_id"].upper())):
        refusal(field+"-malformed-"+str(len(cases)),member_changes={field:value})
    refusal("extra-member",member_changes={"extra":True})
    for field in sorted(MEMBER_FIELDS):refusal("missing-member-"+field,remove_member=field)
    for field,value in (("version",1),("version",True),("authorization","allowed"),("issued_at",2000),("not_before",2000),("expires_at",900),("proof_issued_at",1.5),("issuer","bad:uri space"),("proof_id",""),("extra",True)):
        refusal("facts-"+field+"-"+str(len(cases)),fact_changes={field:value})
    for field in ("issuer_key_fingerprint","holder_thumbprint","grant_hash","request_hash","artifact_digest"):
        for width in (31,33):refusal("facts-"+field+"-width-"+str(width),fact_changes={field:b64(b"x"*width)})
    refusal("missing-facts-proof-id",remove_fact="proof_id")
    refusal("facts-request-mismatch",context_changes={"cast_arguments":{"amount":4}})
    refusal("extra-context",context_changes={"extra":True})
    for label,value in (("nan","nan"),("positive-infinity","inf"),("negative-infinity","-inf")):
        refusal("argument-"+label,runtime_argument={"float_lexeme":value})
    for value in (MAX_INT+1,-MAX_INT-1):refusal("integer-magnitude-"+str(value),member_changes={"cast_arguments":value},context_changes={"cast_arguments":value})
    for value in (float(MAX_INT+1),float(-MAX_INT-1)):refusal("float-magnitude-"+str(len(cases)),member_changes={"cast_arguments":value},context_changes={"cast_arguments":value})
    refusal("argument-string-over",member_changes={"cast_arguments":"x"*8193},context_changes={"cast_arguments":"x"*8193})
    for key,value in (("unknown",1),("identifier_bytes",0),("identifier_bytes",513),("digest_bytes",31),("jcs_bytes",0),("depth",1),("total_nodes",1),("operation_bytes",13)):
        refusal("bounds-"+key+"-"+str(value),overrides={key:value})
    exact_p=len(bytes.fromhex(root["expected"]["request_jcs_hex"]))
    valid("jcs-exact",overrides={"jcs_bytes":exact_p})
    refusal("jcs-one-under",overrides={"jcs_bytes":exact_p-1})
    valid("identifier-exact",scope="s"*32,caller="c"*32,overrides={"identifier_bytes":32})
    refusal("identifier-tightened",member_changes={"authority_scope":"s"*32},context_changes={"authority_scope":"s"*32},overrides={"identifier_bytes":31})
    valid("facts-time-tightened",overrides={"integer_magnitude":7})
    for name in ("null", "integer-zero", "float-zero"):
        tight_id = name + "-tightened"
        valid(tight_id, arrival_id=name+"-arrival", overrides={"integer_magnitude":1})
        relations.append(dict(left=name,right=tight_id,relation="equal"))
    skew_grant=copy.deepcopy(grant_payload);skew_grant.update(iat=900,nbf=910,exp=1000)
    skew_wire=compact(node,grant_header,skew_grant,issuer)
    for name,instant in (("inside",990),("after-expiration",1003),("before-grant",690)):
        name="skew-"+name
        aid=arrival(name+"-arrival",arguments=0,proof_iat=instant,evaluation_time=995,
                    clock_skew=10,grant_wire=skew_wire)
        valid(name,arrival_id=aid)
        valid(name+"-tightened",arrival_id=aid,overrides={"integer_magnitude":1})
        relations.append(dict(left=name,right=name+"-tightened",relation="equal"))
    for name in ("skew-after-expiration","skew-before-grant"):
        relations.append(dict(left="skew-inside",right=name,relation="equal"))
    reverse_grant=copy.deepcopy(skew_grant);reverse_grant["iat"]=920
    aid=arrival("issued-after-not-before-arrival",arguments=0,proof_iat=990,evaluation_time=995,
                clock_skew=10,grant_wire=compact(node,grant_header,reverse_grant,issuer))
    valid("issued-after-not-before",arrival_id=aid)
    valid("issued-after-not-before-tightened",arrival_id=aid,overrides={"integer_magnitude":1})
    relations.append(dict(left="issued-after-not-before",right="issued-after-not-before-tightened",relation="equal"))
    # Duplicate names are raw boundary data, never represented by a dict that erases them.
    for name,raw in (("duplicate-name",b'{"x":1,"x":2}'),("duplicate-escaped-name",b'{"x":1,"\\u0078":2}')):
        def reject_duplicates(pairs):
            out={}
            for k,v in pairs:require(k not in out,"duplicate JSON name");out[k]=v
            return out
        try:json.loads(raw,object_pairs_hook=reject_duplicates)
        except ValueError:pass
        else:raise ValueError("duplicate control survived")
        cases.append(dict(id=name,surface="json_boundary_before_recovery",raw_json_base64url=b64(raw),expected={"verdict":"invalid","evidence":"actual independent duplicate-rejecting JSON parse"}))
    # Every arrival was verified on construction; re-verify all final serialized public inputs.
    for value in arrivals.values():
        wire=json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(",",":"))
        decoded=json.loads(wire)
        require(json.dumps(decoded["expected"]["cast_arguments"]) == json.dumps(value["expected"]["cast_arguments"]), "input numeric/order round trip")
        require(verify_arrival(node,decoded) == value["facts"], "serialized arrival signature/context re-verification")
    cases.extend(invocation_boundary_cases(node,root,arrivals))
    node.close()
    # Metadata is itself bounded JSON. Malformed/over-bound programmatic values are
    # reconstructed from explicit finite recipes; they never corrupt the loader input.
    cases=[portable_case_metadata(case) for case in cases]
    payloads={"relations.json":relations}
    def split_records(prefix,records):
        batch=[];part=1
        for record in records:
            candidate=batch+[record]
            raw=json.dumps(candidate,ensure_ascii=True,allow_nan=False,separators=(",",":"),sort_keys=False).encode()+b"\n"
            if (len(raw)>60000 or not bounded_metadata(candidate)) and batch:
                payloads[f"{prefix}-{part}.json"]=batch;batch=[record];part+=1
            else:batch=candidate
        if batch:payloads[f"{prefix}-{part}.json"]=batch
    split_records("arrivals",[dict(id=name,**value) for name,value in arrivals.items()])
    split_records("recovery-cases",cases)
    files=[];encoded={}
    for name,value in payloads.items():
        raw=json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(",",":"),sort_keys=False).encode()+b"\n"
        require(len(raw)<=65536 and bounded_metadata(value),"corpus file byte/tree ceiling")
        encoded[name]=raw;files.append(dict(path=name,sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
    index=dict(profile="bap-detached-artifact-digests",status="independent-reference-bytes",revision=1,
               private_material_tracked=False,arrival_count=len(arrivals),case_count=len(cases),relation_count=len(relations),
               public_key_fingerprints=sorted({b64(thumb_from_facts) for value in arrivals.values() for thumb_from_facts in (un64(value["facts"]["issuer_key_fingerprint"]),un64(value["facts"]["holder_thumbprint"]))}),
               canonicalization="independent Node JSON.stringify scalars with explicit recursive UTF-16 key sorting; numeric tags applied in Python before Node",
               facts_time_policy="RF-8 native integral/coherent times; excluded times and fixed major have no recovery magnitude guard",
               builder_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),files=sorted(files,key=lambda f:f["path"]))
    index_raw=json.dumps(index,ensure_ascii=True,allow_nan=False,separators=(",",":"),sort_keys=False).encode()+b"\n"
    require(len(index_raw)<=65536 and bounded_metadata(index),"index byte/tree ceiling")
    OUT.mkdir(parents=True)
    for name,raw in encoded.items():(OUT/name).write_bytes(raw)
    (OUT/"index.json").write_bytes(index_raw)
    print(json.dumps({"arrival_count":len(arrivals),"case_count":len(cases),"relation_count":len(relations),"file_count":len(files)+1,
                      "index_sha256":hashlib.sha256(index_raw).hexdigest(),"builder_sha256":index["builder_sha256"]},sort_keys=True))


def invocation_boundary_cases(node, baseline, arrivals):
    """The same seven closed malformed cases in fresh and saved-input construction."""
    changes=[('uuid-version-zero','invocation_id','123e4567-e89b-02d3-a456-426614174000'),
             ('uuid-version-six','invocation_id','123e4567-e89b-62d3-a456-426614174000'),
             ('uuid-variant-zero','invocation_id','123e4567-e89b-42d3-0456-426614174000'),
             ('uuid-variant-c','invocation_id','123e4567-e89b-42d3-c456-426614174000')]
    changes += [(field+'-trailing-newline',field,baseline['members'][field]+'\n') for field in ('invocation_id','operation','artifact_format')]
    cases=[]
    for name,field,value in changes:
        members=copy.deepcopy(baseline['members']);members[field]=value
        context=copy.deepcopy(baseline['context']);facts=copy.deepcopy(arrivals[baseline['arrival_id']]['facts']);facts[field]=value
        outcomes={}
        for surface,call in [('members',lambda:recover_members(node,members,{})),('facts',lambda:recover_facts(node,facts,context,{}))]:
            try:call()
            except ValueError:outcomes[surface]={'verdict':'invalid','evidence':'independent invocation/operation grammar'}
            else:raise ValueError('malformed '+name+' accepted by '+surface)
        cases.append(dict(id='boundary-'+name,arrival_id=baseline['arrival_id'],surface='both',members=members,context=context,facts_overrides={field:value},bounds={},expected=outcomes))
    return cases


def extend_invocation_boundaries():
    """Add independent malformed-value recipes without changing saved arrival/ingestion bytes."""
    index_path=OUT/'index.json';original=index_path.read_bytes()
    require(hashlib.sha256(original).hexdigest()=='160a372af4bcf4c126727ad8d92468b7d519ad88d9709350c9216c303377305f','extension input snapshot')
    index=json.loads(original);saved={entry['path']:(OUT/entry['path']).read_bytes() for entry in index['files']}
    for entry in index['files']:
        require(hashlib.sha256(saved[entry['path']]).hexdigest()==entry['sha256'],'saved file integrity')
    arrivals={row['id']:row for name,raw in saved.items() if name.startswith('arrivals-') for row in json.loads(raw)}
    baseline=next(row for name,raw in saved.items() if name.startswith('recovery-cases-') for row in json.loads(raw) if row['id']=='base')
    node=NodeJcs()
    for arrival in arrivals.values():require(verify_arrival(node,arrival)==arrival['facts'],'saved real arrival verification')
    cases=invocation_boundary_cases(node,baseline,arrivals)
    node.close()
    raw=json.dumps(cases,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()+b'\n'
    require(len(raw)<=65536 and bounded_metadata(cases),'bounded extension metadata')
    name='recovery-cases-6.json';require(not (OUT/name).exists(),'extension already present')
    index['case_count']+=len(cases)
    index['builder_sha256']=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    index['files'].append(dict(path=name,sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
    wire=json.dumps(index,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()+b'\n'
    require(len(wire)<=65536 and bounded_metadata(index),'bounded extended index')
    (OUT/name).write_bytes(raw);index_path.write_bytes(wire)
    require(all((OUT/name).read_bytes()==raw for name,raw in saved.items()),'all prior data bytes preserved')
    print(json.dumps(dict(index_sha256=hashlib.sha256(wire).hexdigest(),builder_sha256=index['builder_sha256'],arrival_count=index['arrival_count'],case_count=index['case_count'],relation_count=index['relation_count'],file_count=len(index['files'])+1,old_data_files_preserved=len(saved),added_api_expectations=14),sort_keys=True))


if __name__ == "__main__":
    import sys
    if sys.argv[1:]==["--extend-invocation-boundaries"]:extend_invocation_boundaries()
    elif not sys.argv[1:]:main()
    else:raise SystemExit("usage: detached_artifact_digest_reference.py [--extend-invocation-boundaries]")
