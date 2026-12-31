#!/usr/bin/env python3
"""Build and independently check detached-artifact vectors with real ephemeral signing keys.

No verifier implementation is imported. Private keys remain in process memory; only public
material, exact received bytes, digests, and independent verdicts enter the corpus.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'priv/conformance/application-profiles/detached-artifact'
PROFILE = 'bap-application-proof/detached-artifact'
DOMAIN = b'BAP-ARTIFACT-PROOF\x00ARTIFACT\x00'
REQUEST_DOMAIN = b'BAP2-REQUEST\x00'
ZERO = bytes(32)
MAX_ARTIFACT = 1_073_741_824
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
BAD_UUIDS = [("version-zero", "123e4567-e89b-02d3-a456-426614174000"),
             ("version-six", "123e4567-e89b-62d3-a456-426614174000"),
             ("variant-zero", "123e4567-e89b-42d3-0456-426614174000"),
             ("variant-c", "123e4567-e89b-42d3-c456-426614174000")]


def b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def un64(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('encoding')
    raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    if b64(raw) != value:
        raise ValueError('canonical encoding')
    return raw


def canonical(value):
    # These profile cases use ASCII member names and integral numbers. Float algebra is
    # independently certified in the inherited request corpus and the SDK property tests.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def public(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def jwk(raw):
    return {'kty': 'OKP', 'crv': 'Ed25519', 'x': b64(raw)}


def thumb(raw):
    return hashlib.sha256(canonical(jwk(raw))).digest()


def typed(value):
    if value is None:
        return ['null']
    if isinstance(value, bool):
        return ['boolean', value]
    if isinstance(value, int):
        return ['integer', value]
    if isinstance(value, str):
        return ['string', value]
    if isinstance(value, list):
        return ['array', [typed(v) for v in value]]
    if isinstance(value, dict):
        return ['object', {k: typed(v) for k, v in value.items()}]
    raise ValueError('unsupported corpus value')


def request_hash(operation, arguments):
    return hashlib.sha256(REQUEST_DOMAIN + canonical([operation, typed(arguments)])).digest()


def compact(header, payload, key):
    message = (b64(canonical(header)) + '.' + b64(canonical(payload))).encode()
    return message.decode() + '.' + b64(key.sign(message))


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate')
        result[key] = value
    return result


def parse(token, bounds):
    if not isinstance(token, str) or len(token.encode()) > bounds.get('compact_bytes', 65536):
        raise ValueError('compact bound')
    segments = token.split('.')
    if len(segments) != 3 or any(len(s) > bounds.get('encoded_segment_bytes', 32768) for s in segments):
        raise ValueError('segments')
    h, p, sig = map(un64, segments)
    if len(h) > bounds.get('decoded_segment_bytes', 24576) or len(p) > bounds.get('decoded_segment_bytes', 24576) or len(sig) != 64:
        raise ValueError('width')
    return json.loads(h, object_pairs_hook=object_pairs), json.loads(p, object_pairs_hook=object_pairs), sig, '.'.join(segments[:2]).encode()


def identifier(value, limit=512):
    return isinstance(value, str) and 0 < len(value.encode()) <= limit and (':' not in value or not any(c.isspace() for c in value))


def operation(value, bounds):
    return isinstance(value, str) and 0 < len(value) <= bounds.get('operation_bytes', 128) and all(32 <= ord(c) <= 126 for c in value)


def digest(value):
    raw = un64(value)
    if len(raw) != 32 or raw == ZERO:
        raise ValueError('digest')
    return raw


def decode(token, bounds):
    h, p, sig, message = parse(token, bounds)
    if set(h) != {'alg', 'typ', 'jwk'} or h['alg'] != 'EdDSA' or h['typ'] != 'ba+artifact-proof':
        raise ValueError('header')
    key = h['jwk']
    if set(key) != {'kty', 'crv', 'x'} or key['kty'] != 'OKP' or key['crv'] != 'Ed25519' or len(un64(key['x'])) != 32:
        raise ValueError('jwk')
    required = {'v', 'jti', 'iat', 'ba_inv', 'ba_op', 'ath', 'ba_req', 'ba_art', 'ba_art_f'}
    if set(p) not in (required, required | {'nonce'}) or type(p['v']) is not int or p['v'] != 2:
        raise ValueError('closed claims')
    if not identifier(p['jti'], bounds.get('identifier_bytes', 512)) or type(p['iat']) is not int:
        raise ValueError('identity/time')
    if not isinstance(p['ba_inv'], str) or not UUID.fullmatch(p['ba_inv']):
        raise ValueError('invocation')
    if not operation(p['ba_op'], bounds) or not operation(p['ba_art_f'], bounds):
        raise ValueError('operation/format')
    for field in ('ath', 'ba_req'):
        if len(un64(p[field])) != 32:
            raise ValueError('hash width')
    digest(p['ba_art'])
    if 'nonce' in p and (not isinstance(p['nonce'], str) or not 0 < len(p['nonce'].encode()) <= bounds.get('nonce_bytes', 512)):
        raise ValueError('nonce')
    return h, p, sig, message


def verify(case, profile):
    bounds = case.get('bounds', {})
    e = {**profile['expected'], **case.get('expected_overrides', {})}
    if not operation(e['artifact_format'], bounds) or not operation(e['operation'], bounds):
        raise ValueError('expected operation')
    digest(e['artifact_digest'])
    if not identifier(e['issuer']) or not identifier(e['audience']):
        raise ValueError('expected identity')
    skew, age, now = e['clock_skew'], e['proof_max_age'], e['evaluation_time']
    if type(skew) is not int or not 0 <= skew <= 60 or type(age) is not int or not 0 < age <= 300 or type(now) is not int:
        raise ValueError('expected time')
    grant = case.get('grant_compact', profile['grant_compact'])
    gh, gp, gs, gm = parse(grant, bounds)
    if gh != {'alg': 'EdDSA', 'kid': profile['issuer']['key_id'], 'typ': 'ba+cap'}:
        raise ValueError('grant header')
    if set(gp) != {'v','iss','aud','jti','iat','nbf','exp','cnf','operations'} or gp['v'] != 2:
        raise ValueError('grant shape')
    if gp['iss'] != e['issuer'] or e['audience'] not in gp['aud'] or not (gp['iat'] < gp['exp'] and gp['nbf'] < gp['exp']):
        raise ValueError('grant identity')
    if gp['iat'] > now + skew or gp['nbf'] > now + skew or gp['exp'] <= now - skew:
        raise ValueError('grant window')
    Ed25519PublicKey.from_public_bytes(un64(profile['issuer']['public_key'])).verify(gs, gm)
    h, p, sig, message = decode(case['compact'], bounds)
    holder = un64(h['jwk']['x'])
    if gp['cnf'] != {'jkt': b64(thumb(holder))} or p['ath'] != b64(hashlib.sha256(grant.encode()).digest()):
        raise ValueError('holder/grant')
    for claim, expected_field in [('ba_inv','invocation_id'),('ba_op','operation'),('ba_art','artifact_digest'),('ba_art_f','artifact_format')]:
        if p[claim] != e[expected_field]:
            raise ValueError('binding')
    if p['ba_req'] != b64(request_hash(e['operation'],e['cast_arguments'])):
        raise ValueError('request')
    if not now - age - skew <= p['iat'] <= now + skew:
        raise ValueError('proof age')
    if p.get('nonce') != e['nonce']:
        raise ValueError('nonce expectation')
    matches = [o for o in gp['operations'] if o['name'] == e['operation']]
    if len(matches) != 1:
        raise ValueError('operation membership')
    for selector in matches[0]['selectors']:
        if selector['kind'] == 'all':
            continue
        actual = e['cast_arguments']
        for part in selector['path']:
            actual = actual[part]
        if selector['kind'] != 'equals' or typed(actual) != typed(selector['value']):
            raise ValueError('selector')
    Ed25519PublicKey.from_public_bytes(holder).verify(sig, message)


def verdict(fn):
    try:
        fn()
        return 'valid'
    except (ValueError, KeyError, TypeError, InvalidSignature, UnicodeError):
        return 'invalid'



def native_public(key):
    if isinstance(key, Ed25519PrivateKey):
        return public(key), jwk(public(key))
    point=key.public_key().public_numbers()
    raw=key.public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint)
    return raw, dict(kty='EC',crv='P-256',x=b64(point.x.to_bytes(32,'big')),y=b64(point.y.to_bytes(32,'big')))


def native_compact(header,payload,key):
    message=(b64(canonical(header))+'.'+b64(canonical(payload))).encode()
    if isinstance(key,Ed25519PrivateKey): signature=key.sign(message)
    else:
        r,s=decode_dss_signature(key.sign(message,ec.ECDSA(hashes.SHA256())))
        signature=r.to_bytes(32,'big')+min(s,P256_ORDER-s).to_bytes(32,'big')
    token=message.decode()+'.'+b64(signature)
    native_signature(token,native_public(key)[0],header['alg'])
    return token


def native_signature(token,raw,algorithm):
    _,_,signature,message=parse(token,{})
    if algorithm=='EdDSA':Ed25519PublicKey.from_public_bytes(raw).verify(signature,message)
    else:
        r,s=int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big')
        assert 0<r<P256_ORDER and 0<s<=P256_ORDER//2
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),raw).verify(encode_dss_signature(r,s),message,ec.ECDSA(hashes.SHA256()))


def native_decode(token,major,surface):
    """Independent closed baseline+targeted grammar predicates for these regression rows."""
    h,p,_,_=parse(token,{})
    algorithm='ES256' if major==3 else 'EdDSA'
    if h.get('alg')!=algorithm or type(p.get('v')) is not int or p['v']!=major:raise ValueError('suite/version')
    if surface=='grant':
        if set(h)!={'alg','typ','kid'} or h['typ']!='ba+cap' or not isinstance(h['kid'],str) or not re.fullmatch(r'[A-Za-z0-9._~-]{1,128}',h['kid']):raise ValueError('kid')
        if set(p)!={'v','iss','aud','jti','iat','nbf','exp','cnf','operations'}:raise ValueError('grant members')
        if not p['operations'] or any(set(o)!={'name','selectors'} or not operation(o['name'],{}) for o in p['operations']):raise ValueError('grant operation')
    else:
        if set(h)!={'alg','typ','jwk'} or h['typ']!='dpop+jwt':raise ValueError('proof header')
        key=h['jwk']
        if major==3:
            if set(key)!={'kty','crv','x','y'} or key['kty']!='EC' or key['crv']!='P-256':raise ValueError('EC JWK')
            coordinates=un64(key['x'])+un64(key['y'])
            if len(coordinates)!=64:raise ValueError('EC width')
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),b'\x04'+coordinates)
        elif set(key)!={'kty','crv','x'} or key['kty']!='OKP' or key['crv']!='Ed25519' or len(un64(key['x']))!=32:raise ValueError('Ed JWK')
        if set(p)!={'v','jti','iat','htm','htu','ba_inv','ba_op','ath','ba_req'}:raise ValueError('proof members')
        if not isinstance(p['ba_inv'],str) or not UUID.fullmatch(p['ba_inv']):raise ValueError('invocation')
        if not operation(p['ba_op'],{}):raise ValueError('proof operation')
        if not isinstance(p['htm'],str) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}",p['htm']):raise ValueError('method')
        for k in ('ath','ba_req'):
            if len(un64(p[k]))!=32:raise ValueError('hash')
    return h,p


def native_verify(case,profile):
    major=profile['major'];surface=case['surface'];credentials=profile['credentials']
    grant=case['compact'] if surface=='grant' else credentials['grant']
    proof=case.get('proof_compact',credentials['proof']) if surface=='grant' else case['compact']
    gh,gp=native_decode(grant,major,'grant');ph,pp=native_decode(proof,major,'proof')
    e=profile['expected'];issuer=profile['issuer']
    if gh['kid']!=issuer['key_id'] or gp['iss']!=e['issuer'] or e['audience'] not in gp['aud']:raise ValueError('grant context')
    if not gp['iat']<=e['evaluation_time']<gp['exp'] or gp['nbf']>e['evaluation_time']:raise ValueError('window')
    if pp['ba_inv']!=e['invocation_id'] or pp['ba_op']!=e['operation'] or pp['htm']!=e['method'] or pp['htu']!=e['target_uri']:raise ValueError('proof context')
    if pp['ath']!=b64(hashlib.sha256(grant.encode()).digest()):raise ValueError('grant binding')
    if pp['ba_req']!=b64(hashlib.sha256(('BAP'+str(major)+'-REQUEST\x00').encode()+canonical([e['operation'],typed(e['cast_arguments'])])).digest()):raise ValueError('request')
    if not any(o['name']==e['operation'] and o['selectors']==[{'kind':'all'}] for o in gp['operations']):raise ValueError('operation membership')
    holder=ph['jwk'];holder_raw=(b'\x04'+un64(holder['x'])+un64(holder['y'])) if major==3 else un64(holder['x'])
    if gp['cnf']!={'jkt':b64(hashlib.sha256(canonical(holder)).digest())}:raise ValueError('holder')
    native_signature(grant,un64(issuer['public_key']),gh['alg']);native_signature(proof,holder_raw,ph['alg'])


def build_native_boundaries():
    profiles=[];cases=[]
    for major in (1,2,3):
        issuer=ec.generate_private_key(ec.SECP256R1()) if major==3 else Ed25519PrivateKey.generate()
        holder=ec.generate_private_key(ec.SECP256R1()) if major==3 else Ed25519PrivateKey.generate()
        issuer_raw,_=native_public(issuer);_,holder_jwk=native_public(holder)
        algorithm='ES256' if major==3 else 'EdDSA'
        gh=dict(alg=algorithm,typ='ba+cap',kid='issuer-boundary')
        gp=dict(v=major,iss='urn:example:issuer',aud=['urn:example:audience'],jti='grant',iat=900,nbf=900,exp=1100,
                cnf={'jkt':b64(hashlib.sha256(canonical(holder_jwk)).digest())},operations=[{'name':'read_record','selectors':[{'kind':'all'}]}])
        grant=native_compact(gh,gp,issuer)
        e=dict(issuer=gp['iss'],audience=gp['aud'][0],evaluation_time=1000,clock_skew=0,method='POST',target_uri='https://example.test/call',
               invocation_id='123e4567-e89b-42d3-a456-426614174000',operation='read_record',cast_arguments={'amount':3},proof_max_age=300,nonce=None)
        ph=dict(alg=algorithm,typ='dpop+jwt',jwk=holder_jwk)
        pp=dict(v=major,jti='proof',iat=1000,htm=e['method'],htu=e['target_uri'],ba_inv=e['invocation_id'],ba_op=e['operation'],
                ath=b64(hashlib.sha256(grant.encode()).digest()),ba_req=b64(hashlib.sha256(('BAP'+str(major)+'-REQUEST\x00').encode()+canonical([e['operation'],typed(e['cast_arguments'])])).digest()))
        proof=native_compact(ph,pp,holder)
        profile=dict(major=major,issuer=dict(key_id=gh['kid'],public_key=b64(issuer_raw)),expected=e,credentials=dict(grant=grant,proof=proof));profiles.append(profile)
        def add(name,surface,token,proof_override=None):
            c=dict(id='major-'+str(major)+'-'+name,major=major,surface=surface,compact=token)
            if proof_override:c['proof_compact']=proof_override
            c['expected']=dict(decode=verdict(lambda:native_decode(token,major,surface)),verify=verdict(lambda:native_verify(c,profile)))
            want='valid' if name.startswith('valid-') else 'invalid'
            assert c['expected']==dict(decode=want,verify=want),(c['id'],c['expected'])
            cases.append(c)
        add('valid-proof','proof',proof);add('valid-grant','grant',grant)
        for name,invocation in BAD_UUIDS:add('proof-uuid-'+name,'proof',native_compact(ph,{**pp,'ba_inv':invocation},holder))
        for field in ('ba_inv','ba_op','htm'):add('proof-'+field+'-newline','proof',native_compact(ph,{**pp,field:pp[field]+'\n'},holder))
        for name,h,p in [('grant-kid-newline',{**gh,'kid':gh['kid']+'\n'},gp),('grant-operation-newline',gh,{**gp,'operations':[{'name':e['operation']+'\n','selectors':[{'kind':'all'}]}]})]:
            changed=native_compact(h,p,issuer)
            bound_proof=native_compact(ph,{**pp,'ath':b64(hashlib.sha256(changed.encode()).digest())},holder)
            add(name,'grant',changed,bound_proof)
    value=dict(purpose='signed-native-boundary-regressions',revision=1,private_material_tracked=False,profiles=profiles,cases=cases)
    raw=canonical(value)+b'\n';assert len(raw)<=65536,len(raw)
    path=OUT.parent/'detached-artifact-boundaries.json';path.write_bytes(raw)
    print('signed-boundaries cases='+str(len(cases))+' valid=6 sha256='+hashlib.sha256(raw).hexdigest()+' bytes='+str(len(raw)))


def check_uuid_boundaries():
    """Real signed decoder regression; never writes or regenerates a corpus."""
    holder = Ed25519PrivateKey.generate()
    header = {'alg':'EdDSA','typ':'ba+artifact-proof','jwk':jwk(public(holder))}
    payload = dict(v=2,jti='proof',iat=1000,ba_inv='123e4567-e89b-42d3-a456-426614174000',
                   ba_op='read_record',ath=b64(bytes(32)),ba_req=b64(bytes(32)),
                   ba_art=b64(hashlib.sha256(DOMAIN+b'artifact').digest()),ba_art_f='example-record')
    assert verdict(lambda:decode(compact(header,payload,holder),{})) == 'valid'
    outcomes = []
    for name, invocation in [('version-zero','123e4567-e89b-02d3-a456-426614174000'),
                             ('version-six','123e4567-e89b-62d3-a456-426614174000'),
                             ('variant-zero','123e4567-e89b-42d3-0456-426614174000'),
                             ('variant-c','123e4567-e89b-42d3-c456-426614174000')]:
        token = compact(header,{**payload,'ba_inv':invocation},holder)
        _,_,signature,message = parse(token,{})
        Ed25519PublicKey.from_public_bytes(public(holder)).verify(signature,message)
        observed = verdict(lambda:decode(token,{}))
        outcomes.append(observed)
        print('UUID_BOUNDARY '+name+' decode='+observed+' signature=valid',flush=True)
    assert outcomes == ['invalid']*4, 'UUID version/variant grammar admitted signed malformed claims'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    issuer, holder = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    issuer_raw, holder_raw = public(issuer), public(holder)
    grant_header = {'alg':'EdDSA','kid':'issuer-artifact','typ':'ba+cap'}
    grant_payload = {'v':2,'iss':'urn:example:issuer','aud':['urn:example:audience'],'jti':'urn:example:grant','iat':0,'nbf':0,'exp':2000,'cnf':{'jkt':b64(thumb(holder_raw))},'operations':[{'name':'read_record','selectors':[{'kind':'equals','path':['record_id'],'value':'record-1'}]}]}
    grant = compact(grant_header, grant_payload, issuer)
    artifact = b'artifact'
    expected = {'issuer':grant_payload['iss'],'audience':grant_payload['aud'][0],'invocation_id':'123e4567-e89b-42d3-a456-426614174000','operation':'read_record','cast_arguments':{'record_id':'record-1'},'artifact_digest':b64(hashlib.sha256(DOMAIN+artifact).digest()),'artifact_format':'example-record','evaluation_time':1000,'clock_skew':0,'proof_max_age':300,'nonce':None}
    profile = {'profile':PROFILE,'issuer':{'key_id':'issuer-artifact','public_key':b64(issuer_raw)},'expected':expected,'grant_compact':grant,'holder_public_key':b64(holder_raw),'artifact_base64':b64(artifact)}
    header={'alg':'EdDSA','typ':'ba+artifact-proof','jwk':jwk(holder_raw)}
    payload={'v':2,'jti':'urn:example:proof','iat':1000,'ba_inv':expected['invocation_id'],'ba_op':expected['operation'],'ath':b64(hashlib.sha256(grant.encode()).digest()),'ba_req':b64(request_hash(expected['operation'],expected['cast_arguments'])),'ba_art':expected['artifact_digest'],'ba_art_f':expected['artifact_format']}
    cases=[]

    def add(name, patch=None, hpatch=None, overrides=None, bounds=None, grant_override=None):
        ph, pp=copy.deepcopy(header),copy.deepcopy(payload)
        if patch: patch(pp)
        if hpatch: hpatch(ph)
        c={'id':name,'compact':compact(ph,pp,holder)}
        if overrides: c['expected_overrides']=overrides
        if bounds: c['bounds']=bounds
        if grant_override: c['grant_compact']=grant_override
        c['expected']={'decode':verdict(lambda:decode(c['compact'],c.get('bounds',{}))),'verify':verdict(lambda:verify(c,profile))}
        cases.append(c)
        return c

    assert add('valid')['expected']=={'decode':'valid','verify':'valid'}
    for name,field,value in [('artifact-byte','artifact_digest',b64(hashlib.sha256(DOMAIN+b'Artifact').digest())),('format','artifact_format','other-format'),('arguments','cast_arguments',{'record_id':'other'}),('audience','audience','urn:example:other'),('issuer','issuer','urn:example:other'),('operation','operation','other-operation'),('invocation','invocation_id','123e4567-e89b-42d3-a456-426614174001'),('zero-context','artifact_digest',b64(ZERO)),('short-context','artifact_digest',b64(bytes(31)))]:
        assert add('expected-'+name,overrides={field:value})['expected']['verify']=='invalid'
    for field in ['ba_art','ba_art_f','ba_req','ath','ba_inv','ba_op','v','jti','iat']:
        add('missing-'+field,patch=lambda pp,f=field:pp.pop(f))
    for field,value in [('ba_art',b64(ZERO)),('ba_art',b64(bytes(31))),('ba_art',b64(bytes(33))),('ba_art',expected['artifact_digest']+'='),('ba_art_f',''),('ba_art_f','x'*129),('ba_art_f','é'),('ba_inv','not-a-uuid'),('v',1),('v',3),('iat',True),('htm','POST'),('htu','https://example.test/'),('extra',True)]:
        add('claim-'+field+'-'+str(len(cases)),patch=lambda pp,f=field,v=value:pp.update({f:v}))
    for name, invocation in BAD_UUIDS:
        assert add('uuid-'+name, patch=lambda pp,v=invocation:pp.update(ba_inv=v))['expected'] == {'decode':'invalid','verify':'invalid'}
    for field in ('ba_inv','ba_art_f','ba_op'):
        assert add(field+'-trailing-newline',patch=lambda pp,f=field:pp.update({f:pp[f]+'\n'}))['expected'] == {'decode':'invalid','verify':'invalid'}
    assert add('zero-proof-and-expected',patch=lambda pp:pp.update(ba_art=b64(ZERO)),overrides={'artifact_digest':b64(ZERO)})['expected'] == {'decode':'invalid','verify':'invalid'}
    alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    original=expected['artifact_digest'];position=alphabet.index(original[-1])
    assert position & 3 == 0
    noncanonical=original[:-1]+alphabet[position|1]
    assert base64.urlsafe_b64decode(noncanonical+'=') == un64(original)
    assert add('artifact-noncanonical-unused-bits',patch=lambda pp:pp.update(ba_art=noncanonical))['expected'] == {'decode':'invalid','verify':'invalid'}
    for typ in ['dpop+jwt','ba+loopback-proof','ba+cap','ba+signed-response','ba+budget-window','ba+role-attestation','ba+content-assertion','ba+chain-anchor','ba+key-transition','ba+artifact-proof-es256']:
        add('type-'+typ,hpatch=lambda ph,t=typ:ph.update(typ=t))
    add('algorithm-none',hpatch=lambda ph:ph.update(alg='none'))
    add('private-jwk',hpatch=lambda ph:ph['jwk'].update(d='not-a-key'))
    add('unknown-header',hpatch=lambda ph:ph.update(extra=True))
    for skew in [0,60]:
        for age in [1,300]:
            context={'clock_skew':skew,'proof_max_age':age}
            for edge,issued in [('lower',1000-age-skew),('upper',1000+skew)]:
                assert add(f'proof-{edge}-{skew}-{age}',patch=lambda pp,v=issued:pp.update(iat=v),overrides=context)['expected']['verify']=='valid'
                outside=issued+(-1 if edge=='lower' else 1)
                assert add(f'proof-{edge}-outside-{skew}-{age}',patch=lambda pp,v=outside:pp.update(iat=v),overrides=context)['expected']['verify']=='invalid'
            for field,inside,outside in [('iat',1000+skew,1001+skew),('nbf',1000+skew,1001+skew),('exp',1000-skew+1,1000-skew)]:
                for state,value in [('edge',inside),('outside',outside)]:
                    gp=copy.deepcopy(grant_payload);gp[field]=value
                    g=compact(grant_header,gp,issuer)
                    c=add(f'grant-{field}-{state}-{skew}-{age}',patch=lambda pp,g=g:pp.update(ath=b64(hashlib.sha256(g.encode()).digest())),overrides=context,grant_override=g)
                    assert c['expected']['verify']==('valid' if state=='edge' else 'invalid')
    assert add('nonce-required',patch=lambda pp:pp.update(nonce='challenge'),overrides={'nonce':'challenge'})['expected']['verify']=='valid'
    add('nonce-missing',overrides={'nonce':'challenge'})
    add('nonce-surplus',patch=lambda pp:pp.update(nonce='challenge'))
    add('nonce-mismatch',patch=lambda pp:pp.update(nonce='challenge'),overrides={'nonce':'different'})
    add('tight-format-bound',bounds={'operation_bytes':11})
    valid_token=cases[0]['compact']
    add('tight-compact-bound',bounds={'compact_bytes':len(valid_token)-1})
    tampered=add('signature-tamper')
    h,p,sg=tampered['compact'].split('.');raw=bytearray(un64(sg));raw[19]^=1
    tampered['compact']='.'.join((h,p,b64(bytes(raw))))
    tampered['expected']['verify']=verdict(lambda:verify(tampered,profile))
    assert tampered['expected']['verify']=='invalid'

    digest_cases=[]
    for name,data,bounds in [('empty',b'',{}),('one',b'x',{}),('baseline',artifact,{}),('tight-exact',artifact,{'artifact_bytes':8}),('tight-over',artifact,{'artifact_bytes':7}),('changed',b'Artifact',{})]:
        limit=bounds.get('artifact_bytes',MAX_ARTIFACT)
        accepted=0<len(data)<=limit
        exp={'verdict':'valid' if accepted else 'invalid'}
        if accepted: exp['digest']=b64(hashlib.sha256(DOMAIN+data).digest())
        digest_cases.append({'id':name,'input':{'artifact_base64':b64(data),'bounds':bounds},'expected':exp})
    assert add('request-binding-only', patch=lambda pp: pp.update(ba_req=b64(hashlib.sha256(b'other-request').digest())))['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    assert add('grant-binding-only', patch=lambda pp: pp.update(ath=b64(hashlib.sha256(b'other-grant').digest())))['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    other_holder = Ed25519PrivateKey.generate()
    other_header = {**header, 'jwk': jwk(public(other_holder))}
    holder_case = {'id': 'holder-binding-only', 'compact': compact(other_header, payload, other_holder)}
    holder_case['expected'] = {'decode': verdict(lambda: decode(holder_case['compact'], {})), 'verify': verdict(lambda: verify(holder_case, profile))}
    assert holder_case['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    cases.append(holder_case)
    expanded_grant = copy.deepcopy(grant_payload)
    expanded_grant['operations'].append({'name': 'write_record', 'selectors': [{'kind': 'equals', 'path': ['record_id'], 'value': 'record-1'}]})
    expanded_compact = compact(grant_header, expanded_grant, issuer)
    operation_case = add('operation-binding-only', patch=lambda pp: pp.update(ath=b64(hashlib.sha256(expanded_compact.encode()).digest()), ba_req=b64(request_hash('write_record', expected['cast_arguments']))), overrides={'operation': 'write_record'}, grant_override=expanded_compact)
    assert operation_case['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    membership_case = add('operation-membership-only', patch=lambda pp: pp.update(ba_op='other_operation', ba_req=b64(request_hash('other_operation', expected['cast_arguments']))), overrides={'operation':'other_operation'})
    assert membership_case['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    mismatched_header = {**grant_header, 'kid': 'different-key-id'}
    mismatched_grant = compact(mismatched_header, grant_payload, issuer)
    key_case = add('issuer-key-id-only', patch=lambda pp: pp.update(ath=b64(hashlib.sha256(mismatched_grant.encode()).digest())), grant_override=mismatched_grant)
    assert key_case['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    denied_arguments = {'record_id': 'other'}
    selector_case = add('selector-denial', patch=lambda pp: pp.update(ba_req=b64(request_hash(expected['operation'], denied_arguments))), overrides={'cast_arguments': denied_arguments})
    assert selector_case['expected'] == {'decode': 'valid', 'verify': 'invalid'}
    for name, header_bytes, payload_bytes in [
        ('duplicate-claim', canonical(header), canonical(payload)[:-1] + b',"ba_art":' + canonical(payload['ba_art']) + b'}'),
        ('duplicate-escaped-claim', canonical(header), canonical(payload)[:-1] + b',"b' + bytes([92]) + b'u0061_art":' + canonical(payload['ba_art']) + b'}'),
        ('duplicate-header', canonical(header)[:-1] + b',"typ":"ba+artifact-proof"}', canonical(payload)),
    ]:
        message = (b64(header_bytes) + '.' + b64(payload_bytes)).encode()
        case = {'id': name, 'compact': message.decode() + '.' + b64(holder.sign(message))}
        case['expected'] = {'decode': verdict(lambda: decode(case['compact'], {})), 'verify': verdict(lambda: verify(case, profile))}
        assert case['expected'] == {'decode': 'invalid', 'verify': 'invalid'}
        cases.append(case)
    files={'profile.json':profile,'proof-cases.json':cases[:55],'proof-edge-cases.json':cases[55:],'digest-cases.json':digest_cases}
    index={'profile':PROFILE,'revision':1,'private_material_tracked':False,'proof_cases':len(cases),'digest_cases':len(digest_cases),'public_key_fingerprints':sorted([b64(thumb(issuer_raw)),b64(thumb(holder_raw)),b64(thumb(public(other_holder)))]),'files':[]}
    for name,value in files.items():
        data=canonical(value)+b'\n'
        assert len(data) <= 65536, (name, len(data))
        (OUT/name).write_bytes(data)
        index['files'].append({'path':name,'sha256':hashlib.sha256(data).hexdigest()})
    raw=canonical(index)+b'\n';(OUT/'index.json').write_bytes(raw)
    build_native_boundaries()
    if OUT.resolve() == (ROOT / 'priv/conformance/application-profiles/detached-artifact').resolve():
        from refresh_artifact_fixture_allowlist import refresh
        refresh(ROOT)
    print('detached-artifact corpus: proofs='+str(len(cases))+' digests='+str(len(digest_cases))+' index_sha256='+hashlib.sha256(raw).hexdigest())


if __name__=='__main__':
    import sys
    if sys.argv[1:] == ['--check-uuid']:
        check_uuid_boundaries()
    elif sys.argv[1:] == ['--digests'] or len(sys.argv)==4 and sys.argv[1:3]==['--digests','--output']:
        import detached_artifact_digest_reference
        if len(sys.argv)==4:detached_artifact_digest_reference.OUT=Path(sys.argv[3]).resolve()
        detached_artifact_digest_reference.main()
    elif sys.argv[1:2] == ['--ingestion']:
        import build_detached_artifact_ingestion_corpus
        build_detached_artifact_ingestion_corpus.main(sys.argv[2:])
    elif not sys.argv[1:]:
        main()
    else:
        raise SystemExit('usage: build_detached_artifact_corpus.py [--check-uuid | --digests [--output NEW_DIRECTORY] | --ingestion --output NEW_DIRECTORY]')
