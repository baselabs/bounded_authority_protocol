#!/usr/bin/env python3
"""Prove artifact, recovery, ingestion, and tool-call guards with source-owner overlays.

The working checkout remains read-only. Temporary overlays expire after each
execution; one aggregate retains exact edits, source identities, and output.
Invalid/surviving mutations additionally retain their actual altered source.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

MODULE = Path(__file__).resolve().parents[1]
ROOT = MODULE
MUTATIONS = [('operation-printable-space',
  'selector.go',
  'if name[i] < 0x20 || name[i] > 0x7e {',
  'if name[i] < 0x21 || name[i] > 0x7e {'),
 ('producer-json-ceiling',
  'detached_artifact.go',
  'if _, err := successor.decodeProofPayloadFor(parts, b, proofProfileDetachedArtifact); err != nil {\n'
  '\t\treturn SigningInput{}, ErrInvalid',
  'if _, err := successor.decodeProofPayloadFor(parts, b, proofProfileDetachedArtifact); false && err != nil '
  '{\n'
  '\t\treturn SigningInput{}, ErrInvalid'),
 ('producer-decoded-ceiling',
  'detached_artifact.go',
  'if len(si.Protected) > b.DecodedSegmentBytes || len(si.Payload) > b.DecodedSegmentBytes || '
  'b.SignatureBytes > b.DecodedSegmentBytes {',
  'if b.SignatureBytes > b.DecodedSegmentBytes {'),
 ('producer-encoded-ceiling',
  'detached_artifact.go',
  'if len(protected) > b.EncodedSegmentBytes || len(payload) > b.EncodedSegmentBytes || signatureLength > '
  'b.EncodedSegmentBytes ||',
  'if false ||'),
 ('producer-compact-ceiling',
  'detached_artifact.go',
  'len(protected)+len(payload)+signatureLength+2 > b.CompactBytes',
  'false'),
 ('digest-binding',
  'v2.go',
  'subtle.ConstantTimeCompare(proof.ArtifactDigest[:], artifact.ArtifactDigest[:]) != 1 ||',
  'false ||'),
 ('format-binding', 'v2.go', '|| proof.ArtifactFormat != artifact.ArtifactFormat {', '{'),
 ('nonzero-decoder', 'v2.go', 'if !ok || digest == [32]byte{} {', 'if !ok {'),
 ('nonzero-context',
  'detached_artifact.go',
  'expected == nil || expected.ArtifactDigest == [32]byte{} ||',
  'expected == nil ||'),
 ('nonzero-producer', 'v2.go', 'artifactDigest == [32]byte{} ||', 'false ||'),
 ('digest-domain',
  'detached_artifact_framing.go',
  'BAP-ARTIFACT-PROOF\\x00ARTIFACT\\x00',
  'BAP-ARTIFACT-PROOF\\x00ARTIFACT'),
 ('refusal-before-hash',
  'detached_artifact.go',
  '\tif d.poisoned || d.digest == nil',
  '\tif d.digest != nil && len(chunk)>d.limit-d.count { _,_ = d.digest.Write(chunk) }\n'
  '\tif d.poisoned || d.digest == nil'),
 ('poisoned-state', 'detached_artifact.go', '\t\td.poisoned = true', '\t\td.poisoned = false'),
 ('producer-canonicality',
  'detached_artifact.go',
  'err != nil || !strictGate(signature, key)',
  'err != nil || len(key)==0'),
 ('proof-signature',
  'v2.go',
  'if err := verifyEd25519(holderKey, signingInputMessage(si), parts.Signature); err != nil {',
  'if err := verifyEd25519(holderKey, signingInputMessage(si), parts.Signature); false && err != nil {'),
 ('holder-binding', 'v2.go', 'if jwkThumbprintOfKey(holderKey) != claims.JktRaw {', 'if false {'),
 ('grant-binding', 'v2.go', 'if athRaw != proof.AthRaw {', 'if false {'),
 ('request-binding', 'v2.go', 'if err != nil || baReqRaw != proof.BaReqRaw {', 'if err != nil {'),
 ('invocation-binding',
  'v2.go',
  'if proof.Invocation != expected.InvocationID || proof.Operation != expected.Operation {',
  'if proof.Operation != expected.Operation {'),
 ('operation-binding',
  'v2.go',
  'if proof.Invocation != expected.InvocationID || proof.Operation != expected.Operation {',
  'if proof.Invocation != expected.InvocationID {'),
 ('proof-age',
  'v2.go',
  'if proof.IssuedAt < expected.EvaluationTime-expected.ProofMaxAge-expected.ClockSkew ||',
  'if false ||'),
 ('proof-future', 'v2.go', 'proof.IssuedAt > expected.EvaluationTime+expected.ClockSkew {', 'false {'),
 ('grant-issued', 'v2.go', 'if claims.IssuedAt > exp.EvaluationTime+exp.ClockSkew ||', 'if false ||'),
 ('grant-not-before', 'v2.go', 'claims.NotBefore > exp.EvaluationTime+exp.ClockSkew ||', 'false ||'),
 ('grant-expiry', 'v2.go', 'claims.ExpiresAt <= exp.EvaluationTime-exp.ClockSkew {', 'false {'),
 ('required-nonce',
  'v2.go',
  'if proof.Nonce == nil || subtle.ConstantTimeCompare([]byte(*proof.Nonce), []byte(expected.Nonce.nonce)) '
  '!= 1 {',
  'if false {'),
 ('surplus-nonce', 'v2.go', '} else if proof.Nonce != nil {', '} else if false {'),
 ('selectors',
  'v2.go',
  'if err := successor.applySelectors(ops, expected.CastArguments); err != nil {',
  'if err := successor.applySelectors(ops, expected.CastArguments); false && err != nil {')]
RECOVERY_MUTATIONS = [{'name': 'recovery-domain',
  'edits': [('detached_artifact_framing.go',
             'recoveryDomain = "BAP-ARTIFACT-PROOF\\x00RECOVERY\\x00"',
             'recoveryDomain = "BAP-ARTIFACT-PROOF\\x00RECOVERY"')],
  'requires_failure': ['TestRecoveryIndependentCorpus']},
 {'name': 'recovery-length-width',
  'edits': [('detached_artifact_framing.go', '_, _ = h.Write(header[:])', '_, _ = h.Write(header[4:])')],
  'requires_failure': ['TestRecoveryIndependentCorpus']},
 {'name': 'recovery-length-endian',
  'edits': [('detached_artifact_framing.go',
             'binary.BigEndian.PutUint64(header[:], length)',
             'binary.LittleEndian.PutUint64(header[:], length)')],
  'requires_failure': ['TestRecoveryIndependentCorpus']},
 {'name': 'recovery-length-value',
  'edits': [('detached_artifact_framing.go',
             'writeArtifactLength(h, uint64(len(part)))',
             'writeArtifactLength(h, uint64(len(part))+1)')],
  'requires_failure': ['TestRecoveryIndependentCorpus']},
 {'name': 'recovery-length-prefix-omission',
  'edits': [('detached_artifact_framing.go', 'writeArtifactLength(h, uint64(len(part)))', '_ = part')],
  'requires_failure': ['TestRecoveryIndependentCorpus']},
 {'name': 'recovery-frame-order',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.CallerIdentity), []byte(m.AuthorityScope), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)')],
  'requires_failure': ['TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-scope',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.CallerIdentity), []byte(m.InvocationID), m.GrantHash[:], m.ArtifactDigest[:], '
             '[]byte(m.ArtifactFormat), body)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-caller',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.InvocationID), m.GrantHash[:], m.ArtifactDigest[:], '
             '[]byte(m.ArtifactFormat), body)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-invocation',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), m.GrantHash[:], m.ArtifactDigest[:], '
             '[]byte(m.ArtifactFormat), body)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-grant',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.ArtifactDigest[:], []byte(m.ArtifactFormat), body)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-artifact',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], []byte(m.ArtifactFormat), body)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-format',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], body)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-omit-P',
  'edits': [('recovery_fingerprint.go',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),\n'
             '\t\tm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)',
             'return hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat))')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-P-operation',
  'edits': [('request_canonical.go',
             'return JcsEncode(Arr{Str(operation), typedProjection(arguments)}, &b)',
             'return JcsEncode(Arr{Str(""), typedProjection(arguments)}, &b)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-P-arguments',
  'edits': [('request_canonical.go',
             'return JcsEncode(Arr{Str(operation), typedProjection(arguments)}, &b)',
             'return JcsEncode(Arr{Str(operation), typedProjection(Null{})}, &b)')],
  'requires_failure': ['TestRecoveryEveryMemberSensitivityWithRealVerification',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-Version',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'binary.BigEndian.AppendUint64(nil, uint64(f.Version)))'),
            ('recovery_fingerprint.go',
             'import "crypto/subtle"',
             'import (\n\t"crypto/subtle"\n\t"encoding/binary"\n)')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-Issuer',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, []byte(f.Issuer))')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-GrantID',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, []byte(f.GrantID))')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-IssuerKeyFingerprint',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'f.IssuerKeyFingerprint[:])')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-HolderThumbprint',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, f.HolderThumbprint[:])')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-MatchedAudience',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             '[]byte(f.MatchedAudience))')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-IssuedAt',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'binary.BigEndian.AppendUint64(nil, uint64(f.IssuedAt)))'),
            ('recovery_fingerprint.go',
             'import "crypto/subtle"',
             'import (\n\t"crypto/subtle"\n\t"encoding/binary"\n)')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-NotBefore',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'binary.BigEndian.AppendUint64(nil, uint64(f.NotBefore)))'),
            ('recovery_fingerprint.go',
             'import "crypto/subtle"',
             'import (\n\t"crypto/subtle"\n\t"encoding/binary"\n)')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-ExpiresAt',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'binary.BigEndian.AppendUint64(nil, uint64(f.ExpiresAt)))'),
            ('recovery_fingerprint.go',
             'import "crypto/subtle"',
             'import (\n\t"crypto/subtle"\n\t"encoding/binary"\n)')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-Authorization',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'binary.BigEndian.AppendUint64(nil, uint64(f.Authorization)))'),
            ('recovery_fingerprint.go',
             'import "crypto/subtle"',
             'import (\n\t"crypto/subtle"\n\t"encoding/binary"\n)')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-ProofID',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, []byte(f.ProofID))')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-RequestHash',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, f.RequestHash[:])')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-include-facts-ProofIssuedAt',
  'edits': [('recovery_fingerprint.go',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn recoveryFingerprintPrepared(m, body)',
             'request := requestDigestFromCanonical(body)\n'
             '\tif subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {\n'
             '\t\treturn [32]byte{}, ErrInvalid\n'
             '\t}\n'
             '\treturn hashArtifactFrames(recoveryDomain,\n'
             '\t\t[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID), '
             'm.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body, '
             'binary.BigEndian.AppendUint64(nil, uint64(f.ProofIssuedAt)))'),
            ('recovery_fingerprint.go',
             'import "crypto/subtle"',
             'import (\n\t"crypto/subtle"\n\t"encoding/binary"\n)')],
  'requires_failure': ['TestRecoveryServiceFactsGeneratedRealArrivals', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-request-binding',
  'edits': [('recovery_fingerprint.go',
             'if subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {',
             'if false && subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-AuthorityScope-string-or-uri',
  'edits': [('recovery_fingerprint.go',
             '!validRoleAttestationStringOrURI(m.AuthorityScope, b.IdentifierBytes)',
             '(len(m.AuthorityScope) == 0 || len(m.AuthorityScope) > b.IdentifierBytes)')],
  'requires_failure': ['TestRecoveryIdentifiersAndFraming', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-CallerIdentity-string-or-uri',
  'edits': [('recovery_fingerprint.go',
             '!validRoleAttestationStringOrURI(m.CallerIdentity, b.IdentifierBytes)',
             '(len(m.CallerIdentity) == 0 || len(m.CallerIdentity) > b.IdentifierBytes)')],
  'requires_failure': ['TestRecoveryIdentifiersAndFraming', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-members-nonzero-GrantHash',
  'edits': [('recovery_fingerprint.go', 'm.GrantHash == ([32]byte{})', 'false')],
  'requires_failure': ['TestRecoveryMalformedMembersAndArguments', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-nonzero-GrantHash',
  'edits': [('recovery_fingerprint.go', 'm.GrantHash == ([32]byte{})', 'false'),
            ('detached_artifact_facts.go', 'f.GrantHash != ([32]byte{})', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-members-nonzero-ArtifactDigest',
  'edits': [('recovery_fingerprint.go', 'm.ArtifactDigest == ([32]byte{})', 'false')],
  'requires_failure': ['TestRecoveryMalformedMembersAndArguments', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-nonzero-ArtifactDigest',
  'edits': [('recovery_fingerprint.go', 'm.ArtifactDigest == ([32]byte{})', 'false'),
            ('detached_artifact_facts.go', 'f.ArtifactDigest != ([32]byte{})', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-marker',
  'edits': [('detached_artifact_facts.go', 'f.Authorization == AuthorizationNotEvaluated', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-major',
  'edits': [('detached_artifact_facts.go', 'f.Version == 2', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-coherence',
  'edits': [('detached_artifact_facts.go',
             'coherentGrantTimes(f.IssuedAt, f.NotBefore, f.ExpiresAt)',
             'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-coherence-issued-edge',
  'edits': [('claims.go',
             'return issuedAt < expiresAt && notBefore < expiresAt',
             'return issuedAt <= expiresAt && notBefore < expiresAt')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-coherence-not-before-edge',
  'edits': [('claims.go',
             'return issuedAt < expiresAt && notBefore < expiresAt',
             'return issuedAt < expiresAt && notBefore <= expiresAt')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-identifier-Issuer',
  'edits': [('detached_artifact_facts.go', 'validArtifactFactIdentifier(f.Issuer, b)', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-identifier-GrantID',
  'edits': [('detached_artifact_facts.go', 'validArtifactFactIdentifier(f.GrantID, b)', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-identifier-MatchedAudience',
  'edits': [('detached_artifact_facts.go', 'validArtifactFactIdentifier(f.MatchedAudience, b)', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-facts-identifier-ProofID',
  'edits': [('detached_artifact_facts.go', 'validArtifactFactIdentifier(f.ProofID, b)', 'true')],
  'requires_failure': ['TestRecoveryFactsValidationAndRequestBinding', 'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-inverse-RF8-Version',
  'edits': [('detached_artifact_facts.go',
             'return f.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&',
             'return int64(f.Version) >= -int64(b.IntegerMagnitude) && int64(f.Version) <= '
             'int64(b.IntegerMagnitude) &&\n'
             '\t\tf.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&')],
  'requires_failure': ['TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-inverse-RF8-IssuedAt',
  'edits': [('detached_artifact_facts.go',
             'return f.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&',
             'return int64(f.IssuedAt) >= -int64(b.IntegerMagnitude) && int64(f.IssuedAt) <= '
             'int64(b.IntegerMagnitude) &&\n'
             '\t\tf.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&')],
  'requires_failure': ['TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-inverse-RF8-NotBefore',
  'edits': [('detached_artifact_facts.go',
             'return f.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&',
             'return int64(f.NotBefore) >= -int64(b.IntegerMagnitude) && int64(f.NotBefore) <= '
             'int64(b.IntegerMagnitude) &&\n'
             '\t\tf.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&')],
  'requires_failure': ['TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-inverse-RF8-ExpiresAt',
  'edits': [('detached_artifact_facts.go',
             'return f.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&',
             'return int64(f.ExpiresAt) >= -int64(b.IntegerMagnitude) && int64(f.ExpiresAt) <= '
             'int64(b.IntegerMagnitude) &&\n'
             '\t\tf.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&')],
  'requires_failure': ['TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude',
                       'TestRecoveryIndependentCorpus']},
 {'name': 'recovery-inverse-RF8-ProofIssuedAt',
  'edits': [('detached_artifact_facts.go',
             'return f.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&',
             'return int64(f.ProofIssuedAt) >= -int64(b.IntegerMagnitude) && int64(f.ProofIssuedAt) <= '
             'int64(b.IntegerMagnitude) &&\n'
             '\t\tf.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&')],
  'requires_failure': ['TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude',
                       'TestRecoveryIndependentCorpus']}]
RECOVERY_REQUIRED_TESTS = ['TestRecoveryCanonicalPEncodedOnce',
 'TestRecoveryClosedTypes',
 'TestRecoveryServiceFactsGeneratedRealArrivals',
 'TestRecoveryEveryMemberSensitivityWithRealVerification',
 'TestRecoveryRealResigningAndAudienceInvariance',
 'TestRecoveryArgumentTagsZeroAndObjectOrder',
 'TestRecoveryIdentifiersAndFraming',
 'TestRecoveryPrintableOperationAndFormat',
 'TestRecoveryExcludedFactsTimesDoNotInheritArgumentMagnitude',
 'TestRecoveryMalformedMembersAndArguments',
 'TestRecoveryFactsValidationAndRequestBinding',
 'TestRecoveryTightenedBoundsReachTheTypedValues',
 'TestRecoveryIndependentCorpus',
 'TestRecoveryCompilerBoundary']


INGESTION_REQUIRED_TESTS = [
 "TestIngestionCompilerBoundary", "TestIngestionOfficialRuntimeRefusals",
 "TestIngestionOfficialConstructorAndRawBoundaries", "TestIngestionOfficialBoundaryPartition",
 "TestIngestionOfficialKnownAnswers", "TestIngestionClosedTypes",
 "TestIngestionRealFactsDeterminismAndOracle", "TestIngestionSixIsolatedVerifiedFacts",
 "TestIngestionSixteenConstructedFactContrasts", "TestIngestionRecordAndRetentionSensitivity",
 "TestIngestionEncodedIntegerBoundsAndRecoveryExcludedTimes", "TestIngestionNamedBoundsAndOpaquePointer",
 "TestIngestionClosedRefusals", "TestIngestionActualMaximumFinitePreimages",
 "TestIngestionRecordIdentifier", "TestIngestionNativeZerosArePresentFields"]


def ingestion_mutations():
    mutants = []
    def add(name, file, needle, replacement, failures=("TestIngestionOfficialKnownAnswers",)):
        mutants.append(dict(name="ingestion-" + name, edits=[(file, needle, replacement)],
                            requires_failure=list(failures)))
    framing = "detached_artifact_framing.go"
    api = "ingestion_reference.go"
    facts_owner = "detached_artifact_facts.go"
    add("domain", framing, 'ingestionDomain = "BAP-ARTIFACT-PROOF\\x00INGESTION\\x00"',
        'ingestionDomain = "BAP-ARTIFACT-PROOF\\x00INGESTION"')
    add("length-width", framing, "_, _ = h.Write(header[:])", "_, _ = h.Write(header[4:])")
    add("length-endian", framing, "binary.BigEndian.PutUint64(header[:], length)",
        "binary.LittleEndian.PutUint64(header[:], length)")
    add("length-value", framing, "writeArtifactLength(h, uint64(len(part)))",
        "writeArtifactLength(h, uint64(len(part))+1)")
    add("length-prefix-omission", framing, "writeArtifactLength(h, uint64(len(part)))", "_ = part")
    add("integer-endian", framing, "binary.BigEndian.PutUint64(out[:], uint64(value))",
        "binary.LittleEndian.PutUint64(out[:], uint64(value))")
    add("integer-sign", framing, "binary.BigEndian.PutUint64(out[:], uint64(value))",
        "binary.BigEndian.PutUint64(out[:], uint64(-value))")
    parts = ["version[:]", "[]byte(f.Issuer)", "[]byte(f.GrantID)", "[]byte(f.MatchedAudience)",
             "f.IssuerKeyFingerprint[:]", "f.HolderThumbprint[:]", "issued[:]", "notBefore[:]",
             "expires[:]", "[]byte(f.ProofID)", "[]byte(f.InvocationID)", "[]byte(f.Operation)",
             "proof[:]", "f.GrantHash[:]", "f.RequestHash[:]", "f.ArtifactDigest[:]", "[]byte(f.ArtifactFormat)"]
    names = ["Version", "Issuer", "GrantID", "MatchedAudience", "IssuerKeyFingerprint", "HolderThumbprint",
             "IssuedAt", "NotBefore", "ExpiresAt", "ProofID", "InvocationID", "Operation", "ProofIssuedAt",
             "GrantHash", "RequestHash", "ArtifactDigest", "ArtifactFormat"]
    line = "facts := [][]byte{" + ", ".join(parts) + "}"
    for i, name in enumerate(names):
        replacement = "facts := [][]byte{" + ", ".join(parts[:i] + parts[i+1:]) + "}"
        # Preserve compilation for a removed locally encoded scalar. The actual
        # mutant still streams sixteen facts and runs the real assertion.
        if i in (0, 6, 7, 8, 12):
            replacement += "\n _ = " + {0:"version", 6:"issued", 7:"notBefore", 8:"expires", 12:"proof"}[i]
        add("omit-fact-" + name, framing, line, replacement)
    swapped = parts.copy(); swapped[1], swapped[2] = swapped[2], swapped[1]
    add("fact-order", framing, line, "facts := [][]byte{" + ", ".join(swapped) + "}")
    add("facts-nesting", framing, "writeArtifactLength(h, factsLength)", "_ = factsLength")
    add("record-nesting", framing, "writeArtifactLength(h, recordLength)", "_ = recordLength")
    record = "record := [][]byte{[]byte(r.RecordID), evaluated[:]}"
    add("omit-record-id", framing, record, "record := [][]byte{evaluated[:]}")
    add("omit-evaluation-time", framing, record, "record := [][]byte{[]byte(r.RecordID)}\n _ = evaluated")
    add("record-order", framing, record, "record := [][]byte{evaluated[:], []byte(r.RecordID)}")
    add("omit-retained-digest", framing, "retention = [][]byte{retained.Digest[:]}", "retention = nil")
    pointer = "retention = [][]byte{[]byte(retained.Location), []byte(retained.Generation)}"
    add("omit-location", framing, pointer, "retention = [][]byte{[]byte(retained.Generation)}")
    add("omit-generation", framing, pointer, "retention = [][]byte{[]byte(retained.Location)}")
    add("tag-bytes", framing, "tag = 0", "tag = 1")
    add("tag-pointer", framing, "tag = 1", "tag = 0")
    add("tag-binary", framing, "_, _ = h.Write([]byte{tag})", "_, _ = h.Write([]byte{tag + '0'})")
    add("tag-omission", framing, "_, _ = h.Write([]byte{tag})", "_ = tag")
    guard_tests = ("TestIngestionClosedRefusals", "TestIngestionOfficialRuntimeRefusals")
    add("shared-facts-validator", api, "!validArtifactFacts(f, b) ||", "false ||", guard_tests)
    for name, needle in [
        ("major", "f.Version == 2"), ("marker", "f.Authorization == AuthorizationNotEvaluated"),
        ("issuer", "validArtifactFactIdentifier(f.Issuer, b)"),
        ("grant-id", "validArtifactFactIdentifier(f.GrantID, b)"),
        ("audience", "validArtifactFactIdentifier(f.MatchedAudience, b)"),
        ("proof-id", "validArtifactFactIdentifier(f.ProofID, b)"),
        ("uuid", "validUUID(f.InvocationID)"),
        ("operation", "validOperationName(f.Operation, b.OperationBytes)"),
        ("format", "validOperationName(f.ArtifactFormat, b.OperationBytes)"),
        ("grant-nonzero", "f.GrantHash != ([32]byte{})"),
        ("artifact-nonzero", "f.ArtifactDigest != ([32]byte{})"),
        ("coherence", "coherentGrantTimes(f.IssuedAt, f.NotBefore, f.ExpiresAt)")]:
        add("facts-guard-" + name, facts_owner, needle, "true", guard_tests)
    int_tests = ("TestIngestionEncodedIntegerBoundsAndRecoveryExcludedTimes", "TestIngestionOfficialRuntimeRefusals")
    ints = ["int64(f.Version)", "f.IssuedAt", "f.NotBefore", "f.ExpiresAt", "f.ProofIssuedAt", "r.EvaluationTime"]
    int_line = "[...]int64{" + ", ".join(ints) + "}"
    for i, name in enumerate(["Version", "IssuedAt", "NotBefore", "ExpiresAt", "ProofIssuedAt", "EvaluationTime"]):
        required = ("TestIngestionOfficialRuntimeRefusals",) if name == "Version" else int_tests
        add("magnitude-" + name, api, int_line, "[...]int64{" + ", ".join(ints[:i] + ints[i+1:]) + "}", required)
    add("magnitude-negative", api, "return value >= -limit && value <= limit", "return value <= limit", int_tests)
    add("magnitude-positive", api, "return value >= -limit && value <= limit", "return value >= -limit", int_tests)
    add("magnitude-exact", api, "return value >= -limit && value <= limit", "return value > -limit && value < limit", int_tests)
    add("record-identifier", api, "!validStringOrURI(r.RecordID, b.IdentifierBytes)",
        "false", ("TestIngestionRecordIdentifier", "TestIngestionOfficialRuntimeRefusals"))
    add("retained-nonzero", api, "retained.Digest != ([32]byte{})", "true", guard_tests)
    add("location-validator", api, "ingestionRetainedText(retained.Location, b.RetentionLocationBytes)", "true", guard_tests)
    add("generation-validator", api, "ingestionRetainedText(retained.Generation, b.ObjectVersionBytes)", "true", guard_tests)
    add("retention-empty", api, "len(value) > 0 &&", "true &&", guard_tests)
    add("retention-limit", api, "len(value) <= maximum &&", "true &&", guard_tests)
    add("retention-utf8", api, "utf8.ValidString(value)", "(true || utf8.ValidString(value))", guard_tests)
    add("retention-byte-length", api, "len(value) <= maximum", "len([]rune(value)) <= maximum",
        ("TestIngestionNamedBoundsAndOpaquePointer", "TestIngestionOfficialRuntimeRefusals"))
    add("location-maximum", "bounds.go", "RetentionLocationBytes: 8192,", "RetentionLocationBytes: 8191,",
        ("TestIngestionNamedBoundsAndOpaquePointer", "TestIngestionActualMaximumFinitePreimages"))
    add("location-override-ceiling", "bounds.go", "return &b.RetentionLocationBytes, max.RetentionLocationBytes, true",
        "return &b.RetentionLocationBytes, max.RetentionLocationBytes+1, true",
        ("TestIngestionNamedBoundsAndOpaquePointer", "TestIngestionOfficialConstructorAndRawBoundaries"))
    # Both exact-type dispatches defend the same boundary. Weaken both so the
    # public nil/typed-pointer/embedded controls observe the actual escape.
    mutants.append(dict(name="ingestion-closed-retention-dispatch", edits=[
        (api, "default:\n\t\treturn false", "default:\n\t\treturn true"),
        (framing, "default:\n\t\treturn [32]byte{}, ErrInvalid", "default:\n\t\ttag = 0\n\t\tretention = [][]byte{f.ArtifactDigest[:]}")],
        requires_failure=["TestIngestionClosedTypes"]))
    return mutants


TOOL_CALL_OBSERVER = r'''
func TestToolCallSourceOrderObservation(t *testing.T) {
 a:=toolArrivalFor(t,`"name":"ingest","arguments":{"value":"safe"}`)
 context:=toolContext();raw:=toolFrame(a.credentials,a.members,`{}`,"")
 toolCallObservedEvents=nil
 for i:=0;i<2;i++{encoded,err:=JcsEncode(Obj{{Key:"x",Val:Int(1)}},nil);if err!=nil||string(encoded)!=`{"x":1}`{t.Fatal("real JCS calibration result",err)}}
 if !reflect.DeepEqual(toolCallObservedEvents,[]string{"jcs","jcs"}){t.Fatal("real two-JCS calibration",toolCallObservedEvents)}
 toolCallObservedEvents=nil
 hash,err:=ArtifactDigest([]byte("real artifact hash calibration"),nil)
 if err!=nil||hash==([32]byte{})||!reflect.DeepEqual(toolCallObservedEvents,[]string{"artifact_hash"}){t.Fatal("real artifact SHA256.New calibration",toolCallObservedEvents,err)}
 toolCallObservedEvents=nil
 prepared,err:=PrepareToolCall(raw,context,nil)
 if err!=nil||prepared.ArtifactDigest==([32]byte{})||!reflect.DeepEqual(toolCallObservedEvents,[]string{"jcs","jcs","artifact_hash"}){t.Fatal("valid preparation order",toolCallObservedEvents,err)}
 check:=func(label string,frame []byte,ctx ToolCallContext,b *Bounds,want []string){
  t.Helper();toolCallObservedEvents=nil;out,err:=PrepareToolCall(frame,ctx,b)
  if err!=ErrInvalid||!reflect.DeepEqual(out,PreparedToolCall{}){t.Fatal(label,"closed refusal",err)}
  if !reflect.DeepEqual(toolCallObservedEvents,want){t.Fatal(label,"observed entries",toolCallObservedEvents,"want",want)}
 }
 bad:=[][]byte{
  bytes.Replace(raw,[]byte(`"value":"safe"`),[]byte(`"value":1,"\u0076alue":2`),1),
  bytes.Replace(raw,[]byte(`"safe"`),[]byte(`"\ud800"`),1),
  bytes.Replace(raw,[]byte("safe"),[]byte{0xff},1),
  bytes.Replace(raw,[]byte(`"safe"`),[]byte(`9007199254740992`),1),
  bytes.Replace(raw,[]byte(`"safe"`),[]byte(`NaN`),1),
  bytes.Replace(raw,[]byte(toolQuote(toolRevision)),[]byte(`"wrong"`),1),
 }
 for _,r:=range []rune{0xfdd0,0xffff,0x1fffe,0x10ffff}{bad=append(bad,toolFrame(a.credentials,`"name":"ingest"`,`{"custom":{"value":`+toolQuote(string(r))+`}}`,""))}
 for i,frame:=range bad{check(fmt.Sprintf("pre-JCS invalid-%d",i),frame,context,nil,nil)}
 required:=context;required.RequiredCapabilities=[][]string{{"sampling","tools"}}
 check("missing capability",raw,required,nil,nil)
 b,err:=BoundsNew(map[string]int{"depth":5});if err!=nil{t.Fatal(err)}
 frame:=toolFrame(a.credentials,`"name":"ingest","arguments":{"values":[7]}`,`{}`,"")
 check("typed preflight before artifact hash",frame,context,&b,[]string{"jcs","jcs"})
 b,err=BoundsNew(map[string]int{"number_lexeme_bytes":4});if err!=nil{t.Fatal(err)}
 frame=toolFrame(a.credentials,`"name":"ingest","arguments":{"value":1e15}`,`{}`,"")
 check("same-bounds canonical readback",frame,context,&b,[]string{"jcs"})
 t.Logf("TOOL_CALL_ORDER_OBSERVATION calibration_jcs=2 calibration_artifact_sha256_new=1 valid=jcs,jcs,artifact_hash pre_JCS_refusals=%d missing_capability_entries=0 typed_preflight_artifact_hashes=0",len(bad))
}
'''


def tool_call_observation_edits():
    entry = "func JcsEncode(v Value, bounds *Bounds) ([]byte, error) {"
    marker = "// Tool-call source-order observation is supplied by the existing mutation overlay."
    return [
        ("jcs.go", entry, "var toolCallObservedEvents []string\n\n" + entry + '\n toolCallObservedEvents=append(toolCallObservedEvents,"jcs")'),
        ("detached_artifact.go", "h := sha256.New()", 'h := sha256.New()\n toolCallObservedEvents=append(toolCallObservedEvents,"artifact_hash")'),
        ("tool_call_artifact_test.go", marker, marker + "\n" + TOOL_CALL_OBSERVER)]


def tool_call_required_tests():
    tests=set()
    for path in MODULE.glob("tool_call*_test.go"):
        tests.update(re.findall(r"^func (TestToolCall\w+)\(",path.read_text(),re.M))
    if not {"TestToolCallCertifiedCorpus","TestToolCallCompilerBoundary","TestToolCallRealPipeAndClosedOutput"} <= tests:
        raise ValueError("tool-call test inventory missed known positive anchors")
    return tests | {"TestToolCallSourceOrderObservation"}


def tool_call_mutations():
    mutants=[];api="tool_call_artifact.go";schema="tool_call_schema.go"
    corpus=["TestToolCallCertifiedCorpus"]
    def function_edit(name,file,function,needle,replacement,failures=None):
        source=(MODULE/file).read_text();start=source.index("func "+function+"(")
        end=source.find("\nfunc ",start+1);end=len(source) if end<0 else end;old=source[start:end]
        if needle is None:
            brace=old.index("{")+1;new=old[:brace]+"\n return true\n"+old[brace:]
        else:
            if old.count(needle)!=1:raise ValueError(name+": function target must match exactly once")
            new=old.replace(needle,replacement,1)
        mutants.append(dict(name="tool-call-"+name,edits=[(file,old,new)],requires_failure=failures or corpus))
    definitions=["CallToolRequestParams","RequestMetaObject","ClientCapabilities","InputResponses","InputResponse","CreateMessageResult","ListRootsResult","ElicitResult","JSONObject","JSONValue","Implementation","Icon","LoggingLevel","ProgressToken","MetaObject","TextContent","ImageContent","AudioContent","ToolUseContent","ToolResultContent","SamplingMessageContentBlock","Role","Root","Annotations","ContentBlock","ResourceLink","EmbeddedResource","TextResourceContents","BlobResourceContents"]
    for definition in definitions:function_edit("schema-"+definition,schema,"toolSchema"+definition,None,None)
    function_edit("schema-required",schema,"toolSchemaObject","if field.required {","if field.required && false {")
    function_edit("schema-known-types",schema,"toolSchemaObject","if !field.check(item) {","if false && !field.check(item) {")
    function_edit("schema-open",schema,"toolSchemaObject","return true","for _,member:=range object{known:=false;for _,field:=range fields{if member.Key==field.name{known=true;break}};if !known{return false}}\n return true")
    function_edit("integer-fraction",schema,"toolSchemaInteger","math.Trunc(n) == n","true")
    function_edit("integer-boolean",schema,"toolSchemaInteger","case Int:","case Int, Bool:")
    function_edit("json-value-null",schema,"toolSchemaJSONValue","return ","_,isNull:=value.(Null);return isNull || ")
    function_edit("root-file-prefix",schema,"toolSchemaRoot",'strings.HasPrefix(string(uri.(Str)), "file://")','len(string(uri.(Str)))>=0')
    function_edit("extension-prefix",schema,"toolSchemaExtensionMap","toolSchemaMetadataKey(member.Key, true)","toolSchemaMetadataKey(member.Key, false)")
    function_edit("custom-terminal-object-only",api,"toolCallMetadata","// Presence is sufficient here.","if _,ok:=current.(Obj);!ok{return Credentials{},ErrInvalid}\n // Presence is sufficient here.")
    function_edit("rpc-id-lexical",api,"toolCallRPCID","case Str, Int:","case Str, Int, Float:")
    function_edit("context-format",api,"toolCallValidContext","ctx.ArtifactFormat != toolCallArtifactFormat","false")
    function_edit("operation-equality",api,"PrepareToolCall","name != Str(ctx.Operation)","false && name != Str(ctx.Operation)")
    function_edit("revision",api,"toolCallMetadata","version != Str(toolCallProtocolRevision)","false && version != Str(toolCallProtocolRevision)")
    function_edit("frame-closed",api,"PrepareToolCall",'!toolCallClosedObject(request, []string{"jsonrpc", "id", "method", "params"}, nil)','false')
    function_edit("params-closed",api,"PrepareToolCall",'!toolCallClosedObject(params, []string{"_meta", "name"}, []string{"arguments", "inputResponses", "requestState"})','false')
    function_edit("carrier-closed",api,"toolCallMetadata",'!toolCallClosedObject(pair, []string{"grant", "proof"}, nil)','false')
    function_edit("carrier-grant-shape",api,"toolCallMetadata","scanCompact(string(grant), b) != nil","false")
    function_edit("carrier-proof-shape",api,"toolCallMetadata","scanCompact(string(proof), b) != nil","false")
    function_edit("metadata-closed",api,"toolCallMetadata","if !found {\n\t\t\treturn Credentials{}, ErrInvalid\n\t\t}","if false && !found {\n\t\t\treturn Credentials{}, ErrInvalid\n\t\t}")
    function_edit("required-capability",api,"toolCallMetadata","if !found {\n\t\t\t\treturn Credentials{}, ErrInvalid\n\t\t\t}","if false && !found {\n\t\t\t\treturn Credentials{}, ErrInvalid\n\t\t\t}")
    function_edit("forbidden-transit",api,"toolCallValidContext","toolCallForbiddenOverrideKey(key) ||","false ||")
    function_edit("fixed-transit",api,"toolCallValidContext","toolCallFixedMetadataKey(key) ||","false ||")
    function_edit("reserved-own-prefix",schema,"toolSchemaReservedTransitKey",'if strings.EqualFold(prefix, "io.bounded-authority") {','if false && strings.EqualFold(prefix, "io.bounded-authority") {')
    function_edit("reserved-second-label",schema,"toolSchemaReservedTransitKey","return len(labels) > 1 &&","return false && len(labels) > 1 &&")
    function_edit("ascii-prefix",schema,"toolSchemaASCIILetter","return ","return c>=128 || ")
    function_edit("label-start",schema,"toolSchemaMetadataKey","!toolSchemaASCIILetter(label[0]) ||","false ||")
    function_edit("label-end",schema,"toolSchemaMetadataKey","!toolSchemaASCIIAlphanumeric(label[len(label)-1])","false")
    function_edit("label-interior",schema,"toolSchemaMetadataKey","if !toolSchemaASCIIAlphanumeric(c) && c != '-' {","if false && !toolSchemaASCIIAlphanumeric(c) && c != '-' {")
    function_edit("name-start",schema,"toolSchemaMetadataKey","!toolSchemaASCIIAlphanumeric(name[0]) ||","false ||")
    function_edit("name-end",schema,"toolSchemaMetadataKey","!toolSchemaASCIIAlphanumeric(name[len(name)-1])","false")
    function_edit("name-interior",schema,"toolSchemaMetadataKey","if !toolSchemaASCIIAlphanumeric(c) && c != '-' && c != '_' && c != '.' {","if false && !toolSchemaASCIIAlphanumeric(c) && c != '-' && c != '_' && c != '.' {")
    function_edit("capability-empty-path",api,"toolCallValidContext","len(path) == 0 ||","false ||")
    function_edit("capability-path-ceiling",api,"toolCallValidContext","len(path) > b.PathSegments","false")
    function_edit("capability-count-ceiling",api,"toolCallValidContext","len(ctx.RequiredCapabilities) > b.ArrayItems","false")
    function_edit("transit-fixed-ceiling",api,"toolCallValidContext","len(ctx.TransitMetadataKeys) > 16","false")
    function_edit("transit-caller-ceiling",api,"toolCallValidContext","len(ctx.TransitMetadataKeys) > b.ArrayItems","false")
    function_edit("context-key-exact-ceiling",api,"toolCallValidContext","len(key) > b.KeyBytes || !utf8.ValidString(key)","len(key) >= b.KeyBytes || !utf8.ValidString(key)",["TestToolCallIsolatedContextPathAndTransitBounds"])
    function_edit("canonical-readback",api,"PrepareToolCall","canonical, err := JsonDecode(artifact, &b)","canonical, err := Value(dispatch), error(nil)")
    function_edit("canonical-same-bounds",api,"PrepareToolCall","JsonDecode(artifact, &b)","JsonDecode(artifact, nil)")
    function_edit("typed-preflight",api,"PrepareToolCall","if _, err = canonicalRequestBytes(ctx.Operation, arguments, b); err != nil {","if _, err = canonicalRequestBytes(ctx.Operation, arguments, b); false && err != nil {")
    function_edit("artifact-exact-ceiling",api,"PrepareToolCall","len(artifact) > b.ArtifactBytes","len(artifact) >= b.ArtifactBytes",["TestToolCallCarriedStringAndAggregateCeilings"])
    for field in ["name","arguments","inputResponses","requestState"]:
        function_edit("omit-"+field,api,"PrepareToolCall",'if member.Key != "_meta" {','if member.Key != "_meta" && member.Key != '+json.dumps(field)+' {')
    function_edit("forward-metadata",api,"PrepareToolCall",'if member.Key != "_meta" {','if true || member.Key != "_meta" {')
    nested='if member.Key=="arguments"{if original,ok:=member.Val.(Obj);ok{filtered:=Obj{};for _,item:=range original{if item.Key!="_meta"{filtered=append(filtered,item)}};member.Val=filtered}}\n dispatch = append(dispatch, member)'
    function_edit("strip-nested-metadata",api,"PrepareToolCall","dispatch = append(dispatch, member)",nested)
    observer=["TestToolCallSourceOrderObservation"]
    function_edit("noncharacter-scan",api,"PrepareToolCall","!toolCallIJSON(frame)","false && !toolCallIJSON(frame)")
    function_edit("noncharacter-fdd0",api,"toolCallCharacterString","r >= 0xfdd0 && r <= 0xfdef ||","false ||")
    function_edit("noncharacter-plane-fffe",api,"toolCallCharacterString","r&0xffff == 0xfffe ||","false ||")
    function_edit("noncharacter-plane-ffff",api,"toolCallCharacterString","r&0xffff == 0xffff","false")
    function_edit("json-refusal-hashes",api,"PrepareToolCall","frame, err := JsonDecode(raw, &b)\n\tif err != nil {","frame, err := JsonDecode(raw, &b)\n\tif err != nil {\n _,_=ArtifactDigest(raw,&b)",observer)
    function_edit("noncharacter-refusal-canonicalizes",api,"PrepareToolCall","if !toolCallIJSON(frame) {","if !toolCallIJSON(frame) {\n _,_=JcsEncode(frame,&b)",observer)
    function_edit("noncharacter-refusal-hashes",api,"PrepareToolCall","if !toolCallIJSON(frame) {","if !toolCallIJSON(frame) {\n _,_=ArtifactDigest(raw,&b)",observer)
    old="if _, err = canonicalRequestBytes(ctx.Operation, arguments, b); err != nil {\n\t\treturn PreparedToolCall{}, ErrInvalid\n\t}\n\tdigest, err := ArtifactDigest(artifact, &b)"
    new="digest, err := ArtifactDigest(artifact, &b)\n if _, preflightErr := canonicalRequestBytes(ctx.Operation,arguments,b);preflightErr!=nil{return PreparedToolCall{},ErrInvalid}"
    function_edit("hash-before-typed-preflight",api,"PrepareToolCall",old,new,observer)
    # The positive control proves the complete named runtime profile ran.
    # Any failure in that same profile is a valid differential witness; no
    # compiler, skip, panic, or missing-test acceptance rule is changed.
    runtime_witnesses = tool_call_required_tests() - {"TestToolCallCompilerBoundary"}
    for mutant in mutants:
        mutant["requires_failure"] = sorted(set(mutant["requires_failure"]) | runtime_witnesses)
    return mutants



def query_projection_required_tests():
    tests=set()
    for path in MODULE.glob("query_projection*_test.go"):
        tests.update(re.findall(r"^func (TestQuery\w+)\(",path.read_text(),re.M))
    anchors={"TestQueryProjectionColdCorpus","TestQueryProjectionCompilerBoundary",
             "TestQuerySelectorReachabilityWithActualSignedProofs",
             "TestQueryProjectionDoesNotPromiseArtifactSuccess"}
    if not anchors <= tests:
        raise ValueError("query test inventory missed known positive anchors")
    return tests


def query_projection_mutations():
    mutants=[];api="query_projection.go"
    witnesses=sorted(query_projection_required_tests()-{"TestQueryProjectionCompilerBoundary"})
    def edit(name,function,needle,replacement,file=api):
        source=(MODULE/file).read_text();start=source.index("func "+function+"(")
        end=source.find("\nfunc ",start+1);end=len(source) if end<0 else end;old=source[start:end]
        if old.count(needle)!=1:raise ValueError(name+": query function target must match exactly once")
        new=old.replace(needle,replacement,1)
        mutants.append(dict(name="query-"+name,edits=[(file,old,new)],requires_failure=witnesses))
    edit("source-minimum-preflight","ProjectQuery", "if err = queryProjectionMinimum(projected, b); err != nil {", "if err = queryProjectionMinimum(projected, b); false && err != nil {")
    edit("minimum-operation","queryProjectionMinimum", 'canonicalRequestBytes("q", projected, b)', 'canonicalRequestBytes("", projected, b)')
    edit("artifact-minimum-preflight","queryProjectionEncode", "if err := queryProjectionMinimum(projected, b); err != nil {", "if err := queryProjectionMinimum(projected, b); false && err != nil {")
    edit("artifact-json-exact-ceiling","queryProjectionEncode", "len(raw) > b.JSONBytes", "len(raw) >= b.JSONBytes")
    edit("artifact-byte-ceiling","queryProjectionEncode", "len(raw) > b.ArtifactBytes", "false")
    edit("artifact-readback","queryProjectionEncode", "if _, err = JsonDecode(raw, &b); err != nil {", "if _, err = JsonDecode(raw, &b); false && err != nil {")
    # Both exact-byte comparisons enforce one canonical input family. Remove
    # them together so the second comparison cannot mask the first mutation.
    edit("decode-canonical-bytes","DecodeQueryArtifact", "string(raw) != string(canonical)", "false && string(raw) != string(canonical)")
    mutant=mutants.pop();file,old,new=mutant["edits"][0]
    needle="string(raw) != string(again)"
    if new.count(needle)!=1:raise ValueError("query decode second canonical target")
    mutant["edits"]=[(file,old,new.replace(needle,"false && string(raw) != string(again)",1))];mutants.append(mutant)
    edit("query-field-count","queryProjectionQuery", "len(object) != 7", "len(object) != 6")
    edit("page-name","queryProjectionQuery", 'member.Key != "limit" && member.Key != "offset"', 'false')
    edit("page-negative","queryProjectionQuery", "!ok || n < 0", "!ok || n < -1")
    edit("page-float","queryProjectionQuery", "n, ok := member.Val.(Int)", "n, ok := member.Val.(Int)\n if f,isFloat:=member.Val.(Float);isFloat{n=Int(f);ok=true}")
    for field in ["resource","field","arguments","filter","selections","sort","page"]:
        variable={"sort":"sorting"}.get(field,field)
        edit("omit-"+field,"queryProjectionQuery", 'Key: "'+field+'", Val: '+variable, 'Key: "'+field+'", Val: Null{}')
        mutant=mutants[-1];file,old,new=mutant["edits"][0]
        marker="\n\treturn Obj{\n"
        if new.count(marker)!=1:raise ValueError("query omission return target")
        # Retain validation and satisfy the actual Go compiler even when this
        # field was the last use. Only its returned contribution is replaced.
        mutant["edits"]=[(file,old,new.replace(marker,"\n\t_ = "+variable+marker,1))]
    for field in ["limit","offset"]:
        needle='\treturn Obj{\n'
        replacement='\tfilteredPage:=Obj{};for _,member:=range page{if member.Key!="'+field+'"{filteredPage=append(filteredPage,member)}};page=filteredPage\n\treturn Obj{\n'
        edit("omit-page-"+field,"queryProjectionQuery",needle,replacement)
    edit("boolean-kind","queryProjectionValue", 'case Str("boolean"):', 'case Str("boolean"):\n if v,ok:=token[1].(Int);ok{return v,nil}')
    edit("integer-kind","queryProjectionValue", 'case Str("integer"):', 'case Str("integer"):\n if v,ok:=token[1].(Float);ok{return v,nil}')
    edit("source-float-from-integer","queryProjectionValue", "if source {\n\t\t\t\treturn nil, ErrInvalid", "if source && false {\n\t\t\t\treturn nil, ErrInvalid")
    edit("float-retag","queryProjectionValue", "case Float:\n\t\t\treturn v, nil", "case Float:\n\t\t\treturn Int(v), nil")
    edit("string-kind","queryProjectionValue", 'case Str("string"):', 'case Str("string"):\n if v,ok:=token[1].(Int);ok{return v,nil}')
    edit("enum-empty","queryProjectionValue", "ok && len(v) > 0", "ok")
    edit("enum-phase-reversed","queryProjectionValue", "if !source {", "if source {")
    edit("enum-name","queryProjectionValue", "ok && len(v) > 0 {\n\t\t\treturn v, nil", 'ok && len(v) > 0 {\n\t\t\treturn Str("internal"), nil')
    edit("container-phase","queryProjectionValue", '(source && tag != Str("list")) || (!source && tag != Str("array"))', "false")
    edit("unknown-descriptor","queryProjectionValue", "\n\treturn nil, ErrInvalid\n}", "\n\treturn Null{}, nil\n}")
    edit("empty-path","queryProjectionPath", "len(segments) == 0 ||", "false ||")
    edit("path-count","queryProjectionPath", "len(segments) > b.PathSegments", "false")
    edit("empty-segment","queryProjectionPath", "len(s) == 0 ||", "false ||")
    edit("path-value-name-bound","queryProjectionPath", "len(s) > b.StringBytes", "len(s) > b.KeyBytes")
    edit("sort-direction","queryProjectionSort", 'pair[1] != Str("asc") && pair[1] != Str("desc")', "false")
    edit("repeated-sort-path","queryProjectionSort", "if _, duplicate := seen[key]; duplicate {", "if _, duplicate := seen[key]; false && duplicate {")
    edit("sort-precedence","queryProjectionSort", "return pairs, nil", "reversed:=append(Arr{},pairs...);for i,j:=0,len(reversed)-1;i<j;i,j=i+1,j-1{reversed[i],reversed[j]=reversed[j],reversed[i]};return reversed,nil")
    edit("truth-arity","queryProjectionFilter", "if len(node) != 1 {", "if len(node) < 1 {")
    edit("boolean-empty-children","queryProjectionFilter", "!ok || len(children) == 0", "!ok")
    edit("not-arity","queryProjectionFilter", 'case Str("not"):\n\t\tif len(node) != 2 {', 'case Str("not"):\n\t\tif len(node) < 2 {')
    edit("null-equality","queryProjectionFilter", 'isNull && (operator == Str("eq") || operator == Str("ne"))', 'false && isNull && (operator == Str("eq") || operator == Str("ne"))')
    edit("empty-in","queryProjectionFilter", "!ok || len(values) == 0", "!ok")
    edit("omit-comparison-path","queryProjectionFilter", "return Arr{operator, node[1], operand}, nil", "return Arr{operator, Arr{}, operand}, nil")
    edit("omit-comparison-literal","queryProjectionFilter", "return Arr{operator, node[1], operand}, nil", "return Arr{operator, node[1], Null{}}, nil")
    edit("omit-filter-operator","queryProjectionFilter", "return Arr{operator, node[1], operand}, nil", 'return Arr{Str("eq"), node[1], operand}, nil')
    edit("flatten-junction","queryProjectionFilter", "return Arr{operator, ordered}, nil", "if len(ordered)==1{return ordered[0],nil};return Arr{operator, ordered}, nil")
    edit("junction-dedup","queryProjectionFilter", "queryProjectionOrder(out, b, false, !source)", "queryProjectionOrder(out, b, true, !source)")
    edit("in-dedup","queryProjectionFilter", "queryProjectionOrder(out, b, true, !source)", "queryProjectionOrder(out, b, false, !source)")
    edit("selection-dedup","queryProjectionQuery", "queryProjectionOrder(selections, b, true, !source)", "queryProjectionOrder(selections, b, false, !source)")
    edit("utf16-collection-order","queryProjectionOrder", "keyed[i].canonical < keyed[j].canonical", "utf16Less(keyed[i].canonical,keyed[j].canonical)")
    edit("untyped-collection-key","queryProjectionOrder", "JcsEncode(typedProjection(value), &b)", "JcsEncode(value, &b)")
    edit("strict-output-order","queryProjectionOrder", "if strict && (", "if false && strict && (")
    edit("strict-output-duplicates","queryProjectionOrder", "if strict && len(out) != len(values)", "if false && strict && len(out) != len(values)")
    edit("integer-positive-magnitude","(e *jcsEncoder) encode", "val > Int(e.b.IntegerMagnitude) ||", "false ||", "jcs.go")
    edit("integer-negative-magnitude","(e *jcsEncoder) encode", "val < Int(-e.b.IntegerMagnitude)", "false", "jcs.go")
    edit("duplicate-member","(e *jcsEncoder) encode", "if _, dup := seen[m.Key]; dup {", "if _, dup := seen[m.Key]; false && dup {", "jcs.go")
    edit("unicode","encodeJcsString", "if !utf8.ValidString(s) {", "if false && !utf8.ValidString(s) {", "jcs.go")
    # The byte-loop fallback independently rejects invalid UTF-8. This one
    # family mutation disables both rejection sites rather than counting a
    # survivor masked by the second site as coverage of the first.
    mutant=mutants.pop();file,old,new=mutant["edits"][0]
    needle="if r == utf8.RuneError && size == 1 {"
    if new.count(needle)!=1:raise ValueError("query UTF-8 fallback target")
    mutant["edits"]=[(file,old,new.replace(needle,"if false && r == utf8.RuneError && size == 1 {",1))];mutants.append(mutant)
    edit("float-positive-magnitude","floatToECMAScript", "if math.Abs(f) > float64(magnitudeBound) {", "if f < 0 && math.Abs(f) > float64(magnitudeBound) {", "jcs.go")
    edit("float-negative-magnitude","floatToECMAScript", "if math.Abs(f) > float64(magnitudeBound) {", "if f >= 0 && math.Abs(f) > float64(magnitudeBound) {", "jcs.go")
    edit("float-nonfinite","floatToECMAScript", 'if math.IsNaN(f) || math.IsInf(f, 0) {\n\t\treturn "", ErrInvalid', 'if math.IsNaN(f) || math.IsInf(f, 0) {\n\t\treturn "0", nil', "jcs.go")
    edit("source-array-exact-ceiling","queryProjectionSourceArray", "queryProjectionSourceContainer(len(values), b.ArrayItems, b, depth, nodes)", "queryProjectionSourceContainer(len(values)+1, b.ArrayItems, b, depth, nodes)")
    edit("transformed-node-exact-ceiling","(e *jcsEncoder) encode", "e.nodes > e.b.TotalNodes", "e.nodes >= e.b.TotalNodes", "jcs.go")
    return mutants



def query_projection_source_budget_mutations():
    mutants=[];file="query_projection.go"
    witnesses=sorted(query_projection_required_tests()-{"TestQueryProjectionCompilerBoundary"})
    def edit(name,function,needle,replacement):
        source=(MODULE/file).read_text();start=source.index("func "+function+"(")
        end=source.find("\nfunc ",start+1);end=len(source) if end<0 else end;old=source[start:end]
        if old.count(needle)!=1:raise ValueError(name+": source-budget target must match exactly once")
        mutants.append(dict(name="query-source-budget-"+name,edits=[(file,old,old.replace(needle,replacement,1))],requires_failure=witnesses))
    edit("caller-source-bounds","ProjectQuery", "queryProjectionSourceShape(normalizedQuery, b, 1, &nodes)", "queryProjectionSourceShape(normalizedQuery, BoundsMaximum(), 1, &nodes)")
    edit("descriptor-wrapper-count","queryProjectionSourceValue", "*nodes += 1", "*nodes += 3")
    edit("scalar-node-omission","queryProjectionSourceValue", "*nodes += 1", "*nodes += 0")
    edit("root-node-omission","queryProjectionSourceShape", "members, ok := value.(Obj)", "members, ok := value.(Obj)\n *nodes -= 1")
    edit("object-node-omission","queryProjectionSourceMembers", "members, ok := value.(Obj)", "members, ok := value.(Obj)\n *nodes -= 1")
    edit("array-node-omission","queryProjectionSourceArray", "values, ok := value.(Arr)", "values, ok := value.(Arr)\n *nodes -= 1")
    edit("filter-node-omission","queryProjectionSourceFilter", "parts, ok := value.(Arr)", "parts, ok := value.(Arr)\n *nodes -= 1")
    edit("container-node-limit","queryProjectionSourceContainer", "*nodes <= b.TotalNodes &&", "true &&")
    edit("scalar-node-limit","queryProjectionSourceValue", "return *nodes <= b.TotalNodes", "return true")
    edit("source-depth-limit","queryProjectionSourceContainer", "depth <= b.Depth &&", "true &&")
    edit("source-width-limit","queryProjectionSourceContainer", "length <= maximum", "true")
    edit("source-width-exact","queryProjectionSourceArray", "queryProjectionSourceContainer(len(values), b.ArrayItems, b, depth, nodes)", "queryProjectionSourceContainer(len(values)+1, b.ArrayItems, b, depth, nodes)")
    edit("ordinary-root-global-nodes","queryProjectionSourceShape", "requestProjectionShape(member.Val, b, depth+1, nodes)", "requestProjectionShape(member.Val, b, depth+1, new(int))")
    edit("ordinary-filter-global-nodes","queryProjectionSourceFilter", "requestProjectionShape(item, b, depth+1, nodes)", "requestProjectionShape(item, b, depth+1, new(int))")
    edit("arguments-as-raw-DTO","queryProjectionSourceShape", "queryProjectionSourceMembers(member.Val, b, depth+1, nodes)", "requestProjectionShape(member.Val, b, depth+1, nodes)")
    edit("filter-as-raw-DTO","queryProjectionSourceShape", "queryProjectionSourceFilter(member.Val, b, depth+1, nodes)", "requestProjectionShape(member.Val, b, depth+1, nodes)")
    edit("list-wrapper-depth","queryProjectionSourceValue", "queryProjectionSourceArray(token[1], b, depth, nodes, false)", "queryProjectionSourceArray(token[1], b, depth+1, nodes, false)")
    edit("object-wrapper-depth","queryProjectionSourceValue", "queryProjectionSourceMembers(token[1], b, depth, nodes)", "queryProjectionSourceMembers(token[1], b, depth+1, nodes)")
    old="if !requestProjectionShape(item, b, depth+1, nodes) {"
    new='if index==1{if path,ok:=item.(Arr);ok&&len(path)==2&&path[0]==Str("integer"){if !queryProjectionSourceValue(item,b,depth+1,nodes){return false};continue}}\n '+old
    edit("path-kind-name-misparse","queryProjectionSourceFilter",old,new)
    edit("junction-children-as-descriptors","queryProjectionSourceFilter", "queryProjectionSourceArray(item, b, depth+1, nodes, true)", "queryProjectionSourceArray(item, b, depth+1, nodes, false)")
    return mutants


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source_identity():
    paths = sorted(MODULE.rglob("*.go")) + [MODULE / "go.mod", Path(__file__).resolve()]
    if (MODULE / "go.sum").is_file():
        paths.append(MODULE / "go.sum")
    corpus = ROOT / "conformance/priv/conformance/application-profiles/detached-artifact-digests/index.json"
    if corpus.is_file():
        paths.append(corpus)
    tool_corpus = ROOT / "conformance/priv/conformance/application-profiles/tool-call-artifact/index.json"
    if tool_corpus.is_file():
        paths.append(tool_corpus)
    query_test = MODULE / "query_projection_corpus_test.go"
    if query_test.is_file():
        match = re.search(r'const queryProjectionCorpusRoot = "([^"]+)"', query_test.read_text())
        if match:
            query_index = (MODULE / match.group(1) / "index.json").resolve()
            if query_index.is_file():
                paths.append(query_index)
    return {str(path.relative_to(ROOT)): digest(path.read_bytes()) for path in paths}


def execute(evidence, label, pattern, edits=()):
    owners = {}
    for file, needle, replacement in edits:
        path = (MODULE / file).resolve()
        if path.parent != MODULE:
            raise ValueError("mutation owner must be a root SDK source file")
        original, mutated = owners.get(path, (path.read_text(), path.read_text()))
        if mutated.count(needle) != 1:
            raise ValueError(label + ": target must match exactly once in " + file)
        owners[path] = (original, mutated.replace(needle, replacement, 1))
    with tempfile.TemporaryDirectory(prefix="overlay-", dir=evidence) as temporary:
        folder = Path(temporary)
        replacement_map = {}
        source_records = []
        for index, (path, (original, mutated)) in enumerate(owners.items()):
            overlay = folder / (str(index) + "-" + path.name)
            overlay.write_text(mutated)
            replacement_map[str(path)] = str(overlay)
            source_records.append({"owner": str(path.relative_to(ROOT)),
                                   "original_sha256": digest(original.encode()),
                                   "overlay_sha256": digest(mutated.encode())})
        overlay_path = folder / "overlay.json"
        overlay_path.write_text(json.dumps({"Replace": replacement_map}, indent=2) + "\n")
        command = ["go", "test", "-mod=readonly", "-count=1", "-json", "-run", pattern]
        query_execution = "TestQuery" in pattern or label.startswith("query-compile:")
        if query_execution:
            command.append("-timeout=110s")
        if replacement_map:
            command.append("-overlay=" + str(overlay_path))
        command.append(".")
        environment = dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="",
                           BAP_GO_SOURCE_OVERLAY=str(overlay_path) if replacement_map else "")
        result = subprocess.run(command, cwd=MODULE, env=environment, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                timeout=115 if query_execution else None)
        events = []
        for line in result.stdout.splitlines():
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        started = {event["Test"] for event in events if event.get("Action") == "run"
                   and event.get("Test") and "/" not in event["Test"]}
        failed = {event["Test"] for event in events if event.get("Action") == "fail"
                  and event.get("Test") and "/" not in event["Test"]}
        skipped = [event.get("Test", "") for event in events if event.get("Action") == "skip"]
        receipt = dict(label=label, command=command, cwd=str(MODULE), exit_code=result.returncode,
                       controlled_environment={"GOTOOLCHAIN":"local", "GOFLAGS":""},
                       source_owner_overlays=source_records, edits=edits,
                       started=sorted(started), failed=sorted(failed), skipped=skipped,
                       output=result.stdout, temporary_files="removed after this execution",
                       _overlay_sources={str(path.relative_to(ROOT)):mutated for path,(_,mutated) in owners.items()})
    return result, started, failed, skipped, receipt


def main():
    choices = ([], ["--recovery"], ["--ingestion"], ["--tool-call"], ["--query-projection"], ["--query-projection", "--source-budget"])
    if sys.argv[1:] not in choices:
        print("usage: detached_artifact_mutations.py [--recovery|--ingestion|--tool-call|--query-projection [--source-budget]]")
        return 1
    option = sys.argv[1:]
    identities = source_identity()
    identity = digest(json.dumps(identities, sort_keys=True).encode())
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    lane = "go-query-source-budget-mutations" if option == ["--query-projection", "--source-budget"] else "go-query-projection-mutations" if option == ["--query-projection"] else "go-recovery-mutations" if option == ["--recovery"] else "go-ingestion-mutations" if option == ["--ingestion"] else "go-tool-call-mutations" if option == ["--tool-call"] else "go-artifact-mutations"
    evidence = ROOT / "artifacts/artifact-verification" / lane / (stamp + "-" + identity)
    evidence.mkdir(parents=True)
    version = subprocess.run(["go", "version"], env=dict(os.environ, GOTOOLCHAIN="local", GOFLAGS=""),
                             text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if option in (["--query-projection"], ["--query-projection", "--source-budget"]):
        required = query_projection_required_tests()
        pattern = "^TestQuery"
        mutants = query_projection_source_budget_mutations() if "--source-budget" in option else query_projection_mutations()
        once = {"TestQueryProjectionCompilerBoundary"}
    elif option == ["--recovery"]:
        required = set(RECOVERY_REQUIRED_TESTS)
        pattern = "^TestRecovery"
        mutants = RECOVERY_MUTATIONS
        once = {"TestRecoveryCompilerBoundary", "TestRecoveryCanonicalPEncodedOnce"}
    elif option == ["--ingestion"]:
        required = set(INGESTION_REQUIRED_TESTS)
        pattern = "^TestIngestion"
        mutants = ingestion_mutations()
        once = {"TestIngestionCompilerBoundary"}
    elif option == ["--tool-call"]:
        required = tool_call_required_tests()
        pattern = "^TestToolCall"
        mutants = tool_call_mutations()
        once = {"TestToolCallCompilerBoundary"}
    else:
        required = set()
        pattern = "^(TestArtifact|TestDetachedArtifact)"
        mutants = [{"name":name, "edits":[(file,needle,replacement)], "requires_failure":[]}
                   for name,file,needle,replacement in MUTATIONS]
        once = set()
    records = []
    summary = dict(state="running", lane=lane, expected_mutants=len(mutants), executed=0, killed=0,
                   source_identity=identity, source_files=identities, toolchain=version.stdout,
                   executions=records)
    print("mutation aggregate:", evidence / "receipt.json", flush=True)
    def save():
        (evidence / "receipt.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    def finish(status, message):
        unchanged = source_identity() == identities
        if not unchanged:
            status, message = 1, "working source changed during mutation execution"
        summary.update(state="passed" if status == 0 else "failed", message=message,
                       working_source_unchanged=unchanged)
        save()
        print(message, flush=True)
        return status
    def observe(label, pattern, edits=()):
        base = tool_call_observation_edits() if option == ["--tool-call"] else []
        result, started, failed, skipped, receipt = execute(evidence,label,pattern,[*base,*edits])
        records.append(receipt)
        return result, started, failed, skipped
    if version.returncode:
        return finish(1, "Go toolchain prerequisite failed")
    try:
        if option in (["--query-projection"], ["--query-projection", "--source-budget"]):
            summary.update(compile_preflight_expected=len(mutants), compile_preflight_executed=0,
                           compile_preflight_invalid=0)
            for mutant in mutants:
                result, started, failed, skipped = observe("query-compile:"+mutant["name"], "^$", mutant["edits"])
                summary["compile_preflight_executed"] += 1
                records[-1]["phase"] = "compiler_preflight_only_not_mutation_kill"
                if result.returncode or started or failed or skipped:
                    summary["compile_preflight_invalid"] += 1
                    save()
                    print(mutant["name"]+": compiler-invalid preflight; not a kill",flush=True)
                else:
                    records[-1].pop("_overlay_sources")
                    save()
            if summary["compile_preflight_invalid"]:
                return finish(1,"query compiler preflight invalid; runtime battery not started")
            print("query compiler preflight: "+str(len(mutants))+" overlays compiled; zero runtime tests invoked",flush=True)
        control, started, failed, skipped = observe("control",pattern)
        if control.returncode or failed or skipped or not started or not required <= started:
            return finish(1, "control/prerequisite failed; no mutation acceptance")
        records[-1].pop("_overlay_sources")
        tests = required - once if required else started
        if required:
            pattern = "^(" + "|".join(sorted(tests)) + ")$"
        for mutant in mutants:
            result, started, failed, skipped = observe(mutant["name"],pattern,mutant["edits"])
            summary["executed"] += 1
            intended = set(mutant["requires_failure"])
            valid = (result.returncode == 1 and not skipped and tests <= started and bool(failed)
                     and "[build failed]" not in result.stdout and "panic:" not in result.stdout
                     and (not intended or bool(failed & intended)))
            if not valid:
                return finish(1, mutant["name"] + ": survived or invalid execution; inspect aggregate receipt")
            records[-1].pop("_overlay_sources")
            summary["killed"] += 1
            save()
            print(mutant["name"] + ": killed by " + ", ".join(sorted(failed)),flush=True)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return finish(1, "mutation instrument failure: " + str(error))
    if option in (["--tool-call"], ["--query-projection"], ["--query-projection", "--source-budget"]):
        result, started, failed, skipped = observe("restored-control",pattern)
        if result.returncode or failed or skipped or not tests <= started:
            return finish(1,"restored " + lane + " control failed")
        records[-1].pop("_overlay_sources")
        summary["restored_control_passed"] = True
    return finish(0, lane + ": " + str(len(mutants)) + " mutants killed")


if __name__ == "__main__":
    sys.exit(main())
