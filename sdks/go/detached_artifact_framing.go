package verifier

import (
	"crypto/sha256"
	"encoding/binary"
)

// Active artifact-profile domains share one private owner. Only purpose-specific
// closed constructions are exposed through their public APIs.
const (
	artifactDomain = "BAP-ARTIFACT-PROOF\x00ARTIFACT\x00"
	recoveryDomain = "BAP-ARTIFACT-PROOF\x00RECOVERY\x00"

	ingestionDomain = "BAP-ARTIFACT-PROOF\x00INGESTION\x00"
)

// artifactHashWriter is private and receives only the actual SHA-256 state.
// It keeps framing independent of an aggregate buffer without any public hook.
type artifactHashWriter interface {
	Write([]byte) (int, error)
}

// artifactFramedLength checks L(x)=uint64be(len(x))||x before writing a length.
// Nested constructions can frame this total and stream the same parts directly;
// no aggregate facts/record/preimage buffer is required by later consumers.
func artifactFramedLength(parts ...[]byte) (uint64, error) {
	var total uint64
	const maximum = ^uint64(0)
	for _, part := range parts {
		n := uint64(len(part))
		if total > maximum-8 || n > maximum-8-total {
			return 0, ErrInvalid
		}
		total += 8 + n
	}
	return total, nil
}

func writeArtifactLength(h artifactHashWriter, length uint64) {
	var header [8]byte
	binary.BigEndian.PutUint64(header[:], length)
	_, _ = h.Write(header[:])
}

// Only private callers write already validated fields after checking lengths.
func writeArtifactFrames(h artifactHashWriter, parts ...[]byte) {
	for _, part := range parts {
		writeArtifactLength(h, uint64(len(part)))
		_, _ = h.Write(part)
	}
}

func hashArtifactFrames(domain string, parts ...[]byte) ([32]byte, error) {
	length, err := artifactFramedLength(parts...)
	if err != nil || length > ^uint64(0)-uint64(len(domain)) {
		return [32]byte{}, ErrInvalid
	}
	h := sha256.New()
	_, _ = h.Write([]byte(domain))
	writeArtifactFrames(h, parts...)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}

// ingestionSignedBytes uses two's-complement conversion after the caller has
// checked the signed native value against resolved symmetric magnitude limits.
func ingestionSignedBytes(value int64) [8]byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], uint64(value))
	return out
}

func ingestionReferencePrepared(f ArtifactFacts, r IngestionRecord) ([32]byte, error) {
	version, issued, notBefore, expires, proof, evaluated := ingestionSignedBytes(int64(f.Version)), ingestionSignedBytes(f.IssuedAt), ingestionSignedBytes(f.NotBefore), ingestionSignedBytes(f.ExpiresAt), ingestionSignedBytes(f.ProofIssuedAt), ingestionSignedBytes(r.EvaluationTime)
	facts := [][]byte{version[:], []byte(f.Issuer), []byte(f.GrantID), []byte(f.MatchedAudience), f.IssuerKeyFingerprint[:], f.HolderThumbprint[:], issued[:], notBefore[:], expires[:], []byte(f.ProofID), []byte(f.InvocationID), []byte(f.Operation), proof[:], f.GrantHash[:], f.RequestHash[:], f.ArtifactDigest[:], []byte(f.ArtifactFormat)}
	record := [][]byte{[]byte(r.RecordID), evaluated[:]}
	var tag byte
	var retention [][]byte
	switch retained := r.Retention.(type) {
	case RetainedBytesDigest:
		tag = 0
		retention = [][]byte{retained.Digest[:]}
	case RetainedPointer:
		tag = 1
		retention = [][]byte{[]byte(retained.Location), []byte(retained.Generation)}
	default:
		return [32]byte{}, ErrInvalid
	}
	factsLength, err := artifactFramedLength(facts...)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	recordLength, err := artifactFramedLength(record...)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	retentionLength, err := artifactFramedLength(retention...)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	// These are actual lengths derived from actual bounded byte slices. Check the
	// whole streamed preimage before any prefix/header is written, without adding
	// untrusted lengths or allocating aggregate facts/record/preimage buffers.
	total := uint64(len(ingestionDomain))
	const maximum = ^uint64(0)
	for _, size := range [...]uint64{8, factsLength, 8, recordLength, 1, retentionLength} {
		if size > maximum-total {
			return [32]byte{}, ErrInvalid
		}
		total += size
	}
	h := sha256.New()
	_, _ = h.Write([]byte(ingestionDomain))
	writeArtifactLength(h, factsLength)
	writeArtifactFrames(h, facts...)
	writeArtifactLength(h, recordLength)
	writeArtifactFrames(h, record...)
	_, _ = h.Write([]byte{tag})
	writeArtifactFrames(h, retention...)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest, nil
}
