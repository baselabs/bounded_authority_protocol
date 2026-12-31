package verifier

import "crypto/subtle"

// RecoveryMembers is the authority service's independently derived expected
// context for the fingerprint. It is a plain value and authorizes nothing.
// Scope/caller identity come from authenticated host context, never the proof.
type RecoveryMembers struct {
	AuthorityScope string
	CallerIdentity string
	InvocationID   string
	GrantHash      [32]byte
	ArtifactDigest [32]byte
	ArtifactFormat string
	Operation      string
	CastArguments  Value
}

// RecoveryContext supplies the host's authenticated stable scope/caller and
// normalized argument projection beside facts established by raw verification.
type RecoveryContext struct {
	AuthorityScope string
	CallerIdentity string
	CastArguments  Value
}

// RecoveryFingerprint identifies bounded expected artifact work. It does not
// verify credentials, reserve replay, consult state, or authorize an effect.
func RecoveryFingerprint(m RecoveryMembers, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	body, err := recoveryCanonicalBytes(m, b)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	return recoveryFingerprintPrepared(m, body)
}

// RecoveryFingerprintForFacts checks the facts value contract and its request
// binding, then uses the same framing core as RecoveryFingerprint. P is encoded
// once and reused for the native request hash check and recovery construction.
func RecoveryFingerprintForFacts(f ArtifactFacts, c RecoveryContext, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || !validArtifactFacts(f, b) {
		return [32]byte{}, ErrInvalid
	}
	m := RecoveryMembers{
		AuthorityScope: c.AuthorityScope,
		CallerIdentity: c.CallerIdentity,
		InvocationID:   f.InvocationID,
		GrantHash:      f.GrantHash,
		ArtifactDigest: f.ArtifactDigest,
		ArtifactFormat: f.ArtifactFormat,
		Operation:      f.Operation,
		CastArguments:  c.CastArguments,
	}
	body, err := recoveryCanonicalBytes(m, b)
	if err != nil {
		return [32]byte{}, ErrInvalid
	}
	request := requestDigestFromCanonical(body)
	if subtle.ConstantTimeCompare(request[:], f.RequestHash[:]) != 1 {
		return [32]byte{}, ErrInvalid
	}
	return recoveryFingerprintPrepared(m, body)
}

func recoveryCanonicalBytes(m RecoveryMembers, b Bounds) ([]byte, error) {
	// Reuse the existing corrected generic StringOrURI predicate used by other
	// sibling profiles. Plain UTF-8 identifiers may contain NUL; colon-bearing
	// identifiers must satisfy the URI grammar. Frozen legacy helpers are intact.
	if !validRoleAttestationStringOrURI(m.AuthorityScope, b.IdentifierBytes) ||
		!validRoleAttestationStringOrURI(m.CallerIdentity, b.IdentifierBytes) ||
		!validUUID(m.InvocationID) ||
		m.GrantHash == ([32]byte{}) || m.ArtifactDigest == ([32]byte{}) ||
		!validOperationName(m.ArtifactFormat, b.OperationBytes) {
		return nil, ErrInvalid
	}
	return canonicalRequestBytes(m.Operation, m.CastArguments, b)
}

func recoveryFingerprintPrepared(m RecoveryMembers, body []byte) ([32]byte, error) {
	// Operation occurs only inside P. Hashes are raw bytes, never base64url.
	// Proof ID/time/nonce/signature, audience and holder have no frame positions.
	return hashArtifactFrames(recoveryDomain,
		[]byte(m.AuthorityScope), []byte(m.CallerIdentity), []byte(m.InvocationID),
		m.GrantHash[:], m.ArtifactDigest[:], []byte(m.ArtifactFormat), body)
}
