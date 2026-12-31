package verifier

// validArtifactFacts validates the closed facts value contract, not its
// provenance. The preceding raw-envelope verifier establishes meaning. The Go
// type fixes all digest widths and integral time types; only the named grant and
// artifact digests have a nonzero requirement. This guard is shared with later
// artifact constructions rather than reinterpreting credentials or live state.
func validArtifactFacts(f ArtifactFacts, b Bounds) bool {
	return f.Version == 2 && f.Authorization == AuthorizationNotEvaluated &&
		validArtifactFactIdentifier(f.Issuer, b) &&
		validArtifactFactIdentifier(f.GrantID, b) &&
		validArtifactFactIdentifier(f.MatchedAudience, b) &&
		validArtifactFactIdentifier(f.ProofID, b) &&
		validUUID(f.InvocationID) &&
		validOperationName(f.Operation, b.OperationBytes) &&
		validOperationName(f.ArtifactFormat, b.OperationBytes) &&
		f.GrantHash != ([32]byte{}) && f.ArtifactDigest != ([32]byte{}) &&
		coherentGrantTimes(f.IssuedAt, f.NotBefore, f.ExpiresAt)
}

// Share the exact native StringOrURI value rule used by grant and proof paths.
func validArtifactFactIdentifier(value string, b Bounds) bool {
	return validStringOrURI(value, b.IdentifierBytes)
}
