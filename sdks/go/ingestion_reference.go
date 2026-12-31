package verifier

import "unicode/utf8"

// Retention is the closed retention alternative accepted by ingestion hashing.
// Implemented values are RetainedBytesDigest and RetainedPointer; the exact
// dynamic type is checked at the API because Go embedding can promote methods.
type Retention interface{ isArtifactRetention() }

// RetainedBytesDigest is ArtifactDigest over exact retained bytes. It is not a
// live storage assertion, and a caller-supplied digest cannot prove provenance.
type RetainedBytesDigest struct{ Digest [32]byte }

func (RetainedBytesDigest) isArtifactRetention() {}

// RetainedPointer is an opaque host-qualified location and immutable generation.
// Neither string is normalized or dereferenced by this pure construction.
type RetainedPointer struct{ Location, Generation string }

func (RetainedPointer) isArtifactRetention() {}

// IngestionRecord binds the host's record identity and trusted arrival time to
// its explicit retained-evidence reference. It grants no operational authority.
type IngestionRecord struct {
	RecordID       string
	EvaluationTime int64
	Retention      Retention
}

// IngestionReferenceDigest checks the facts value contract and the closed
// record, then hashes all 17 evidence values and the tagged retention reference.
// It does not establish facts provenance or recompute a request/argument binding.
func IngestionReferenceDigest(f ArtifactFacts, r IngestionRecord, bounds *Bounds) (digest [32]byte, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil || !validArtifactFacts(f, b) || !validIngestionIntegers(f, r, b) || !validIngestionRecord(r, b) {
		return [32]byte{}, ErrInvalid
	}
	return ingestionReferencePrepared(f, r)
}

func ingestionIntegerWithinBounds(value int64, b Bounds) bool {
	// Comparison, not abs(value), also refuses MinInt64 without signed overflow.
	limit := int64(b.IntegerMagnitude)
	return value >= -limit && value <= limit
}
func validIngestionIntegers(f ArtifactFacts, r IngestionRecord, b Bounds) bool {
	for _, value := range [...]int64{int64(f.Version), f.IssuedAt, f.NotBefore, f.ExpiresAt, f.ProofIssuedAt, r.EvaluationTime} {
		if !ingestionIntegerWithinBounds(value, b) {
			return false
		}
	}
	return true
}
func validIngestionRecord(r IngestionRecord, b Bounds) bool {
	if !validStringOrURI(r.RecordID, b.IdentifierBytes) {
		return false
	}
	switch retained := r.Retention.(type) {
	case RetainedBytesDigest:
		return retained.Digest != ([32]byte{})
	case RetainedPointer:
		return ingestionRetainedText(retained.Location, b.RetentionLocationBytes) && ingestionRetainedText(retained.Generation, b.ObjectVersionBytes)
	default:
		return false
	}
}
func ingestionRetainedText(value string, maximum int) bool {
	return len(value) > 0 && len(value) <= maximum && utf8.ValidString(value)
}
