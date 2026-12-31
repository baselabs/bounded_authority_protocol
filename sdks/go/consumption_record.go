package verifier

import "bytes"

const ConsumptionRecordFormat = "io.bounded-authority/consumption-record"

// ConsumptionRecord is the closed value projection committed by a consumption artifact.
type ConsumptionRecord struct {
	Amount       int64
	Unit         string
	Endpoint     string
	EventTime    int64
	GrantID      string
	InvocationID string
	Operation    string
	Sequence     int64
}

// String returns the fixed redacted diagnostic for ConsumptionRecord.
func (ConsumptionRecord) String() string { return "ConsumptionRecord(<redacted>)" }

// GoString returns the fixed redacted diagnostic for ConsumptionRecord.
func (ConsumptionRecord) GoString() string { return "ConsumptionRecord(<redacted>)" }

// ExpectedConsumptionRecord supplies the expected record and already-trusted verification context.
type ExpectedConsumptionRecord struct {
	Record         ConsumptionRecord
	TrustedIssuer  TrustedIssuer
	Issuer         string
	Audience       string
	CastArguments  Value
	EvaluationTime int64
	ClockSkew      int64
	ProofMaxAge    int64
	Nonce          NonceMode
	Bounds         *Bounds
}

// EncodeConsumptionRecord encodes a closed bounded record into its canonical artifact bytes.
func EncodeConsumptionRecord(r ConsumptionRecord, limits *Bounds) ([]byte, error) {
	b, e := resolveBounds(limits)
	if e != nil {
		return nil, ErrInvalid
	}
	m := int64(b.IntegerMagnitude)
	if r.Amount < 0 || r.Amount > m || r.EventTime < -m || r.EventTime > m || r.Sequence < 1 || r.Sequence > m || !validArtifactFactIdentifier(r.Unit, b) || !validArtifactFactIdentifier(r.Endpoint, b) || !validArtifactFactIdentifier(r.GrantID, b) || !validUUID(r.InvocationID) || !validOperationName(r.Operation, b.OperationBytes) {
		return nil, ErrInvalid
	}
	raw, e := JcsEncode(Obj{{"amount", Int(r.Amount)}, {"unit", Str(r.Unit)}, {"endpoint", Str(r.Endpoint)}, {"event_time", Int(r.EventTime)}, {"grant_id", Str(r.GrantID)}, {"invocation_id", Str(r.InvocationID)}, {"operation", Str(r.Operation)}, {"sequence", Int(r.Sequence)}}, &b)
	if e != nil || len(raw) > b.ArtifactBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}

// DecodeConsumptionRecord parses canonical bounded record bytes without granting authority.
func DecodeConsumptionRecord(raw []byte, limits *Bounds) (ConsumptionRecord, error) {
	b, e := resolveBounds(limits)
	if e != nil || len(raw) > b.ArtifactBytes {
		return ConsumptionRecord{}, ErrInvalid
	}
	v, e := JsonDecode(raw, &b)
	if e != nil {
		return ConsumptionRecord{}, ErrInvalid
	}
	o, ok := v.(Obj)
	if !ok || len(o) != 8 {
		return ConsumptionRecord{}, ErrInvalid
	}
	var r ConsumptionRecord
	for _, m := range o {
		switch m.Key {
		case "amount", "event_time", "sequence":
			n, ok := m.Val.(Int)
			if !ok {
				return ConsumptionRecord{}, ErrInvalid
			}
			switch m.Key {
			case "amount":
				r.Amount = int64(n)
			case "event_time":
				r.EventTime = int64(n)
			case "sequence":
				r.Sequence = int64(n)
			}
		case "unit", "endpoint", "grant_id", "invocation_id", "operation":
			s, ok := m.Val.(Str)
			if !ok {
				return ConsumptionRecord{}, ErrInvalid
			}
			switch m.Key {
			case "unit":
				r.Unit = string(s)
			case "endpoint":
				r.Endpoint = string(s)
			case "grant_id":
				r.GrantID = string(s)
			case "invocation_id":
				r.InvocationID = string(s)
			case "operation":
				r.Operation = string(s)
			}
		default:
			return ConsumptionRecord{}, ErrInvalid
		}
	}
	encoded, e := EncodeConsumptionRecord(r, &b)
	if e != nil || !bytes.Equal(encoded, raw) {
		return ConsumptionRecord{}, ErrInvalid
	}
	return r, nil
}

// CheckConsumptionRecord verifies the artifact envelope and matches the exact expected record.
func CheckConsumptionRecord(creds Credentials, raw []byte, expected ExpectedConsumptionRecord) (ArtifactFacts, error) {
	r, e := DecodeConsumptionRecord(raw, expected.Bounds)
	if e != nil {
		return ArtifactFacts{}, ErrInvalid
	}
	journal, e := EncodeConsumptionRecord(expected.Record, expected.Bounds)
	if e != nil || !bytes.Equal(journal, raw) {
		return ArtifactFacts{}, ErrInvalid
	}
	digest, e := ArtifactDigest(raw, expected.Bounds)
	if e != nil {
		return ArtifactFacts{}, ErrInvalid
	}
	_, off := DecodeOfflineGrant(creds.Grant, expected.Bounds)
	f, e := checkDetachedArtifactProfile(creds, ExpectedArtifact{TrustedIssuer: expected.TrustedIssuer, Issuer: expected.Issuer, Audience: expected.Audience, InvocationID: r.InvocationID, Operation: r.Operation, CastArguments: expected.CastArguments, ArtifactDigest: digest, ArtifactFormat: ConsumptionRecordFormat, EvaluationTime: expected.EvaluationTime, ClockSkew: expected.ClockSkew, ProofMaxAge: expected.ProofMaxAge, Nonce: expected.Nonce, Bounds: expected.Bounds}, off == nil)
	if e != nil || f.GrantID != r.GrantID {
		return ArtifactFacts{}, ErrInvalid
	}
	return f, nil
}
