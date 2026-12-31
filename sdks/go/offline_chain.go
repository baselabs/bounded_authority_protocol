package verifier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// EncodeOfflineConsumptionEntry includes the marker in hashed canonical row bytes.
func EncodeOfflineConsumptionEntry(e ConsumptionEntry, bounds *Bounds) (out ConsumedEntry, err error) {
	defer closedResult(&err)
	ordinary, err := EncodeConsumptionEntry(e, bounds)
	if err != nil {
		return out, ErrInvalid
	}
	b, err := resolveBounds(bounds)
	if err != nil {
		return out, ErrInvalid
	}
	v, err := JsonDecode(ordinary.Row, &b)
	if err != nil {
		return out, ErrInvalid
	}
	o := v.(Obj)
	o = append(o, Member{"offline", Bool(true)})
	row, err := JcsEncode(o, &b)
	if err != nil || len(row) > b.ChainRowBytes {
		return out, ErrInvalid
	}
	return ConsumedEntry{Row: row, Hash: chainHash(row)}, nil
}

// CheckOfflineChain verifies all links and returns the exact marked count.
func CheckOfflineChain(input ChainInput, expected ExpectedChain) (facts ChainFacts, count int64, err error) {
	defer closedResult(&err)
	facts, err = checkChainFor(input, expected, true)
	if err != nil {
		return ChainFacts{}, 0, ErrInvalid
	}
	b, err := resolveBounds(expected.Bounds)
	if err != nil {
		return ChainFacts{}, 0, ErrInvalid
	}
	for _, row := range input.Rows {
		p, e := parseCanonicalRow(row, b, true)
		if e != nil {
			return ChainFacts{}, 0, ErrInvalid
		}
		if p.Offline {
			count++
		}
	}
	return facts, count, nil
}

// EncodeOfflineAnchoredExport frames mixed row types under the existing archive domain.
func EncodeOfflineAnchoredExport(input AnchoredExportInput, expected ExpectedAnchoredExport) (EncodedExport, error) {
	return encodeAnchoredExportFor(input, expected, true)
}

func offlineArchiveChunks(obj ArchivedObject, b Bounds) ([][]byte, error) {
	if len(obj.Chunks) == 0 || len(obj.Chunks) > b.ArchiveChunks {
		return nil, ErrInvalid
	}
	total := 0
	for _, c := range obj.Chunks {
		if len(c) == 0 || len(c) > b.ArchiveBytes-total {
			return nil, ErrInvalid
		}
		total += len(c)
	}
	data := make([]byte, 0, total)
	for _, c := range obj.Chunks {
		data = append(data, c...)
	}
	if len(data) < len(archiveMagic) || !bytes.Equal(data[:len(archiveMagic)], archiveMagic) {
		return nil, ErrInvalid
	}
	chunks := [][]byte{data[:len(archiveMagic)]}
	cursor := len(archiveMagic)
	for cursor < len(data) {
		if len(data)-cursor < 4 || len(chunks) >= b.ArchiveChunks {
			return nil, ErrInvalid
		}
		n := uint64(binary.BigEndian.Uint32(data[cursor:]))
		if n == 0 || n > uint64(len(data)-cursor-4) {
			return nil, ErrInvalid
		}
		end := cursor + 4 + int(n)
		chunks = append(chunks, data[cursor:end])
		cursor = end
	}
	return chunks, nil
}

// VerifyOfflineAnchoredExport requires every independently supplied expected boundary.
func VerifyOfflineAnchoredExport(obj ArchivedObject, keys HistoricalKeyChain, expected ExpectedAnchoredExport) (facts AnchoredExportFacts, count int64, err error) {
	defer closedResult(&err)
	b, err := resolveExportBounds(&expected)
	if err != nil {
		return facts, 0, ErrInvalid
	}
	chunks, err := offlineArchiveChunks(obj, b)
	if err != nil {
		return facts, 0, ErrInvalid
	}
	normalized := obj
	normalized.Chunks = chunks
	facts, err = verifyAnchoredExportCore(normalized, keys, expected, archiveDigest, true)
	if err != nil {
		return AnchoredExportFacts{}, 0, ErrInvalid
	}
	start := 3 + len(expected.Transitions)
	for _, frame := range chunks[start : len(chunks)-1] {
		row, e := parseCanonicalRow(frame[4:], b, true)
		if e != nil {
			return AnchoredExportFacts{}, 0, ErrInvalid
		}
		if row.Offline {
			count++
		}
	}
	return facts, count, nil
}
func offlineExpectedAnchor(compact string, b Bounds) (ExpectedAnchor, error) {
	p, e := parseAnchorCompactGated(compact, b)
	if e != nil {
		return ExpectedAnchor{}, ErrInvalid
	}
	parts, e := splitCompact(compact, b)
	if e != nil {
		return ExpectedAnchor{}, ErrInvalid
	}
	kid, e := decodeAnchorHeader(parts.Protected, b)
	if e != nil {
		return ExpectedAnchor{}, ErrInvalid
	}
	return ExpectedAnchor{AnchorID: p.AnchorID, ChainID: p.ChainID, KeyID: kid, Sequence: p.Sequence, AnchoredAt: p.AnchoredAt, ChainHash: Base64urlEncode(p.ChainHash[:]), KeyFingerprint: Base64urlEncode(p.KeyFingerprint[:]), Bounds: &b}, nil
}

// CountOfflineEntries authenticates boundaries from the archive using only supplied keys.
func CountOfflineEntries(obj ArchivedObject, keys HistoricalKeyChain, bounds *Bounds) (facts AnchoredExportFacts, count int64, err error) {
	defer closedResult(&err)
	b, err := resolveBounds(bounds)
	if err != nil {
		return facts, 0, ErrInvalid
	}
	chunks, err := offlineArchiveChunks(obj, b)
	if err != nil || len(chunks) < 4 {
		return facts, 0, ErrInvalid
	}
	header, e := JsonDecode(chunks[1][4:], &b)
	if e != nil {
		return facts, 0, ErrInvalid
	}
	h, ok := header.(Obj)
	if !ok || len(h) != 8 {
		return facts, 0, ErrInvalid
	}
	var chain ExpectedChain
	var transitions int64
	for _, m := range h {
		switch m.Key {
		case "chain_id":
			v, ok := m.Val.(Str)
			if !ok {
				return facts, 0, ErrInvalid
			}
			chain.ChainID = string(v)
		case "previous_hash", "last_hash":
			v, ok := m.Val.(Str)
			if !ok {
				return facts, 0, ErrInvalid
			}
			if m.Key == "previous_hash" {
				chain.PreviousHash = string(v)
			} else {
				chain.LastHash = string(v)
			}
		case "first_sequence", "last_sequence", "row_count", "transition_count", "v":
			v, ok := m.Val.(Int)
			if !ok {
				return facts, 0, ErrInvalid
			}
			switch m.Key {
			case "first_sequence":
				chain.FirstSequence = int64(v)
			case "last_sequence":
				chain.LastSequence = int64(v)
			case "row_count":
				chain.RowCount = int64(v)
			case "transition_count":
				transitions = int64(v)
			case "v":
				if v != 1 {
					return facts, 0, ErrInvalid
				}
			}
		default:
			return facts, 0, ErrInvalid
		}
	}
	if transitions < 0 || transitions > int64(b.KeyTransitions) || chain.RowCount < 1 || chain.RowCount > int64(b.ChainRows) || int64(len(chunks)) != 4+transitions+chain.RowCount {
		return facts, 0, ErrInvalid
	}
	chain.Bounds = &b
	start, e := offlineExpectedAnchor(string(chunks[2][4:]), b)
	if e != nil {
		return facts, 0, ErrInvalid
	}
	end, e := offlineExpectedAnchor(string(chunks[len(chunks)-1][4:]), b)
	if e != nil {
		return facts, 0, ErrInvalid
	}
	expectedTransitions := make([]ExpectedKeyTransition, 0, int(transitions))
	for i := 0; i < int(transitions); i++ {
		wire := string(chunks[3+i][4:])
		p, e := parseTransitionCompactGated(wire, b)
		if e != nil {
			return facts, 0, ErrInvalid
		}
		parts, e := splitCompact(wire, b)
		if e != nil {
			return facts, 0, ErrInvalid
		}
		kid, e := decodeTransitionHeader(parts.Protected, b)
		if e != nil {
			return facts, 0, ErrInvalid
		}
		expectedTransitions = append(expectedTransitions, ExpectedKeyTransition{TransitionID: p.TransitionID, ChainID: p.ChainID, CurrentKeyID: kid, NextKeyID: p.ToKeyID, EffectiveAt: p.EffectiveAt, CurrentKeyFingerprint: Base64urlEncode(p.FromFingerprint[:]), NextKeyFingerprint: Base64urlEncode(p.ToFingerprint[:]), Bounds: &b})
	}
	hasher := sha256.New()
	for _, chunk := range chunks {
		hasher.Write(chunk)
	}
	expected := ExpectedAnchoredExport{Chain: chain, StartAnchor: start, EndAnchor: end, Transitions: expectedTransitions, Digest: Base64urlEncode(hasher.Sum(nil)), ObjectVersion: obj.Version, Bounds: &b}
	return VerifyOfflineAnchoredExport(obj, keys, expected)
}
