package verifier

import "crypto/sha256"

// canonicalRequestBytes owns P, the existing major-2 JCS encoding of operation
// and recursively tagged arguments. It accepts only already resolved bounds.
func canonicalRequestBytes(operation string, arguments Value, b Bounds) ([]byte, error) {
	if !validOperationName(operation, b.OperationBytes) {
		return nil, ErrInvalid
	}
	nodes := 0
	if !requestProjectionShape(arguments, b, 1, &nodes) {
		return nil, ErrInvalid
	}
	// JCS remains the sole owner of scalar, Unicode, duplicate-key, numeric and
	// canonical byte validation. P is encoded once after the bounded shape walk.
	return JcsEncode(Arr{Str(operation), typedProjection(arguments)}, &b)
}

// requestProjectionShape checks containers before typedProjection allocates
// their copies. The depth/node ceilings also terminate caller-constructed cycles.
// Transformed-tree bounds remain enforced by the actual JCS encoder above.
func requestProjectionShape(value Value, b Bounds, depth int, nodes *int) bool {
	*nodes += 1
	if *nodes > b.TotalNodes {
		return false
	}
	switch v := value.(type) {
	case Null, Bool, Int, Float, Str:
		return true
	case Arr:
		if depth > b.Depth || len(v) > b.ArrayItems {
			return false
		}
		for _, item := range v {
			if !requestProjectionShape(item, b, depth+1, nodes) {
				return false
			}
		}
		return true
	case Obj:
		if depth > b.Depth || len(v) > b.ObjectMembers {
			return false
		}
		for _, member := range v {
			if !requestProjectionShape(member.Val, b, depth+1, nodes) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func requestDigestFromCanonical(body []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(successorRequestPrefix)
	_, _ = h.Write(body)
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}
