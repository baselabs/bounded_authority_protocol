package verifier

import "strings"

// Claim-shape validators transcribed from spec/bap-v1.md § Claims and
// § Protected headers. All are fail-closed and value-free on rejection.

// allZeroHashB64 is the all-zero SHA-256 digest in canonical base64url: the
// genesis predecessor / chain-hash sentinel (spec/bap-v1.md §15).
const allZeroHashB64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// validKid: case-sensitive 1..bound bytes of ASCII letters, digits, '-', '.',
// '_', '~' (REQ1-HEADER-kid-bytes). An untrusted hint, never a selector.
func validKid(kid string, byteCeiling int) bool {
	if len(kid) == 0 || len(kid) > byteCeiling {
		return false
	}
	for i := 0; i < len(kid); i++ {
		c := kid[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' || c == '.' || c == '_' || c == '~':
		default:
			return false
		}
	}
	return true
}

// validHTM: 1..bound byte case-sensitive RFC 9110 method token; compared
// byte-for-byte, never case-normalized (REQ1-CLAIM-htm-bytes,
// REQ1-CLAIM-htm-no-case-normalize).
func validHTM(method string, byteCeiling int) bool {
	if len(method) == 0 || len(method) > byteCeiling {
		return false
	}
	for i := 0; i < len(method); i++ {
		if !isTchar(method[i]) {
			return false
		}
	}
	return true
}

func isTchar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// validStringOrURI shares one identifier rule with the sibling profiles.
// Plain UTF-8 strings are byte-preserving; colon-bearing values use the same
// URI grammar, percent escapes, and authority rules. Never normalized.
func validStringOrURI(s string, byteCeiling int) bool {
	return validRoleAttestationStringOrURI(s, byteCeiling)
}

func validScheme(s string) bool {
	if len(s) == 0 {
		return false
	}
	if !(s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '+' || c == '-' || c == '.':
		default:
			return false
		}
	}
	return true
}

// validUUID: lowercase RFC 4122 textual form (8-4-4-4-12 lowercase hex with
// RFC 4122 version and variant nibbles).
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			c := s[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	version := s[14]
	if version < '1' || version > '5' {
		return false
	}
	variant := s[19]
	if variant != '8' && variant != '9' && variant != 'a' && variant != 'b' {
		return false
	}
	return true
}

// canonicalDigestString decodes an unpadded base64url SHA-256 (ath, ba_req,
// jkt, chain hashes, fingerprints).
func canonicalDigestString(s string) ([32]byte, bool) {
	var out [32]byte
	raw, err := Base64urlDecode(s)
	if err != nil || len(raw) != 32 {
		return out, false
	}
	copy(out[:], raw)
	return out, true
}

// integralTime extracts an integral NumericDate with the profile magnitude
// bound.
func integralTime(v Value, b Bounds) (int64, bool) {
	i, ok := v.(Int)
	if !ok || int64(i) > int64(b.IntegerMagnitude) || int64(i) < -int64(b.IntegerMagnitude) {
		return 0, false
	}
	return int64(i), true
}

// coherentGrantTimes is the shared signed-time coherence rule. NumericDate
// types/magnitudes belong to the existing decoding/encoding boundaries. Negative
// dates and issued-at after not-before remain valid when both precede expiry.
func coherentGrantTimes(issuedAt, notBefore, expiresAt int64) bool {
	return issuedAt < expiresAt && notBefore < expiresAt
}
