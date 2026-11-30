package tadah

// Primitives from SPEC §3. Everything here works on raw bytes: Go strings are
// used as immutable byte sequences (never ranged over as runes).

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"unicode/utf8"
)

// charset is a set of bytes (SPEC §3 "charset").
type charset [256]bool

func makeCharset(s string) *charset {
	var c charset
	for i := 0; i < len(s); i++ {
		c[s[i]] = true
	}
	return &c
}

const alnumChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var alnumSet = makeCharset(alnumChars)

// lowerBytes is ascii_lower: only A-Z change.
func lowerBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

func lowerStr(s string) string { return string(lowerBytes([]byte(s))) }

func upperStr(s string) string {
	out := []byte(s)
	for i := 0; i < len(out); i++ {
		if 'a' <= out[i] && out[i] <= 'z' {
			out[i] -= 'a' - 'A'
		}
	}
	return string(out)
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if 'A' <= s[i] && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

func hasLower(s string) bool {
	for i := 0; i < len(s); i++ {
		if 'a' <= s[i] && s[i] <= 'z' {
			return true
		}
	}
	return false
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

func isHexDigit(c byte) bool {
	return isDigit(c) || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// upperRule: a surface with A-Z and no a-z renders the fake in upper case.
func upperRule(surface, fake string) string {
	if hasUpper(surface) && !hasLower(surface) {
		return upperStr(fake)
	}
	return fake
}

func normalize(mode string, s string) string {
	switch mode {
	case "lower":
		return lowerStr(s)
	case "digits":
		out := make([]byte, 0, len(s))
		for i := 0; i < len(s); i++ {
			if isDigit(s[i]) {
				out = append(out, s[i])
			}
		}
		return string(out)
	}
	return s
}

// boundaryOK checks only the edges whose own byte belongs to b.
func boundaryOK(d []byte, s, e int, b *charset) bool {
	if b[d[s]] && s > 0 && b[d[s-1]] {
		return false
	}
	if b[d[e-1]] && e < len(d) && b[d[e]] {
		return false
	}
	return true
}

// escape is bulk_extractor's feature-file escaping.
func escape(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c < 0x20 || c == 0x5C || c >= 0x7F {
			out = append(out, '\\', '0'+(c>>6), '0'+((c>>3)&7), '0'+(c&7))
		} else {
			out = append(out, c)
		}
	}
	return out
}

// unescape reverses \ooo and also accepts \xHH (bulk_extractor 1.x).
func unescape(b []byte) []byte {
	if bytes.IndexByte(b, '\\') < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '\\' && i+3 < len(b) {
			o1, o2, o3 := b[i+1], b[i+2], b[i+3]
			if '0' <= o1 && o1 <= '7' && '0' <= o2 && o2 <= '7' && '0' <= o3 && o3 <= '7' {
				v := int(o1-'0')<<6 | int(o2-'0')<<3 | int(o3-'0')
				if v > 0xFF {
					panic(errorf("invalid escape \\%c%c%c (byte out of range)", o1, o2, o3))
				}
				out = append(out, byte(v))
				i += 3
				continue
			}
			if o1 == 'x' && isHexDigit(o2) && isHexDigit(o3) {
				out = append(out, hexVal(o2)<<4|hexVal(o3))
				i += 3
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func hexVal(c byte) byte {
	switch {
	case isDigit(c):
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// cmpLeadingInt compares the integers formed by the leading ASCII digits of
// a and b (0 when there are none), without overflow.
func cmpLeadingInt(a, b []byte) int {
	x, y := leadingDigits(a), leadingDigits(b)
	if len(x) != len(y) {
		if len(x) < len(y) {
			return -1
		}
		return 1
	}
	return bytes.Compare(x, y)
}

func leadingDigits(b []byte) []byte {
	i := 0
	for i < len(b) && isDigit(b[i]) {
		i++
	}
	d := b[:i]
	for len(d) > 0 && d[0] == '0' {
		d = d[1:]
	}
	return d
}

// hm is HMAC-SHA256(key, category:attempt:block:k).
func hm(key []byte, cat string, attempt, block int, k []byte) []byte {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s:%d:%d:", cat, attempt, block)
	mac.Write(k)
	return mac.Sum(nil)
}

// h48 is the first 12 hex characters (6 bytes) of HMAC(cat, 0, 0, k).
func h48(key []byte, cat string, k []byte) uint64 {
	var b [8]byte
	copy(b[2:], hm(key, cat, 0, 0, k)[:6])
	return binary.BigEndian.Uint64(b[:])
}

func keystream(key []byte, cat string, k []byte, attempt, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	for block := 0; len(out) < n; block++ {
		out = append(out, hm(key, cat, attempt, block, k)...)
	}
	return out[:n]
}

// luhnDigit is the check digit for a payload of ASCII digits.
func luhnDigit(digits []byte) byte {
	total := 0
	for i := 0; i < len(digits); i++ {
		d := int(digits[len(digits)-1-i] - '0')
		if i%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
	}
	return byte((10 - total%10) % 10)
}

func luhnValid(digits []byte) bool {
	return len(digits) >= 2 && luhnDigit(digits[:len(digits)-1]) == digits[len(digits)-1]-'0'
}

func validate(name string, v []byte) bool {
	switch name {
	case "":
		return true
	case "ipv4":
		parts := bytes.Split(v, []byte("."))
		if len(parts) != 4 {
			return false
		}
		for _, p := range parts {
			if len(p) == 0 || len(p) > 3 {
				return false
			}
			n := 0
			for _, c := range p {
				if !isDigit(c) {
					return false
				}
				n = n*10 + int(c-'0')
			}
			if n > 255 || (len(p) > 1 && p[0] == '0') {
				return false
			}
		}
		return true
	case "luhn":
		var d []byte
		for _, c := range v {
			if isDigit(c) {
				d = append(d, c)
			}
		}
		return len(d) >= 12 && luhnValid(d)
	}
	panic(errorf("unknown validator '%s'", name))
}

// isSafeValue: valid UTF-8 with no byte < 0x20.
func isSafeValue(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, c := range b {
		if c < 0x20 {
			return false
		}
	}
	return true
}
