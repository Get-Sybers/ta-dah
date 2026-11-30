package tadah

// Decoding (SPEC §4.8). Sensitive values often sit inside encoded text: the
// argument of PowerShell -EncodedCommand, the user:password of HTTP basic
// authentication, a JWT's claims, a Kubernetes secret, a percent-encoded URL
// component, a UTF-16 log. This file finds such regions, decodes them to text
// so that the detectors and terms can see inside, and re-encodes a changed text
// in the form the region had. The decoders and what each one extracts are data
// in ruleset.json; only the codecs live here.
//
// The decoding is modelled on slopMop's (internal/parse/decode.go and
// internal/exposure/decode.go): base64 in either alphabet, UTF-16LE for an
// encoded command, JWT claims, basic-auth pairs and readable-text checks.
// Unlike slopMop, which only reads evidence, a region here is written back.

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strconv"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// ---------------------------------------------------------------------------
// configuration

type decodeLimits struct {
	enabled       bool
	maxDepth      int // how many encodings may be nested
	maxRegions    int // per text
	maxRegionSize int // bytes of encoded text in one region
	maxInflate    int // bytes of one decompressed region
}

type fieldRule struct {
	group    int
	category string
}

type extractRule struct {
	re     *regexp.Regexp
	fields []fieldRule
}

type decoder struct {
	id         string
	codec      *codec
	text       string // plain, utf8 or utf16le: what the decoded bytes must be
	rawDeflate bool   // also try the bytes as a headerless deflate stream
	owns       bool   // the region keeps its span even when nothing inside it is a feature
	ignoreCase bool
	re         *regexp.Regexp
	value      *regexp.Regexp
	valueGroup int // the capture group of pattern that is the encoded text, instead of value
	npb, nfb   *regexp.Regexp
	boundary   *charset
	minLen     int
	extracts   []extractRule
}

// loadDecoders reads the "decode" settings and the "decoders" of the ruleset.
// config.json may switch decoding off: {"decode": {"enabled": false}}.
func (core *Core) loadDecoders(ws *Workspace) {
	cfg := getObj(core.ruleset, "decode")
	core.decode = decodeLimits{
		enabled:       truthy(valueOr(cfg, "enabled", true)),
		maxDepth:      int(getNum(cfg, "max_depth", 3)),
		maxRegions:    int(getNum(cfg, "max_regions", 2048)),
		maxRegionSize: int(getNum(cfg, "max_region_bytes", 8<<20)),
		maxInflate:    int(getNum(cfg, "max_inflate_bytes", 16<<20)),
	}
	if o := getObj(ws.config, "decode"); o != nil {
		if v, ok := o["enabled"]; ok {
			core.decode.enabled = truthy(v)
		}
	}
	ids := map[string]bool{}
	list, _ := core.ruleset["decoders"].([]any)
	for _, x := range list {
		d, _ := x.(map[string]any)
		id := getStr(d, "id", "")
		if id == "" || ids[id] {
			panic(errorf("decoders: missing or duplicate id %q", id))
		}
		ids[id] = true
		cd := codecs[getStr(d, "codec", "")]
		if cd == nil {
			panic(errorf("decoder %s: unknown codec %q", id, getStr(d, "codec", "")))
		}
		dec := &decoder{
			id:         id,
			codec:      cd,
			text:       getStr(d, "text", "plain"),
			rawDeflate: truthy(d["raw_deflate"]),
			owns:       truthy(d["owns"]),
			ignoreCase: truthy(d["ignore_case"]),
			re:         compileRe(asciiOnly(getStr(d, "pattern", ""))),
			minLen:     int(getNum(d, "min_length", 16)),
		}
		switch dec.text {
		case "plain", "utf8", "utf16le":
		default:
			panic(errorf("decoder %s: unknown text mode %q", id, dec.text))
		}
		if v := getStr(d, "value", ""); v != "" {
			dec.value = compileRe(asciiOnly(v))
		}
		if g := int(getNum(d, "value_group", 0)); g > 0 {
			if g > dec.re.NumSubexp() || dec.value != nil {
				panic(errorf("decoder %s: value_group %d is not a group of the pattern, or value is also set", id, g))
			}
			dec.valueGroup = g
		}
		if v := getStr(d, "not_preceded_by", ""); v != "" {
			dec.npb = compileRe("(?:" + asciiOnly(v) + ")$")
		}
		if v := getStr(d, "not_followed_by", ""); v != "" {
			dec.nfb = compileRe("^(?:" + asciiOnly(v) + ")")
		}
		bname := getStr(d, "boundary", "alnum")
		b, ok := core.charsets[bname]
		if !ok {
			panic(errorf("decoder %s: unknown charset %q", id, bname))
		}
		dec.boundary = b
		exts, _ := d["extract"].([]any)
		for _, ex := range exts {
			em, _ := ex.(map[string]any)
			rule := extractRule{re: compileRe(getStr(em, "pattern", ""))}
			rule.fields = core.parseFields("decoder "+id, rule.re, em["fields"])
			dec.extracts = append(dec.extracts, rule)
		}
		core.decoders = append(core.decoders, dec)
	}
}

// parseFields reads a "fields" list: capture groups of re, each the value of a
// category of its own.
func (core *Core) parseFields(who string, re *regexp.Regexp, v any) []fieldRule {
	var out []fieldRule
	list, _ := v.([]any)
	for _, f := range list {
		fm, _ := f.(map[string]any)
		cat := getStr(fm, "category", "")
		g := int(getNum(fm, "group", 0))
		if core.categories[cat] == nil {
			panic(errorf("%s: fields name unknown category %q", who, cat))
		}
		if g < 1 || g > re.NumSubexp() {
			panic(errorf("%s: group %d does not exist in %q", who, g, re))
		}
		out = append(out, fieldRule{g, cat})
	}
	return out
}

// loadFields reads the "fields" of a detector. Such a detector has no category
// of its own; each field is a value, in the category of its group.
func (core *Core) loadFields(det *detector, d map[string]any) {
	if _, ok := d["fields"]; !ok {
		return
	}
	det.fields = core.parseFields("detector "+det.id, det.re, d["fields"])
	if len(det.fields) == 0 {
		panic(errorf("detector %s: fields is empty", det.id))
	}
}

// ---------------------------------------------------------------------------
// regions

type region struct {
	dec        *decoder
	start, end int    // the encoded text, within the enclosing text
	text       []byte // what it decodes to, as UTF-8
	encode     func(text []byte) ([]byte, bool)
}

type regionCand struct {
	order      int
	start, end int
	dec        *decoder
}

// findRegions is SPEC §4.8.1: every decoder's matches, taken in the order of
// the decoders, then by start, then longest first, each kept if it decodes and
// does not overlap one already kept. It depends on the text and the ruleset
// only, so scan, apply, restore and verify find the same regions.
func (core *Core) findRegions(data []byte) []region {
	if !core.decode.enabled || len(core.decoders) == 0 || len(data) < 8 {
		return nil
	}
	var lower []byte
	var cands []regionCand
	for order, d := range core.decoders {
		hay := data
		if d.ignoreCase {
			if lower == nil {
				lower = lowerBytes(data)
			}
			hay = lower
		}
		for pos := 0; pos <= len(hay); {
			var loc []int
			if d.valueGroup > 0 {
				loc = d.re.FindSubmatchIndex(hay[pos:])
			} else {
				loc = d.re.FindIndex(hay[pos:])
			}
			if loc == nil {
				break
			}
			s, e := pos+loc[0], pos+loc[1]
			if e == s {
				pos = s + 1
				continue
			}
			vs, ve := s, e
			if d.valueGroup > 0 {
				a, b := loc[2*d.valueGroup], loc[2*d.valueGroup+1]
				if a < 0 || b <= a {
					pos = s + 1
					continue
				}
				vs, ve = pos+a, pos+b
			} else if d.value != nil {
				vm := d.value.FindIndex(hay[s:e])
				if vm == nil {
					pos = s + 1
					continue
				}
				vs, ve = s+vm[0], s+vm[1]
			}
			ok := ve-vs >= d.minLen && ve-vs <= core.decode.maxRegionSize && boundaryOK(data, vs, ve, d.boundary)
			if ok && (d.npb != nil || d.nfb != nil) {
				ls := bytes.LastIndexByte(data[:vs], '\n') + 1
				le := bytes.IndexByte(data[ve:], '\n')
				if le < 0 {
					le = len(data)
				} else {
					le += ve
				}
				if d.npb != nil && d.npb.Match(hay[ls:vs]) {
					ok = false
				}
				if ok && d.nfb != nil && d.nfb.Match(hay[ve:le]) {
					ok = false
				}
			}
			if !ok {
				pos = s + 1
				continue
			}
			cands = append(cands, regionCand{order, vs, ve, d})
			pos = e
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := &cands[i], &cands[j]
		if a.order != b.order {
			return a.order < b.order
		}
		if a.start != b.start {
			return a.start < b.start
		}
		return a.end-a.start > b.end-b.start
	})
	type span struct{ s, e int }
	var occupied []span // sorted, non-overlapping
	var out []region
	for _, c := range cands {
		if len(out) >= core.decode.maxRegions {
			break
		}
		i := sort.Search(len(occupied), func(k int) bool { return occupied[k].s >= c.start })
		if (i > 0 && occupied[i-1].e > c.start) || (i < len(occupied) && occupied[i].s < c.end) {
			continue
		}
		text, enc, ok := c.dec.codec.decode(c.dec, &core.decode, data[c.start:c.end])
		if !ok {
			continue
		}
		occupied = append(occupied, span{})
		copy(occupied[i+1:], occupied[i:])
		occupied[i] = span{c.start, c.end}
		out = append(out, region{c.dec, c.start, c.end, text, enc})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// fieldCandidates is SPEC §4.8.3: what a decoder's extract rules take from
// the text of its region, as candidates of the decoded text.
func (core *Core) fieldCandidates(r *region, wkeep map[string]bool, base int) []candidate {
	var out []candidate
	for _, ex := range r.dec.extracts {
		for _, m := range ex.re.FindAllSubmatchIndex(r.text, -1) {
			for _, f := range ex.fields {
				s, e := m[2*f.group], m[2*f.group+1]
				if s < 0 || e <= s {
					continue
				}
				c := core.categories[f.category]
				if c == nil || !c.enabled {
					continue
				}
				v := r.text[s:e]
				if len(v) < c.minLen || !isSafeValue(v) || !validate(c.validator, v) || wkeep[string(lowerBytes(v))] || core.keep(c, v) {
					continue
				}
				out = append(out, candidate{c.priority, s, e - s, base + len(out), c.name, r.dec.id, v})
			}
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// codecs

type codec struct {
	name   string // the label in a feature's forensic path
	decode func(d *decoder, lim *decodeLimits, tok []byte) ([]byte, func([]byte) ([]byte, bool), bool)
}

var codecs = map[string]*codec{
	"base64":  {"BASE64", decodeBase64},
	"jwt":     {"JWT", decodeJWT},
	"percent": {"PERCENT", decodePercent},
	"pem":     {"PEM", decodePEM},
}

// b64Parse reads base64 in either alphabet, padded or not. It is strict: the
// unused bits must be zero, so that formatting the bytes again gives the text.
func b64Parse(tok []byte) (raw []byte, url, padded, ok bool) {
	s := tok
	pad := 0
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
		pad++
	}
	if pad > 2 || len(s) == 0 {
		return nil, false, false, false
	}
	hasURL, hasStd := bytes.ContainsAny(s, "-_"), bytes.ContainsAny(s, "+/")
	if hasURL && hasStd {
		return nil, false, false, false
	}
	if pad > 0 && (len(s)+pad)%4 != 0 {
		return nil, false, false, false
	}
	enc := base64.RawStdEncoding
	if hasURL {
		enc = base64.RawURLEncoding
	}
	raw, err := enc.Strict().DecodeString(string(s))
	if err != nil {
		return nil, false, false, false
	}
	return raw, hasURL, pad > 0 || (!hasURL && len(s)%4 == 0), true
}

func b64Format(raw []byte, url, padded bool) []byte {
	enc := base64.RawStdEncoding
	if url {
		enc = base64.RawURLEncoding
	}
	s := []byte(enc.EncodeToString(raw))
	if padded {
		for len(s)%4 != 0 {
			s = append(s, '=')
		}
	}
	return s
}

const (
	zNone = iota
	zGzip
	zZlib
	zRaw
)

func inflateKind(raw []byte) int {
	switch {
	case len(raw) >= 10 && raw[0] == 0x1f && raw[1] == 0x8b:
		return zGzip
	case len(raw) >= 6 && raw[0] == 0x78 && (raw[1] == 0x01 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda):
		return zZlib
	}
	return zNone
}

func inflate(raw []byte, kind, max int) ([]byte, bool) {
	var r io.Reader
	var err error
	switch kind {
	case zGzip:
		r, err = gzip.NewReader(bytes.NewReader(raw))
	case zZlib:
		r, err = zlib.NewReader(bytes.NewReader(raw))
	default:
		r = flate.NewReader(bytes.NewReader(raw))
	}
	if err != nil {
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if err != nil || len(out) == 0 || len(out) > max {
		return nil, false
	}
	return out, true
}

func deflate(text []byte, kind int) ([]byte, bool) {
	var buf bytes.Buffer
	var w io.WriteCloser
	switch kind {
	case zGzip:
		w = gzip.NewWriter(&buf)
	case zZlib:
		w = zlib.NewWriter(&buf)
	default:
		fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			return nil, false
		}
		w = fw
	}
	if _, err := w.Write(text); err != nil || w.Close() != nil {
		return nil, false
	}
	return buf.Bytes(), true
}

// readable is slopMop's test for a script: nearly all printable ASCII or white
// space.
func readable(s []byte) bool {
	if len(s) < 4 || !utf8.Valid(s) {
		return false
	}
	plain, total := 0, 0
	for _, r := range string(s) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= ' ' && r < 0x7f) {
			plain++
		}
	}
	return plain*10 >= total*9
}

// plainText is slopMop's test for what base64 holds when it holds text: valid
// UTF-8, no control characters, mostly letters, digits and spaces; chance bytes
// are not.
func plainText(b []byte) bool {
	if len(b) < 8 || !utf8.Valid(b) {
		return false
	}
	words, total := 0, 0
	for _, r := range string(b) {
		total++
		switch {
		case r == '\n' || r == '\r' || r == '\t':
		case unicode.IsControl(r) || r == utf8.RuneError:
			return false
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == ' ':
			words++
		}
	}
	return words*5 >= total*3
}

// printableText accepts any valid UTF-8 without control characters: for a value
// whose name already says it is a secret.
func printableText(b []byte) bool {
	if len(b) < 3 || !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func fromUTF16LE(raw []byte) ([]byte, bool) {
	if len(raw) < 2 || len(raw)%2 != 0 {
		return nil, false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return fromUnits(units)
}

func fromUnits(units []uint16) ([]byte, bool) {
	text := make([]byte, 0, len(units))
	for i := 0; i < len(units); i++ {
		u := rune(units[i])
		if utf16.IsSurrogate(u) {
			if u >= 0xDC00 || i+1 >= len(units) {
				return nil, false
			}
			r := utf16.DecodeRune(u, rune(units[i+1]))
			if r == utf8.RuneError {
				return nil, false
			}
			text = utf8.AppendRune(text, r)
			i++
			continue
		}
		text = utf8.AppendRune(text, u)
	}
	return text, true
}

func toUTF16LE(text []byte) ([]byte, bool) {
	if !utf8.Valid(text) {
		return nil, false
	}
	units := make([]uint16, 0, len(text))
	for _, r := range string(text) {
		units = utf16.AppendRune(units, r)
	}
	out := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2*i:], u)
	}
	return out, true
}

// looksUTF16LE: most pairs are an ASCII character and a zero byte.
func looksUTF16LE(raw []byte) bool {
	if len(raw) < 8 || len(raw)%2 != 0 {
		return false
	}
	ascii := 0
	for i := 0; i < len(raw); i += 2 {
		if raw[i+1] == 0 && (raw[i] == '\n' || raw[i] == '\r' || raw[i] == '\t' || (raw[i] >= ' ' && raw[i] < 0x7f)) {
			ascii++
		}
	}
	return ascii*10 >= (len(raw)/2)*8
}

func acceptText(mode string, b []byte) bool {
	if mode == "utf8" {
		return printableText(b)
	}
	return plainText(b)
}

// decodeBase64 (SPEC §4.8.2): base64 that holds text, UTF-16LE text (a
// PowerShell encoded command) or compressed text.
func decodeBase64(d *decoder, lim *decodeLimits, tok []byte) ([]byte, func([]byte) ([]byte, bool), bool) {
	raw, url, padded, ok := b64Parse(tok)
	if !ok || !bytes.Equal(b64Format(raw, url, padded), tok) {
		return nil, nil, false
	}
	wrap := func(inner []byte) []byte { return b64Format(inner, url, padded) }
	if kind := inflateKind(raw); kind != zNone || (d.rawDeflate && d.text != "utf16le") {
		if kind == zNone {
			kind = zRaw
			if utf8.Valid(raw) && plainText(raw) {
				kind = zNone // already text: not a deflate stream
			}
		}
		if kind != zNone {
			if out, ok := inflate(raw, kind, lim.maxInflate); ok && acceptText(d.text, out) {
				return out, func(t []byte) ([]byte, bool) {
					z, ok := deflate(t, kind)
					if !ok {
						return nil, false
					}
					return wrap(z), true
				}, true
			}
			if inflateKind(raw) != zNone {
				return nil, nil, false
			}
		}
	}
	if d.text == "utf16le" || (d.text != "utf8" && looksUTF16LE(raw)) {
		text, ok := fromUTF16LE(raw)
		if !ok || !readable(text) {
			return nil, nil, false
		}
		if back, ok := toUTF16LE(text); !ok || !bytes.Equal(back, raw) {
			return nil, nil, false
		}
		return text, func(t []byte) ([]byte, bool) {
			w, ok := toUTF16LE(t)
			if !ok {
				return nil, false
			}
			return wrap(w), true
		}, true
	}
	if !acceptText(d.text, raw) {
		return nil, nil, false
	}
	return raw, func(t []byte) ([]byte, bool) { return wrap(t), true }, true
}

// decodeJWT (SPEC §4.8.2): header.payload.signature. The text is the header,
// the payload and the signature, one to a line, so that the claims are seen as
// the JSON they are and the signature as a token of its own.
func decodeJWT(d *decoder, lim *decodeLimits, tok []byte) ([]byte, func([]byte) ([]byte, bool), bool) {
	parts := bytes.Split(tok, []byte("."))
	if len(parts) != 3 || len(parts[2]) == 0 {
		return nil, nil, false
	}
	var lines [3][]byte
	for i := 0; i < 2; i++ {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(string(parts[i]))
		if err != nil || len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) || bytes.ContainsAny(raw, "\r\n") || !isSafeValue(raw) {
			return nil, nil, false
		}
		lines[i] = raw
	}
	lines[2] = parts[2]
	text := bytes.Join(lines[:], []byte("\n"))
	return text, func(t []byte) ([]byte, bool) {
		ls := bytes.Split(t, []byte("\n"))
		if len(ls) != 3 || len(ls[2]) == 0 {
			return nil, false
		}
		for _, c := range ls[2] {
			if !isDigit(c) && !('a' <= c && c <= 'z') && !('A' <= c && c <= 'Z') && c != '-' && c != '_' {
				return nil, false
			}
		}
		out := make([]byte, 0, len(t)*4/3+4)
		for i := 0; i < 2; i++ {
			out = append(out, base64.RawURLEncoding.EncodeToString(ls[i])...)
			out = append(out, '.')
		}
		return append(out, ls[2]...), true
	}, true
}

// decodePercent (SPEC §4.8.2): a URL component with %XX escapes. Only a
// component that formatting its text again reproduces is a region, so that an
// unchanged one is never rewritten in another style.
func decodePercent(d *decoder, lim *decodeLimits, tok []byte) ([]byte, func([]byte) ([]byte, bool), bool) {
	raw := make([]byte, 0, len(tok))
	lowerHex := false
	for i := 0; i < len(tok); i++ {
		if tok[i] != '%' {
			raw = append(raw, tok[i])
			continue
		}
		if i+2 >= len(tok) || !isHexDigit(tok[i+1]) || !isHexDigit(tok[i+2]) {
			return nil, nil, false
		}
		if tok[i+1] >= 'a' || tok[i+2] >= 'a' {
			lowerHex = true
		}
		raw = append(raw, hexVal(tok[i+1])<<4|hexVal(tok[i+2]))
		i += 2
	}
	format := func(t []byte) []byte {
		digits := "0123456789ABCDEF"
		if lowerHex {
			digits = "0123456789abcdef"
		}
		out := make([]byte, 0, len(t)*2)
		for _, c := range t {
			if isDigit(c) || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c == '-' || c == '.' || c == '_' || c == '~' {
				out = append(out, c)
				continue
			}
			out = append(out, '%', digits[c>>4], digits[c&15])
		}
		return out
	}
	if !printableText(raw) || !bytes.Equal(format(raw), tok) {
		return nil, nil, false
	}
	return raw, func(t []byte) ([]byte, bool) {
		if !isSafeValue(t) {
			return nil, false
		}
		return format(t), true
	}, true
}

// decodePEM (SPEC §4.8.2): the base64 body of a PEM block, which is lines of one
// width. The text is the body on one line, so that it is one value; encoding
// wraps it again at the width, with the line ending, that the body had.
func decodePEM(d *decoder, lim *decodeLimits, tok []byte) ([]byte, func([]byte) ([]byte, bool), bool) {
	sep := ""
	for _, s := range []string{"\r\n", "\n", `\r\n`, `\n`} {
		if bytes.Contains(tok, []byte(s)) {
			sep = s
			break
		}
	}
	lines := [][]byte{tok}
	if sep != "" {
		lines = bytes.Split(tok, []byte(sep))
	}
	trailing := len(lines) > 1 && len(lines[len(lines)-1]) == 0
	if trailing {
		lines = lines[:len(lines)-1]
	}
	width := len(lines[0])
	var body []byte
	for i, l := range lines {
		if len(l) == 0 || len(l) > width || (i < len(lines)-1 && len(l) != width) {
			return nil, nil, false
		}
		for _, c := range l {
			if !isDigit(c) && !('a' <= c && c <= 'z') && !('A' <= c && c <= 'Z') && c != '+' && c != '/' && c != '=' {
				return nil, nil, false
			}
		}
		body = append(body, l...)
	}
	wrap := func(b []byte) []byte {
		if sep == "" {
			return b
		}
		var out []byte
		for len(b) > 0 {
			n := min(width, len(b))
			out = append(append(out, b[:n]...), sep...)
			b = b[n:]
		}
		if !trailing {
			out = out[:len(out)-len(sep)]
		}
		return out
	}
	if len(body) < 32 || !bytes.Equal(wrap(body), tok) {
		return nil, nil, false
	}
	return body, func(t []byte) ([]byte, bool) {
		if len(t) == 0 {
			return nil, false
		}
		return wrap(t), true
	}, true
}

// ---------------------------------------------------------------------------
// files in UTF-16 and UTF-32

// fileEnc is a text encoding with a byte-order mark: a file in it is text that
// the zero bytes make look binary.
type fileEnc struct {
	name   string
	decode func(b []byte) ([]byte, bool) // after the mark
	encode func(text []byte) []byte      // with the mark
}

func utf16Enc(name string, order binary.ByteOrder, bom []byte) *fileEnc {
	return &fileEnc{
		name: name,
		decode: func(b []byte) ([]byte, bool) {
			if len(b) == 0 || len(b)%2 != 0 {
				return nil, false
			}
			units := make([]uint16, len(b)/2)
			for i := range units {
				units[i] = order.Uint16(b[2*i:])
			}
			return fromUnits(units)
		},
		encode: func(text []byte) []byte {
			out := append([]byte(nil), bom...)
			var u [2]byte
			for _, r := range string(text) {
				for _, unit := range utf16.AppendRune(nil, r) {
					order.PutUint16(u[:], unit)
					out = append(out, u[:]...)
				}
			}
			return out
		},
	}
}

func utf32Enc(name string, order binary.ByteOrder, bom []byte) *fileEnc {
	return &fileEnc{
		name: name,
		decode: func(b []byte) ([]byte, bool) {
			if len(b) == 0 || len(b)%4 != 0 {
				return nil, false
			}
			text := make([]byte, 0, len(b)/4)
			for i := 0; i < len(b); i += 4 {
				u := order.Uint32(b[i:])
				if u > unicode.MaxRune || (u >= 0xD800 && u < 0xE000) {
					return nil, false
				}
				text = utf8.AppendRune(text, rune(u))
			}
			return text, true
		},
		encode: func(text []byte) []byte {
			out := append([]byte(nil), bom...)
			var u [4]byte
			for _, r := range string(text) {
				order.PutUint32(u[:], uint32(r))
				out = append(out, u[:]...)
			}
			return out
		},
	}
}

var (
	encUTF16LE = utf16Enc("UTF16LE", binary.LittleEndian, []byte{0xFF, 0xFE})
	encUTF16BE = utf16Enc("UTF16BE", binary.BigEndian, []byte{0xFE, 0xFF})
	encUTF32LE = utf32Enc("UTF32LE", binary.LittleEndian, []byte{0xFF, 0xFE, 0, 0})
	encUTF32BE = utf32Enc("UTF32BE", binary.BigEndian, []byte{0, 0, 0xFE, 0xFF})
)

// fileText is SPEC §4.1: the text of a file to scan or rewrite. A file whose
// byte-order mark says UTF-16 or UTF-32 is decoded to UTF-8 (enc says how to put
// it back); other text is taken as it stands; ok is false for a binary file.
func fileText(core *Core, data []byte) (text []byte, enc *fileEnc, ok bool) {
	if core.decode.enabled {
		var tries []*fileEnc
		switch {
		case bytes.HasPrefix(data, []byte{0xFF, 0xFE, 0, 0}):
			tries = []*fileEnc{encUTF32LE, encUTF16LE}
		case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
			tries = []*fileEnc{encUTF16LE}
		case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
			tries = []*fileEnc{encUTF16BE}
		case bytes.HasPrefix(data, []byte{0, 0, 0xFE, 0xFF}):
			tries = []*fileEnc{encUTF32BE}
		}
		for _, e := range tries {
			bom := len(e.encode(nil))
			if t, ok := e.decode(data[bom:]); ok && bytes.Equal(e.encode(t), data) {
				return t, e, true
			}
		}
	}
	if isBinary(core, data) {
		return nil, nil, false
	}
	return data, nil, true
}

// texts returns data and, recursively, what each of its regions decodes to:
// everything a reader of the file could see.
func (core *Core) texts(data []byte, depth int) [][]byte {
	out := [][]byte{data}
	if depth >= core.decode.maxDepth {
		return out
	}
	for _, r := range core.findRegions(data) {
		out = append(out, core.texts(r.text, depth+1)...)
	}
	return out
}

func forensic(prefix string, start int, c *codec) string {
	return prefix + strconv.Itoa(start) + "-" + c.name + "-"
}
