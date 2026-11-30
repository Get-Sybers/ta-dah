package tadah

// Core + workspace loading (SPEC §2) and the context templates (SPEC §6.5).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	embeddedcore "github.com/Get-Sybers/ta-dah/core"
)

// tadahError and usageError are
// raised with panic deep in the pipeline and turned into exit status 1 / 2 by
// realMain.
type tadahError struct{ msg string }
type usageError struct{ msg string }

func errorf(format string, a ...any) tadahError { return tadahError{fmt.Sprintf(format, a...)} }
func usagef(format string, a ...any) usageError { return usageError{fmt.Sprintf(format, a...)} }

// warn writes human-readable progress to the run's stderr.
func (ws *Workspace) warn(format string, a ...any) {
	fmt.Fprintf(ws.stderr, "tadah: "+format+"\n", a...)
}

// ---------------------------------------------------------------------------
// generic JSON helpers (JSON numbers decode as float64)

type obj = map[string]any

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case json.Number:
		f, err := x.Float64()
		return err != nil || f != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

func getStr(m obj, k, def string) string {
	if s, ok := m[k].(string); ok {
		return s
	}
	return def
}

func getNum(m obj, k string, def float64) float64 {
	if f, ok := m[k].(float64); ok {
		return f
	}
	return def
}

func getObj(m obj, k string) obj {
	o, _ := m[k].(map[string]any)
	return o
}

func getStrList(m obj, k string) []string {
	arr, _ := m[k].([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, ok := x.(string)
		if !ok {
			panic(errorf("%s must be a list of strings", k))
		}
		out = append(out, s)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func loadJSON(path string, v any) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			panic(errorf("missing file: %s", path))
		}
		panic(errorf("%v", err))
	}
	if err := json.Unmarshal(data, v); err != nil {
		panic(errorf("invalid JSON in %s: %v", path, err))
	}
}

// encodeJSON renders v with 2-space indent, no HTML escaping and a final
// newline, like the expected vaults in conformance/.
func encodeJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(errorf("cannot encode JSON: %v", err))
	}
	return buf.Bytes()
}

// compactJSON marshals v on one line without HTML escaping.
func compactJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(errorf("cannot encode JSON: %v", err))
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func writeJSON(path string, v any) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, encodeJSON(v), 0o666); err != nil {
		panic(errorf("%v", err))
	}
	if err := os.Rename(tmp, path); err != nil {
		panic(errorf("%v", err))
	}
}

// ordered is a JSON object that keeps its key order, so files the executor
// only appends to (canaries.json) round-trip tidily.
type ordered struct {
	keys []string
	vals map[string]json.RawMessage
}

func newOrdered() *ordered { return &ordered{vals: map[string]json.RawMessage{}} }

func (o *ordered) set(k string, v json.RawMessage) {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
}

func (o *ordered) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, k := range o.keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(compactJSON(k))
		buf.WriteByte(':')
		buf.Write(o.vals[k])
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func parseOrdered(data []byte) (*ordered, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("top level is not an object")
	}
	o := newOrdered()
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		o.set(k, raw)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return o, nil
}

// ---------------------------------------------------------------------------
// filesystem helpers (follow symlinks, like os.path.exists / isfile / isdir)

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func isFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func readBytes(p string) []byte {
	data, err := os.ReadFile(p)
	if err != nil {
		panic(errorf("%v", err))
	}
	return data
}

func joinPath(base, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(base, p)
}

// ---------------------------------------------------------------------------
// templates (SPEC §6.5 template)

const (
	tokLit = iota
	tokList
	tokDigit
)

type tmplToken struct {
	kind int
	lit  string
	list []string
}

type template struct {
	tokens []tmplToken
	size   uint64
}

type templateSet struct {
	templates []*template
	size      uint64
}

const maxSpace = uint64(1) << 62

func mulSize(a, b uint64) uint64 {
	if b != 0 && a > maxSpace/b {
		panic(errorf("template space too large"))
	}
	return a * b
}

func (core *Core) parseTemplate(text string) *template {
	t := &template{size: 1}
	var lit []byte
	flush := func() {
		if len(lit) > 0 {
			t.tokens = append(t.tokens, tmplToken{kind: tokLit, lit: string(lit)})
			lit = nil
		}
	}
	for i := 0; i < len(text); {
		switch ch := text[i]; ch {
		case '{':
			j := strings.IndexByte(text[i:], '}')
			if j < 0 {
				panic(errorf("template '%s' has an unterminated placeholder", text))
			}
			j += i
			name := text[i+1 : j]
			if _, ok := core.lists[name]; !ok {
				panic(errorf("template '%s' references unknown list '%s'", text, name))
			}
			flush()
			values := core.blist(name)
			t.tokens = append(t.tokens, tmplToken{kind: tokList, list: values})
			t.size = mulSize(t.size, uint64(len(values)))
			i = j + 1
		case '#':
			flush()
			t.tokens = append(t.tokens, tmplToken{kind: tokDigit})
			t.size = mulSize(t.size, 10)
			i++
		default:
			lit = append(lit, ch)
			i++
		}
	}
	flush()
	return t
}

func (t *template) render(i uint64) string {
	var out []byte
	for _, tok := range t.tokens {
		switch tok.kind {
		case tokLit:
			out = append(out, tok.lit...)
		case tokList:
			n := uint64(len(tok.list))
			out = append(out, tok.list[i%n]...)
			i /= n
		default:
			out = append(out, byte('0'+i%10))
			i /= 10
		}
	}
	return string(out)
}

func (ts *templateSet) render(i uint64) string {
	for _, t := range ts.templates {
		if i < t.size {
			return t.render(i)
		}
		i -= t.size
	}
	panic("template index out of range")
}

// ---------------------------------------------------------------------------
// Core

type category struct {
	name       string
	raw        obj // the ruleset entry after config overrides (shallow merge)
	priority   float64
	enabled    bool
	boundary   *charset
	normalize  string
	validator  string
	keepExact  []string
	keepSuffix []string
	keepRegex  []*regexp.Regexp
	generator  obj
	format     *regexp.Regexp // SPEC §3.2: every fake must match (nil: no check)
	maxLen     int            // SPEC §3.2: longest fake in bytes (0: no bound)
	minLen     int            // SPEC §4.3.1: shortest value a field detector, a decoder or an import takes (0: no bound)
}

type detector struct {
	id         string
	category   string
	ignoreCase bool
	re         *regexp.Regexp
	value      *regexp.Regexp
	npb        *regexp.Regexp // (?:P)$, tested on H[ls:vs]
	nfb        *regexp.Regexp // ^(?:P), tested on H[ve:le]
	needs      [][]byte       // lower-cased literals; the detector runs only on a text holding one
	fields     []fieldRule    // a field detector: capture groups that are values of their own categories
}

type Core struct {
	src          string
	ruleset      obj
	lists        obj
	charsets     map[string]*charset
	categories   map[string]*category
	detectors    []*detector
	excludeDirs  map[string]bool
	sniffBytes   int
	contextBytes int
	minTermLen   int
	recorders    map[string]string
	tsets        map[string]*templateSet
	decode       decodeLimits
	decoders     []*decoder
	slop         *slopConfig
	res          map[string]*regexp.Regexp
}

func compileRe(pattern string) *regexp.Regexp {
	re, err := regexp.Compile(pattern)
	if err != nil {
		panic(errorf("invalid regex %q: %v", pattern, err))
	}
	return re
}

// cachedRe compiles a generator's regex once.
func (core *Core) cachedRe(pattern string) *regexp.Regexp {
	if core.res == nil {
		core.res = map[string]*regexp.Regexp{}
	}
	re, ok := core.res[pattern]
	if !ok {
		re = compileRe(pattern)
		core.res[pattern] = re
	}
	return re
}

func asciiOnly(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			panic(errorf("detector regex must be ASCII: %q", s))
		}
	}
	return s
}

// loadJSONFS is loadJSON for a file inside a core filesystem (embedded or a
// directory given with --core); name uses '/' separators.
func loadJSONFS(fsys fs.FS, label, name string, v any) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			panic(errorf("missing file: %s/%s", label, name))
		}
		panic(errorf("%v", err))
	}
	if err := json.Unmarshal(data, v); err != nil {
		panic(errorf("invalid JSON in %s/%s: %v", label, name, err))
	}
}

// loadCore reads ruleset.json (and the context it names) from src. A context
// set in the workspace's config.json is read from disk, relative to the workspace.
func loadCore(src coreSource, ws *Workspace) *Core {
	core := &Core{src: src.label, tsets: map[string]*templateSet{}}
	loadJSONFS(src.fsys, src.label, "ruleset.json", &core.ruleset)

	var ctx obj
	var ctxPath string
	if s, ok := ws.config["context"].(string); ok && s != "" {
		ctxPath = joinPath(ws.path, s)
		loadJSON(ctxPath, &ctx)
	} else {
		rc, ok := core.ruleset["context"].(string)
		if !ok {
			panic(errorf("ruleset.json has no context"))
		}
		ctxPath = path.Clean(filepath.ToSlash(rc))
		loadJSONFS(src.fsys, src.label, ctxPath, &ctx)
	}
	lists, ok := ctx["lists"].(map[string]any)
	if !ok {
		panic(errorf("context %s has no lists", ctxPath))
	}
	core.lists = lists

	core.checkListFormats()

	core.charsets = map[string]*charset{}
	for name, v := range getObj(core.ruleset, "charsets") {
		s, _ := v.(string)
		core.charsets[name] = makeCharset(s)
	}

	raw := map[string]obj{}
	for name, v := range getObj(core.ruleset, "categories") {
		src, ok := v.(map[string]any)
		if !ok {
			panic(errorf("ruleset category '%s' must be an object", name))
		}
		c := obj{}
		for k, x := range src {
			c[k] = x
		}
		raw[name] = c
	}
	for name, v := range getObj(ws.config, "categories") {
		c, ok := raw[name]
		if !ok {
			panic(errorf("config.json overrides unknown category '%s'", name))
		}
		ov, ok := v.(map[string]any)
		if !ok {
			panic(errorf("config.json override for '%s' must be an object", name))
		}
		for k, x := range ov {
			c[k] = x
		}
	}
	core.categories = map[string]*category{}
	for name, c := range raw {
		core.categories[name] = core.buildCategory(name, c)
	}
	core.checkMaxLengths()

	scan := getObj(core.ruleset, "scan")
	if scan == nil {
		panic(errorf("ruleset.json has no scan section"))
	}
	core.excludeDirs = map[string]bool{}
	for _, d := range getStrList(scan, "exclude_dirs") {
		core.excludeDirs[d] = true
	}
	core.sniffBytes = int(getNum(scan, "binary_sniff_bytes", 8192))
	core.contextBytes = int(getNum(scan, "context_bytes", 16))
	core.minTermLen = int(getNum(scan, "min_term_length", 2))

	dets, _ := core.ruleset["detectors"].([]any)
	for _, x := range dets {
		d, _ := x.(map[string]any)
		det := &detector{
			id:         getStr(d, "id", ""),
			category:   getStr(d, "category", ""),
			ignoreCase: truthy(d["ignore_case"]),
			re:         compileRe(asciiOnly(getStr(d, "pattern", ""))),
		}
		for _, n := range getStrList(d, "needs") {
			det.needs = append(det.needs, []byte(asciiOnly(lowerStr(n))))
		}
		core.loadFields(det, d)
		if v := getStr(d, "value", ""); v != "" {
			det.value = compileRe(asciiOnly(v))
		}
		if v := getStr(d, "not_preceded_by", ""); v != "" {
			det.npb = compileRe("(?:" + asciiOnly(v) + ")$")
		}
		if v := getStr(d, "not_followed_by", ""); v != "" {
			det.nfb = compileRe("^(?:" + asciiOnly(v) + ")")
		}
		core.detectors = append(core.detectors, det)
	}

	core.recorders = map[string]string{}
	for rec, v := range getObj(getObj(core.ruleset, "bulk_extractor"), "recorders") {
		s, _ := v.(string)
		core.recorders[rec] = s
	}
	core.loadDecoders(ws)
	core.loadSlopmop()
	return core
}

func (core *Core) buildCategory(name string, c obj) *category {
	cat := &category{
		name:      name,
		raw:       c,
		priority:  getNum(c, "priority", 0),
		enabled:   len(c) > 0 && truthy(valueOr(c, "enabled", true)),
		normalize: getStr(c, "normalize", ""),
		validator: getStr(c, "validator", ""),
		generator: getObj(c, "generator"),
	}
	if f := getStr(c, "format", ""); f != "" {
		cat.format = compileFormat("category "+name, f)
	}
	cat.maxLen = int(getNum(c, "max_length", 0))
	cat.minLen = int(getNum(c, "min_length", 0))
	bname := getStr(c, "boundary", "alnum")
	b, ok := core.charsets[bname]
	if !ok {
		panic(errorf("category %s uses unknown charset '%s'", name, bname))
	}
	cat.boundary = b
	if rules := getObj(c, "keep"); rules != nil {
		cat.keepExact = getStrList(rules, "exact")
		cat.keepSuffix = getStrList(rules, "suffix")
		for _, x := range getStrList(rules, "regex") {
			cat.keepRegex = append(cat.keepRegex, compileRe(x))
		}
	}
	return cat
}

func valueOr(m obj, k string, def any) any {
	if v, ok := m[k]; ok {
		return v
	}
	return def
}

func (core *Core) enabled(cat string) bool {
	c := core.categories[cat]
	return c != nil && c.enabled
}

// boundaryOf is the boundary charset of a category (alnum if unknown).
func (core *Core) boundaryOf(cat string) *charset {
	if c := core.categories[cat]; c != nil {
		return c.boundary
	}
	if b, ok := core.charsets["alnum"]; ok {
		return b
	}
	return alnumSet
}

// keep evaluates a category's keep rules against ascii_lower(value).
func (core *Core) keep(c *category, value []byte) bool {
	k := lowerBytes(value)
	ks := string(k)
	for _, x := range c.keepExact {
		if ks == x {
			return true
		}
	}
	for _, x := range c.keepSuffix {
		if ks == x || strings.HasSuffix(ks, "."+x) {
			return true
		}
	}
	for _, r := range c.keepRegex {
		if r.Match(k) {
			return true
		}
	}
	return false
}

func (core *Core) blist(name string) []string {
	v, ok := core.lists[name]
	if !ok {
		panic(errorf("context has no list '%s'", name))
	}
	arr, ok := v.([]any)
	if !ok {
		panic(errorf("context list '%s' is not a list", name))
	}
	out := make([]string, len(arr))
	for i, x := range arr {
		s, ok := x.(string)
		if !ok {
			panic(errorf("context list '%s' must hold strings", name))
		}
		out[i] = s
	}
	return out
}

func (core *Core) tset(name string) *templateSet {
	if t, ok := core.tsets[name]; ok {
		return t
	}
	if _, ok := core.lists[name]; !ok {
		panic(errorf("context has no list '%s'", name))
	}
	ts := &templateSet{}
	for _, text := range core.blist(name) {
		t := core.parseTemplate(text)
		ts.templates = append(ts.templates, t)
		if ts.size+t.size > maxSpace {
			panic(errorf("template space too large"))
		}
		ts.size += t.size
	}
	core.tsets[name] = ts
	return ts
}

// ---------------------------------------------------------------------------
// core location (SPEC §2.1)

// coreSource is where the ruleset and contexts are read from.
type coreSource struct {
	fsys  fs.FS
	label string // for error messages
}

// findCore returns --core DIR, else $TADAH_CORE, else the core embedded in the
// binary, so a single tadah binary works anywhere with no other files.
func findCore(opt string) coreSource {
	for _, c := range []string{opt, os.Getenv("TADAH_CORE")} {
		if c != "" {
			if !isFile(filepath.Join(c, "ruleset.json")) {
				panic(errorf("no ruleset.json in core dir %s", c))
			}
			return coreSource{os.DirFS(c), c}
		}
	}
	return coreSource{embeddedcore.FS, "embedded core"}
}

// ---------------------------------------------------------------------------
// Workspace (SPEC §2)

type Workspace struct {
	path   string
	config obj
	stdout io.Writer
	stderr io.Writer
}

type termEntry struct {
	Category string   `json:"category"`
	Values   []string `json:"values"`
	Fake     string   `json:"fake"`
	ID       string   `json:"id"`
}

type termsFile struct {
	Terms []termEntry `json:"terms"`
	Keep  []string    `json:"keep"`
}

type canariesFile struct {
	Tokens []obj `json:"tokens"`
}

type canaryRef struct {
	ID    string `json:"id"`
	Field string `json:"field"`
}

type vaultEntityIn struct {
	Category  string     `json:"category"`
	Key       string     `json:"key"`
	Fake      string     `json:"fake"`
	Generator string     `json:"generator"`
	Attempt   float64    `json:"attempt"`
	Canary    *canaryRef `json:"canary"`
}

type vaultSub struct {
	Real     string `json:"real"`
	Fake     string `json:"fake"`
	Category string `json:"category"`
}

type vaultIn struct {
	Entities      []vaultEntityIn `json:"entities"`
	Substitutions []vaultSub      `json:"substitutions"`
}

type vaultEntityOut struct {
	Category  string     `json:"category"`
	Key       string     `json:"key"`
	Fake      string     `json:"fake"`
	Generator string     `json:"generator"`
	Attempt   int        `json:"attempt"`
	Canary    *canaryRef `json:"canary"`
}

type vaultOut struct {
	Version       int              `json:"version"`
	Entities      []vaultEntityOut `json:"entities"`
	Substitutions []vaultSub       `json:"substitutions"`
}

func newWorkspace(path string, stdout, stderr io.Writer) *Workspace {
	ws := &Workspace{path: path, config: obj{}, stdout: stdout, stderr: stderr}
	if cfg := ws.p("config.json"); exists(cfg) {
		loadJSON(cfg, &ws.config)
	}
	return ws
}

func (ws *Workspace) p(parts ...string) string {
	return filepath.Join(append([]string{ws.path}, parts...)...)
}

func (ws *Workspace) require() {
	if !isFile(ws.p("key")) {
		panic(errorf("no workspace at %s (run: tadah init)", ws.path))
	}
}

func (ws *Workspace) key() []byte {
	text := bytes.Trim(readBytes(ws.p("key")), " \t\n\r\v\f")
	ok := len(text) == 64
	for _, c := range text {
		if !isDigit(c) && !('a' <= c && c <= 'f') {
			ok = false
		}
	}
	if !ok {
		panic(errorf("workspace key must be 64 lowercase hex characters"))
	}
	k, _ := hex.DecodeString(string(text))
	return k
}

func (ws *Workspace) terms() termsFile {
	var t termsFile
	if p := ws.p("terms.json"); exists(p) {
		loadJSON(p, &t)
	}
	return t
}

func (ws *Workspace) canaries() canariesFile {
	var c canariesFile
	if p := ws.p("canaries.json"); exists(p) {
		loadJSON(p, &c)
	}
	return c
}

func (ws *Workspace) vault() vaultIn {
	var v vaultIn
	if p := ws.p("vault.json"); exists(p) {
		loadJSON(p, &v)
	}
	return v
}

// sortedKeys returns the keys of a string-keyed map in bytewise order.
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
