package tadah

// scan (SPEC §4): walk the input, run the detectors and terms, resolve
// overlaps and write bulk_extractor-style feature files.

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type fileEntry struct {
	rel  []byte // path relative to the input, always "/"-separated
	full string // OS path
}

// walk lists the files of root sorted by relative path (SPEC §4.1). A regular
// file is its own single entry; directories are walked without following
// symlinks, skipping scan.exclude_dirs.
func walk(core *Core, root string) []fileEntry {
	if st, err := os.Lstat(root); err == nil && st.Mode().IsRegular() {
		return []fileEntry{{[]byte(filepath.Base(root)), root}}
	}
	if !isDir(root) {
		panic(errorf("input not found: %s", root))
	}
	var out []fileEntry
	var rec func(dir, rel string)
	rec = func(dir, rel string) {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return // like os.walk: unreadable directories are skipped
		}
		for _, e := range ents {
			name := e.Name()
			r := name
			if rel != "" {
				r = rel + "/" + name
			}
			t := e.Type()
			switch {
			case t&(fs.ModeSymlink|fs.ModeIrregular) != 0:
				// symlinks (and Windows reparse points such as junctions) are ignored
			case t.IsDir():
				if !core.excludeDirs[name] {
					rec(filepath.Join(dir, name), r)
				}
			case t.IsRegular():
				out = append(out, fileEntry{[]byte(r), filepath.Join(dir, name)})
			}
		}
	}
	rec(root, "")
	sort.SliceStable(out, func(i, j int) bool { return bytes.Compare(out[i].rel, out[j].rel) < 0 })
	return out
}

func isBinary(core *Core, data []byte) bool {
	n := core.sniffBytes
	if n > len(data) || n < 0 {
		n = len(data)
	}
	return bytes.IndexByte(data[:n], 0) >= 0
}

// workspaceKeep is SPEC §4.2: terms keep ∪ vault fakes ∪ canary values.
func workspaceKeep(ws *Workspace) map[string]bool {
	s := map[string]bool{}
	for _, k := range ws.terms().Keep {
		s[lowerStr(k)] = true
	}
	for _, sub := range ws.vault().Substitutions {
		s[lowerStr(sub.Fake)] = true
	}
	for _, tok := range ws.canaries().Tokens {
		for _, v := range getObj(tok, "values") {
			if str, ok := v.(string); ok {
				s[lowerStr(str)] = true
			}
		}
	}
	return s
}

type flatTerm struct {
	cat  string
	term []byte
}

// flatTerms is SPEC §4.4: flattened, lower-cased, deduplicated term values.
func flatTerms(core *Core, ws *Workspace) []flatTerm {
	seen := map[string]bool{}
	var out []flatTerm
	for _, entry := range ws.terms().Terms {
		if core.categories[entry.Category] == nil {
			panic(errorf("terms.json uses unknown category '%s'", entry.Category))
		}
		for _, v := range entry.Values {
			if strings.ContainsAny(v, "\t\n\r") {
				panic(errorf("term values must not contain tabs or newlines: %q", v))
			}
			lb := lowerStr(v)
			if seen[lb] {
				continue
			}
			seen[lb] = true
			if len(lb) < core.minTermLen || lb == "" {
				continue
			}
			out = append(out, flatTerm{entry.Category, []byte(lb)})
		}
	}
	return out
}

type candidate struct {
	priority float64
	start    int
	length   int
	order    int
	cat      string
	det      string
	value    []byte
}

// scanFile finds the candidates of one text; extra are candidates a decoder
// took from the text (SPEC §4.8.3), resolved together with the rest.
func scanFile(core *Core, data []byte, terms []flatTerm, wkeep map[string]bool, extra []candidate) []candidate {
	lower := lowerBytes(data)
	var cands []candidate
	for order, det := range core.detectors {
		if !holdsAny(lower, det.needs) {
			continue
		}
		if det.fields != nil {
			cands = append(cands, core.fieldDetect(det, order, data, lower, wkeep)...)
			continue
		}
		c := core.categories[det.category]
		if c == nil || !c.enabled {
			continue
		}
		hay := data
		if det.ignoreCase {
			hay = lower
		}
		n := len(hay)
		for pos := 0; pos <= n; {
			loc := det.re.FindIndex(hay[pos:])
			if loc == nil {
				break
			}
			s, e := pos+loc[0], pos+loc[1]
			if e == s {
				pos = s + 1
				continue
			}
			vs, ve := s, e
			ok := true
			if det.value != nil {
				vm := det.value.FindIndex(hay[s:e])
				if vm != nil {
					vs, ve = s+vm[0], s+vm[1]
				}
				ok = vm != nil && ve > vs
			}
			var value []byte
			if ok {
				value = data[vs:ve]
				ok = boundaryOK(data, vs, ve, c.boundary)
				if ok && (det.npb != nil || det.nfb != nil) {
					ls := bytes.LastIndexByte(data[:vs], '\n') + 1
					le := bytes.IndexByte(data[ve:], '\n')
					if le < 0 {
						le = len(data)
					} else {
						le += ve
					}
					if det.npb != nil && det.npb.Match(hay[ls:vs]) {
						ok = false
					}
					if ok && det.nfb != nil && det.nfb.Match(hay[ve:le]) {
						ok = false
					}
				}
				ok = ok && validate(c.validator, value)
			}
			if !ok {
				pos = s + 1 // possibly misaligned: retry one byte later
				continue
			}
			if !wkeep[string(lowerBytes(value))] && !core.keep(c, value) {
				cands = append(cands, candidate{c.priority, vs, ve - vs, order, c.name, det.id, value})
			}
			pos = e // accepted, or deliberately kept: skip it whole
		}
	}
	base := len(core.detectors)
	for i, t := range terms {
		c := core.categories[t.cat]
		if !c.enabled {
			continue
		}
		for pos := 0; ; {
			p := bytes.Index(lower[pos:], t.term)
			if p < 0 {
				break
			}
			p += pos
			q := p + len(t.term)
			if !boundaryOK(data, p, q, c.boundary) {
				pos = p + 1
				continue
			}
			if !wkeep[string(t.term)] {
				cands = append(cands, candidate{c.priority, p, len(t.term), base + i, t.cat, "term", data[p:q]})
			}
			pos = q
		}
	}
	cands = append(cands, extra...)
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := &cands[i], &cands[j]
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if a.start != b.start {
			return a.start < b.start
		}
		if a.length != b.length {
			return a.length > b.length
		}
		return a.order < b.order
	})
	return resolve(cands)
}

// holdsAny reports whether the lower-cased text holds one of the literals; no
// literals means the detector always runs.
func holdsAny(lower []byte, needs [][]byte) bool {
	if len(needs) == 0 {
		return true
	}
	for _, n := range needs {
		if bytes.Contains(lower, n) {
			return true
		}
	}
	return false
}

// fieldDetect is SPEC §4.3.1: a field detector's matches, each a candidate for
// every group that took part in it. The match is skipped whole after it.
func (core *Core) fieldDetect(det *detector, order int, data, lower []byte, wkeep map[string]bool) []candidate {
	hay := data
	if det.ignoreCase {
		hay = lower
	}
	var out []candidate
	for pos := 0; pos <= len(hay); {
		loc := det.re.FindSubmatchIndex(hay[pos:])
		if loc == nil {
			break
		}
		s, e := pos+loc[0], pos+loc[1]
		if e == s {
			pos = s + 1
			continue
		}
		for _, f := range det.fields {
			a, b := loc[2*f.group], loc[2*f.group+1]
			if a < 0 || b <= a {
				continue
			}
			vs, ve := pos+a, pos+b
			c := core.categories[f.category]
			if c == nil || !c.enabled {
				continue
			}
			v := data[vs:ve]
			if len(v) < c.minLen || !isSafeValue(v) || !boundaryOK(data, vs, ve, c.boundary) || !validate(c.validator, v) ||
				wkeep[string(lowerBytes(v))] || core.keep(c, v) {
				continue
			}
			out = append(out, candidate{c.priority, vs, ve - vs, order, c.name, det.id, v})
		}
		pos = e
	}
	return out
}

type span struct{ s, e int }

func overlapsAny(spans []span, s, e int) bool {
	for _, p := range spans {
		if s < p.e && p.s < e {
			return true
		}
	}
	return false
}

// scanner scans a text and what its encoded regions decode to (SPEC §4.8).
type scanner struct {
	core    *Core
	terms   []flatTerm
	wkeep   map[string]bool
	regions int
}

// text returns the features of data. prefix is the forensic path of data
// within its file ("" for the file itself, "142-BASE64-" for the text of the
// region at 142). A region that holds a feature is active: it owns its span, so
// a plain candidate that overlaps it is dropped. So does a region of a decoder
// that "owns" (one that takes typed fields, such as basic authentication), even
// when what it holds is already a fake. A generic region that holds none is
// left alone, and the plain candidates over it stand.
func (sc *scanner) text(data []byte, prefix string, depth int, extra []candidate) []record {
	plain := scanFile(sc.core, data, sc.terms, sc.wkeep, extra)
	var out []record
	var active []span
	if depth < sc.core.decode.maxDepth {
		for _, r := range sc.core.findRegions(data) {
			base := len(sc.core.detectors) + len(sc.terms)
			inner := sc.text(r.text, forensic(prefix, r.start, r.dec.codec), depth+1, sc.core.fieldCandidates(&r, sc.wkeep, base))
			if len(inner) > 0 {
				sc.regions++
				out = append(out, inner...)
			}
			if len(inner) > 0 || r.dec.owns {
				active = append(active, span{r.start, r.end})
			}
		}
	}
	for _, c := range plain {
		if overlapsAny(active, c.start, c.start+c.length) {
			continue
		}
		out = append(out, record{c.cat, nil, []byte(prefix + strconv.Itoa(c.start)), []byte(c.det), c.value,
			contextOf(sc.core, data, c.start, c.start+c.length)})
	}
	return out
}

// resolve is SPEC §4.5: greedy acceptance of non-overlapping spans.
func resolve(cands []candidate) []candidate {
	type span struct{ s, e int }
	var occupied []span // sorted, non-overlapping
	var accepted []candidate
	for _, c := range cands {
		s, e := c.start, c.start+c.length
		i := sort.Search(len(occupied), func(k int) bool { return occupied[k].s >= s })
		if i > 0 && occupied[i-1].e > s {
			continue
		}
		if i < len(occupied) && occupied[i].s < e {
			continue
		}
		occupied = append(occupied, span{})
		copy(occupied[i+1:], occupied[i:])
		occupied[i] = span{s, e}
		accepted = append(accepted, c)
	}
	sort.SliceStable(accepted, func(i, j int) bool { return accepted[i].start < accepted[j].start })
	return accepted
}

func contextOf(core *Core, data []byte, s, e int) []byte {
	n := core.contextBytes
	ls := bytes.LastIndexByte(data[:s], '\n') + 1
	le := bytes.IndexByte(data[e:], '\n')
	if le < 0 {
		le = len(data)
	} else {
		le += e
	}
	return data[max(ls, s-n):min(le, e+n)]
}

type record struct {
	cat   string
	path  []byte
	off   []byte
	det   []byte
	value []byte
	ctx   []byte
}

// importBulkExtractor is SPEC §4.7.
func importBulkExtractor(core *Core, ws *Workspace, bedir string, wkeep map[string]bool) []record {
	var recs []record
	for _, recorder := range sortedKeys(core.recorders) {
		cat := core.recorders[recorder]
		if !core.enabled(cat) {
			continue
		}
		fpath := filepath.Join(bedir, recorder+".txt")
		if !isFile(fpath) {
			continue
		}
		c := core.categories[cat]
		for _, line := range bytes.Split(readBytes(fpath), []byte("\n")) {
			line = bytes.TrimSuffix(line, []byte("\r"))
			if len(line) == 0 || line[0] == '#' {
				continue
			}
			fields := bytes.Split(line, []byte("\t"))
			if len(fields) < 2 {
				continue
			}
			value := unescape(fields[1])
			var ctx []byte
			if len(fields) > 2 {
				ctx = unescape(fields[2])
			}
			if len(value) == 0 || !isSafeValue(value) {
				ws.warn("bulk_extractor %s: skipping a value that is not printable UTF-8", recorder)
				continue
			}
			if !validate(c.validator, value) || wkeep[string(lowerBytes(value))] || core.keep(c, value) {
				continue
			}
			recs = append(recs, record{cat, []byte("bulk_extractor"), unescape(fields[0]),
				[]byte("bulk_extractor:" + recorder), value, ctx})
		}
	}
	return recs
}

func runBulkExtractor(ws *Workspace, input string) string {
	if input == "" {
		panic(usagef("--bulk-extractor needs INPUT"))
	}
	exe, err := exec.LookPath("bulk_extractor")
	if err != nil {
		panic(errorf("bulk_extractor is not on PATH"))
	}
	out := ws.p("bulk_extractor")
	if exists(out) {
		if err := os.RemoveAll(out); err != nil {
			panic(errorf("%v", err))
		}
	}
	args := []string{"-o", out}
	if isDir(input) {
		args = append(args, "-R")
	}
	args = append(args, input)
	ws.warn("running %s", strings.Join(append([]string{exe}, args...), " "))
	cmd := exec.Command(exe, args...)
	cmd.Stdout, cmd.Stderr = ws.stderr, ws.stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			panic(errorf("bulk_extractor failed with status %d", ee.ExitCode()))
		}
		panic(errorf("bulk_extractor failed: %v", err))
	}
	return out
}

func cmdScan(core *Core, ws *Workspace, input string, bulk bool, fromBE string, slop bool, fromSlop string) {
	ws.require()
	if input == "" && fromBE == "" && fromSlop == "" {
		panic(usagef("scan needs INPUT and/or --from-bulk-extractor DIR and/or --from-slopmop DIR"))
	}
	wkeep := workspaceKeep(ws)
	terms := flatTerms(core, ws)
	var recs []record
	nfiles := 0
	sc := &scanner{core: core, terms: terms, wkeep: wkeep}
	if input != "" {
		for _, f := range walk(core, input) {
			text, enc, ok := fileText(core, readBytes(f.full))
			if !ok {
				ws.warn("skipping binary file %s", f.rel)
				continue
			}
			nfiles++
			prefix := ""
			if enc != nil {
				prefix = "0-" + enc.name + "-"
			}
			for _, r := range sc.text(text, prefix, 0, nil) {
				r.path = f.rel
				recs = append(recs, r)
			}
		}
	}
	if bulk {
		fromBE = runBulkExtractor(ws, input)
	}
	if fromBE != "" {
		recs = append(recs, importBulkExtractor(core, ws, fromBE, wkeep)...)
	}
	if slop {
		if !isDir(input) {
			panic(usagef("--slopmop needs INPUT to be a directory"))
		}
		fromSlop = runSlopmop(ws, input)
	}
	if fromSlop != "" {
		recs = append(recs, importSlopmop(core, ws, fromSlop, wkeep)...)
	}
	fdir := ws.p("features")
	if err := os.MkdirAll(fdir, 0o777); err != nil {
		panic(errorf("%v", err))
	}
	ents, err := os.ReadDir(fdir)
	if err != nil {
		panic(errorf("%v", err))
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".txt") {
			if err := os.Remove(filepath.Join(fdir, e.Name())); err != nil {
				panic(errorf("%v", err))
			}
		}
	}
	byCat := map[string][]record{}
	for _, r := range recs {
		byCat[r.cat] = append(byCat[r.cat], r)
	}
	cats := sortedKeys(byCat)
	var summary []string
	for _, cat := range cats {
		rows := byCat[cat]
		sort.SliceStable(rows, func(i, j int) bool {
			a, b := &rows[i], &rows[j]
			if c := bytes.Compare(a.path, b.path); c != 0 {
				return c < 0
			}
			if c := cmpLeadingInt(a.off, b.off); c != 0 {
				return c < 0
			}
			if c := bytes.Compare(a.off, b.off); c != 0 {
				return c < 0
			}
			return bytes.Compare(a.value, b.value) < 0
		})
		var out bytes.Buffer
		out.WriteString("# ta-dah-features: 1\n# Feature-Recorder: " + cat + "\n")
		for _, r := range rows {
			out.Write(escape(r.path))
			out.WriteByte('\t')
			out.Write(escape(r.off))
			out.WriteByte('\t')
			out.Write(r.det)
			out.WriteByte('\t')
			out.Write(escape(r.value))
			out.WriteByte('\t')
			out.Write(escape(r.ctx))
			out.WriteByte('\n')
		}
		if err := os.WriteFile(filepath.Join(fdir, cat+".txt"), out.Bytes(), 0o666); err != nil {
			panic(errorf("%v", err))
		}
		summary = append(summary, cat+"="+strconv.Itoa(len(rows)))
	}
	s := strings.Join(summary, ", ")
	if s == "" {
		s = "nothing found"
	}
	if sc.regions > 0 {
		s += fmt.Sprintf(" (%d encoded region(s) opened)", sc.regions)
	}
	ws.warn("scanned %d file(s): %s", nfiles, s)
}
