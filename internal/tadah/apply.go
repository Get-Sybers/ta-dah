package tadah

// apply / restore (SPEC §7) and verify (SPEC §8).

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type subEntry struct {
	from, to []byte
	b        *charset
}

// substituter holds the table sorted by (length desc, from asc), bucketed by
// first byte so that the first matching entry of a bucket is the first
// matching entry of the whole table.
type substituter struct {
	buckets [256][]*subEntry
	n       int
}

func newSubstituter(core *Core, ws *Workspace, reverse bool) *substituter {
	subs := ws.vault().Substitutions
	sort.SliceStable(subs, func(i, j int) bool { return subs[i].Real < subs[j].Real })
	seen := map[string]bool{}
	var entries []*subEntry
	for _, s := range subs {
		frm, to := s.Real, s.Fake
		if reverse {
			frm, to = to, frm
		}
		if frm == "" || seen[frm] {
			continue // when several share a fake, the smallest real wins
		}
		seen[frm] = true
		entries = append(entries, &subEntry{[]byte(frm), []byte(to), core.boundaryOf(s.Category)})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if len(entries[i].from) != len(entries[j].from) {
			return len(entries[i].from) > len(entries[j].from)
		}
		return bytes.Compare(entries[i].from, entries[j].from) < 0
	})
	st := &substituter{n: len(entries)}
	for _, e := range entries {
		st.buckets[e.from[0]] = append(st.buckets[e.from[0]], e)
	}
	return st
}

// apply scans left to right, taking at each index the first table entry that
// equals D[i:i+len] and satisfies boundary_ok.
func (st *substituter) apply(d []byte) []byte {
	if st.n == 0 {
		return append([]byte(nil), d...)
	}
	out := make([]byte, 0, len(d)+len(d)/4)
	for i := 0; i < len(d); {
		matched := false
		for _, e := range st.buckets[d[i]] {
			end := i + len(e.from)
			if end <= len(d) && bytes.Equal(d[i:end], e.from) && boundaryOK(d, i, end, e.b) {
				out = append(out, e.to...)
				i = end
				matched = true
				break
			}
		}
		if !matched {
			out = append(out, d[i])
			i++
		}
	}
	return out
}

// realpath resolves symlinks of the longest existing prefix of p.
func realpath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	dir, base := filepath.Split(abs)
	dir = filepath.Clean(dir)
	if dir == abs || base == "" {
		return abs
	}
	return filepath.Join(realpath(dir), base)
}

// inside reports whether a is b or lies under it, after resolving symlinks.
// Windows and macOS file systems are usually case-insensitive, so the
// comparison is too.
func inside(a, b string) bool {
	a, b = realpath(a), realpath(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		a, b = strings.ToLower(a), strings.ToLower(b)
	}
	sep := string(os.PathSeparator)
	return a == b || strings.HasPrefix(a, strings.TrimRight(b, sep)+sep)
}

func dirEmpty(p string) bool {
	ents, err := os.ReadDir(p)
	return err == nil && len(ents) == 0
}

func transformTree(core *Core, ws *Workspace, input, output string, reverse bool) {
	ws.require()
	if !exists(input) {
		panic(errorf("input not found: %s", input))
	}
	if exists(output) && !(isDir(output) && dirEmpty(output)) {
		panic(errorf("output %s already exists (choose a new path)", output))
	}
	if inside(output, input) || inside(input, output) {
		panic(errorf("input and output must not contain each other"))
	}
	sub := newSubstituter(core, ws, reverse)
	single := isFile(input)
	written := map[string][]byte{}
	n, skipped := 0, 0
	for _, f := range walk(core, input) {
		data := readBytes(f.full)
		if isBinary(core, data) {
			ws.warn("skipping binary file %s (not copied)", f.rel)
			skipped++
			continue
		}
		dest := output
		if !single {
			orel := sub.apply(f.rel)
			if prev, ok := written[string(orel)]; ok {
				panic(errorf("paths %s and %s collide after substitution", prev, f.rel))
			}
			written[string(orel)] = f.rel
			dest = filepath.Join(output, filepath.FromSlash(string(orel)))
		}
		abs, err := filepath.Abs(dest)
		if err != nil {
			panic(errorf("%v", err))
		}
		if err := os.MkdirAll(filepath.Dir(abs), 0o777); err != nil {
			panic(errorf("%v", err))
		}
		if err := os.WriteFile(dest, sub.apply(data), 0o666); err != nil {
			panic(errorf("%v", err))
		}
		n++
	}
	verb := "anonymised"
	if reverse {
		verb = "restored"
	}
	ws.warn("%s %d file(s) to %s (%d binary skipped)", verb, n, output, skipped)
}

func cmdVerify(core *Core, ws *Workspace, path string, show bool) int {
	ws.require()
	type real struct {
		low      []byte
		cat, raw string
	}
	var reals []real
	for _, s := range ws.vault().Substitutions {
		if len(s.Real) >= 4 {
			reals = append(reals, real{lowerBytes([]byte(s.Real)), s.Category, s.Real})
		}
	}
	found := map[[3]string]bool{}
	for _, f := range walk(core, path) {
		data := readBytes(f.full)
		if isBinary(core, data) {
			continue
		}
		low, lrel := lowerBytes(data), lowerBytes(f.rel)
		for _, r := range reals {
			if bytes.Contains(low, r.low) || bytes.Contains(lrel, r.low) {
				raw := ""
				if show {
					raw = r.raw
				}
				found[[3]string{string(f.rel), r.cat, raw}] = true
			}
		}
	}
	lines := make([][3]string, 0, len(found))
	for k := range found {
		lines = append(lines, k)
	}
	sort.Slice(lines, func(i, j int) bool {
		a, b := lines[i], lines[j]
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		if a[1] != b[1] {
			return a[1] < b[1]
		}
		return a[2] < b[2]
	})
	var out bytes.Buffer
	for _, l := range lines {
		out.WriteString(l[0] + "\t" + l[1])
		if show {
			out.WriteString("\t" + l[2])
		}
		out.WriteByte('\n')
	}
	ws.stdout.Write(out.Bytes())
	if len(lines) > 0 {
		ws.warn("verify: %d possible leak(s) in %s", len(lines), path)
		return 1
	}
	ws.warn("verify: no real values found in %s", path)
	return 0
}
